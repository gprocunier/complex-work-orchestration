"""Registered finite N=1 transport with parent custody.

Only a claimed original maintenance capability can select this factory. Worker
code never runs in the controller. Production uses the configured isolated
worker login. Signed qualification retains its own authentication selection.
"""
from __future__ import annotations

import copy
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time as time
import tomllib
import weakref
from types import MethodType
from typing import Any

from . import offline_admitted_n1 as admitted
from . import offline_artifact_validation as validation
from . import registered_n1_qualification as qualification
from . import registered_finite_tool_calls as finite_calls
from .model_selection import capture_worker_selection
from cwo_core.maintenance_authority import require_maintenance_operation, MaintenanceStateStore
from cwo_core.model_identities import registered_worker_role
from cwo_core.work_sizing import worker_role_for_work_kind
from cwo_core.native_control import build_control_turn_contract
from cwo_core.native_pool_contracts import canonical_sha256
from cwo_core import native_live_availability as live_availability
from cwo_core.host_records import configured_store
from cwo_core.host_return_intake import record_received_return
from cwo_core.supervision.offline_admitted_methods import method_table, require_original_methods
from cwo_core.supervision import registered_containment as containment
from cwo_core.supervision import registered_containment_observations as _containment_observations
from cwo_core.supervision import registered_provider_network as provider_network
from cwo_core.supervision.registered_host_roots import require_private_roots
from cwo_core.supervision.transport.app_server import (
    AppServerError as AppServerError, domain_sha256 as domain_sha256,
    check_native_request_frame as _checked_native_frame, prepare_native_request_frame as _prepare_native_frame,
)
from cwo_core.supervision.transport.errors import AppServerRpcError
from cwo_core.supervision.transport.registered_requests import (
    CoherentServerRequests,
    RegisteredServerRequests as RegisteredServerRequests,
)
from cwo_core.supervision.turn_observations import provider_policy_blocker
from .transport import app_server as _server, registered as transport

RegisteredAppServer = transport.RegisteredAppServer
_RegisteredServer = _server._RegisteredServer
_CoherentServerRequests = CoherentServerRequests
select, signal, owned = containment.select, containment.signal, containment.owned
_argument_file, _DeadlineInput = transport.protocol_argument_file, transport.DeadlineProtocolInput
_PipeBackend, _PipeChild = transport.ProtocolPipeBackend, transport.ProtocolPipeChild
CleanupObservation = _containment_observations.CleanupObservation
TerminationObservationError = _containment_observations.TerminationObservationError
_launcher_argv = _containment_observations.launcher_argv
_namespace_info = _containment_observations.namespace_info
_namespace_info_bytes = _containment_observations.namespace_info_bytes
native = admitted.native
require_server_or_fixture = native._require_server_or_fixture
admission = admitted.admission_api
_need, _snapshot, _file, _private = containment._need, containment._snapshot, containment._file, containment._private
_disjoint, _not_exposed, _cold_spool = containment._disjoint, containment._not_exposed, containment._cold_spool
_READY, _RUNTIME = containment._READY, containment._RUNTIME
FACTORY_SOURCE = Path(__file__).resolve().parents[2] / "registered_n1_factory.py"
PRODUCTION_LIVE = 'production_live'
_ADAPTERS = weakref.WeakKeyDictionary()
_LOCK = threading.RLock()
_FALSE = dict.fromkeys(admitted.FALSE_FIELDS, False)
_VALIDATOR = containment._VALIDATOR


def custody_binding(host, ledger, *, compact):
    """Bind the existing host observation without duplicating it in a new request."""
    coordinates = {'state': str(host.state), 'worker': str(host.worker), 'target': str(host.target),
                   'ledger': str(ledger.root), 'state_identity': host._state_identity}
    if compact:
        # The ledger itself is created on first use. Its protected parent already exists.
        return {**coordinates, 'version': 2, 'initial_sha256': native._digest(host._initial),
                'ledger_parent_identity': native._identity(ledger.root.parent)}
    return {**coordinates, 'initial': host._initial}


def matches_custody(binding, host, ledger):
    if type(binding) is not dict:
        return False
    if 'version' not in binding:
        return binding == custody_binding(host, ledger, compact=False)
    return _snapshot(binding) == _snapshot(custody_binding(host, ledger, compact=True))


def require_compact_custody(specification, host, ledger, *, reobserve=False):
    binding = specification['custody']
    if type(binding) is dict and 'version' not in binding:
        return
    _need(matches_custody(binding, host, ledger), 'Original compact registered custody differs.')
    if reobserve:
        _need(host._observe() == host._initial, 'Current repository state differs from original compact custody.')


def _model_task(receipt, spec, policy):
    selected = json.loads(receipt.selected_node_bytes)
    admission.planner._input_measurements(selected)
    _need(admission.planner.render_request(selected).encode('utf-8') == receipt.request_bytes
          and _snapshot(selected['execution']) == receipt.execution_bytes,
          'The model task requires the exact original admitted request and execution.')
    unit = selected['unit_estimate']
    task = {'version': 1,
            'task': {key: selected[key] for key in ('prompt', 'wrappers', 'attachments', 'sources')},
            'acceptance': {'allowed_command': spec['command'], 'completion_marker': spec['expected_token'],
                           'outputs': policy['outputs'], 'expected_artifacts': unit['expected_artifacts'],
                           'acceptance_checks': unit['acceptance_checks']}}
    data = _snapshot(task)
    _need(0 < len(data) <= min(len(receipt.request_bytes), native.MAX_TASK_BYTES),
          'The complete model task exceeds its original admitted byte allowance.')
    return data


def _observe_adapter_failure(adapter, failure):
    primary = getattr(adapter, '_first_action_failure', None)
    if primary is None:
        adapter._first_action_failure = primary = failure
    elif primary is not failure:
        admission.ledger_api.add_failure_note(primary, 'Later adapter action failed: ' + type(failure).__name__)
    try:
        adapter.server._fail_transport(failure)
    except BaseException as secondary:
        admission.ledger_api.add_failure_note(primary, 'Adapter failure cleanup also failed: ' + type(secondary).__name__)


def _require_summary_primary(adapter):
    primary = getattr(adapter, '_first_action_failure', None)
    if primary is None:
        primary = adapter.server.transport_failure
    if primary is not None:
        raise primary


def implementation_sha256():
    """A parent signs this installed import image; the digest alone grants nothing."""
    root = Path(__file__).resolve().parents[2]
    files = {}
    for path in sorted(root.rglob('*.py')):
        _need(not path.is_symlink() and path.is_file(), "Unsupported installed source entry.")
        with path.open('rb') as stream:
            files[str(path.relative_to(root))] = hashlib.file_digest(stream, 'sha256').hexdigest()
    return hashlib.sha256(_snapshot(files)).hexdigest()


def _registered_live_profile(spec):
    return qualification.MODEL_SELECTION in spec or spec.get(PRODUCTION_LIVE) is True


def _profile(spec):
    start, observed = spec['thread_start'], spec['profile_readback']
    live_profile = _registered_live_profile(spec)
    policy = qualification.APPROVAL_POLICY if live_profile else 'untrusted'
    _need(set(start) == {'permissions', 'approvalPolicy', 'approvalsReviewer', 'ephemeral'},
          "Only the named permissions selector is supported; legacy/mixed selectors refuse.")
    _need(type(start['permissions']) is str and bool(start['permissions']), "A named profile is required.")
    _need(start['approvalPolicy'] == policy and start['approvalsReviewer'] == 'user'
          and start['ephemeral'] is (not live_profile), "The finite no-grants approval profile is required.")
    expected = {'activePermissionProfile': {'id': start['permissions'], 'extends': None},
                'approvalPolicy': policy, 'approvalsReviewer': 'user'}
    _need(observed == expected, "Reported profile fallback or drift is refused.")
    facts = spec['pre_effect']
    _need(facts == {'profile': start['permissions'], 'policy_id': spec['configuration_pins']['w15'],
                   'rules': [], 'hooks': [], 'grants': [], 'network': False, 'input_capability': 'finite'},
          "Unknown pre-effect evidence, allows, hooks, network or unsupported input refuse.")


def _configuration(spec, worker):
    files = spec['configuration_files']
    _need(set(files) == {'config.toml', 'rules/default.rules'} and files['rules/default.rules'] == '',
          "Only registered configuration and an empty rules file are supported.")
    raw = files['config.toml']
    _need(type(raw) is str and len(raw.encode()) <= 32768, "Bounded registered configuration required.")
    config = tomllib.loads(raw)
    expected = {'default_permissions': spec['thread_start']['permissions'],
                'approval_policy': spec['thread_start']['approvalPolicy'],
                'approvals_reviewer': 'user', 'model': spec['model'],
                'model_reasoning_effort': spec['effort'], 'service_tier': 'default',
                'permissions': {spec['thread_start']['permissions']: {
                    'filesystem': {'/': 'deny', str(worker): 'write'}, 'network': {'enabled': False}}}}
    if _registered_live_profile(spec):
        expected['features'] = qualification.configuration_features()
        roots = expected['permissions'][spec['thread_start']['permissions']]['filesystem']
        roots[str(worker)] = 'read'
        _managed_login_config(spec, expected, roots)
    _need(config == expected, "Registered configuration selectors, roots, hooks or network differ.")


def _managed_login_config(spec, config, roots):
    if spec.get(PRODUCTION_LIVE) is True or spec.get(qualification.AUTHENTICATION) == qualification.MANAGED_LOGIN:
        config['cli_auth_credentials_store'] = 'file'
        roots[str(qualification.LOGIN_MOUNT)] = 'deny'


def require_production_scope(spec, plan, operation, route):
    """Check the signed selection before claims and again at the factory boundary."""
    _need(spec.get(PRODUCTION_LIVE) is True and spec.get('finite_tool_mode') == finite_calls.LIVE_CAPTURE_MODE,
          "Registered production requires the signed live finite tool mode.")
    _need(spec['provider'] == qualification.PROVIDER,
          "Registered production requires the original OpenAI provider.")
    _need(operation['role'] == 'product' and len(route['nodes']) == 1
          and len(plan['children']) == plan['required_session_count'] == 1
          and operation['reservation']['sessions'] == operation['reservation']['max_concurrency'] == 1,
          "Registered production requires one product worker and one reserved session.")
    _need(spec['model'] == plan['selected_model'] == operation['model'] == plan['children'][0]['requested_model'],
          "Registered production requires the original signed model selection.")
    role = registered_worker_role(spec['model'], spec['effort'], escalation_reason=spec.get('escalation_reason'))
    _need(role is not None, "Registered production requires a configured worker model and its exact effort.")
    work_role = worker_role_for_work_kind(spec.get('work_kind'))
    _need(work_role in (None, role) or (work_role, role) == ('terra', 'sol'),
          'Registered production requires the worker role selected for the original assignment.')


def _production_guard_owner(guard):
    _need(type(guard) is MethodType, "The original registered workflow guard is required.")
    from .registered_n1_workflow import ControllerConfiguration, PRODUCTION_EXECUTION_GUARD, RegisteredN1Workflow

    owner = guard.__self__
    _need(type(owner) is RegisteredN1Workflow and guard.__func__ is PRODUCTION_EXECUTION_GUARD
          and type(owner.config) is ControllerConfiguration, "The original registered workflow guard is required.")
    return owner


class _Containment(containment.RetainedNamespace):
    """The original finite N1 process gate and its registered authority."""

    def _managed_mount(self):
        if self.role == 'appserver' and type(self.factory) is RegisteredN1Factory:
            return self.factory._managed_login
        return None

    def _provider_network_selected(self):
        return (self.role == 'appserver' and type(self.factory) is RegisteredN1Factory
                and _registered_live_profile(self.factory.spec))

    def _release_command(self, write_gate, observation, tool_call, deadline):
        # Bubblewrap's gate precedes filesystem setup. Only the fixed trusted
        # bootstrap runs after it, and the original command remains gated.
        self._managed_mount_started = self._managed_mount() is not None
        os.write(write_gate, b'1')
        self._confirm_mounts()
        observation['filesystem_ready'] = True
        self.factory.require_effect()
        self.factory.record(self.role + '-contained', observation)
        if self.role == 'tool':
            self.factory.server.finite_input.lifecycle.move('gate-closed', call=tool_call['callId'])
        self.factory.require_effect()
        _record_appserver_start(self.factory, self.role)
        self._release_gate(self.process.stdin.fileno(), tool_call, deadline)

    def _preflight_tool_launch(self, tool_call, deadline, tool_decision):
        if self.role != 'tool':
            return
        server = self.factory.server
        _need(self.factory.spec.get('finite_tool_mode') in finite_calls.CAPTURE_MODES
              and server is not None and server.finite_tools is not None,
              "The original selected finite producer is required before tool spawn.")
        server.finite_tools._require_capture_source()
        server.finite_tools._require_capture_current()
        server.finite_tools.require_launch(tool_call, deadline, tool_decision)

    def _preflight_qualification_schema(self):
        factory = self.factory
        if self.role == 'appserver' and type(factory) is RegisteredN1Factory and _registered_live_profile(factory.spec):
            qualification.require_executable_schema(factory.spec['executable'], factory.spec['executable_sha256'])
            factory.require_effect()

    def _require_selected_launch(self) -> None:
        _require_launch_selection(self.factory)

    def _publish_pending_lifetime(self):
        if self.role == 'tool':
            self.factory.server.finite_input.publish_pending_lifetime(self)



def _check_response(factory, params, response):
    spec = factory.spec
    for key, value in spec['profile_readback'].items():
        _need(response.get(key) == value, "Actual profile readback drift or fallback.")
    expected = {'model': spec['model'], 'modelProvider': spec['provider'],
                'cwd': str(factory.host.worker), 'runtimeWorkspaceRoots': [str(factory.host.worker)]}
    _need(all(response.get(key) == value for key, value in expected.items()), "Actual thread identity differs.")
    if _registered_live_profile(spec):
        qualification.check_thread_model(params, response, reasoning_effort=spec['effort'])
    _need(set(params) == set(factory._thread_start_parameters()),
          "Mixed or unbound thread selectors.")
    mode = spec.get('finite_tool_mode')
    if mode in finite_calls.CAPTURE_MODES:
        tools = finite_calls.RegisteredFiniteToolCalls.thread_parameters(
            live_capture=mode == finite_calls.LIVE_CAPTURE_MODE)
        _need(params['dynamicTools'] == tools['dynamicTools'],
              "The selected finite tool definitions differ.")
    thread = response.get('thread', {})
    _need(type(thread.get('id')) is str and bool(thread['id']) and thread.get('turns') == [], "A fresh actual thread is required.")


class RegisteredAdapter(native.LiveThreadAdapter):
    """Original driver with a registered profile/custody validation boundary."""

    def _fresh_nonterminal_thread_locked(self):
        try:
            return super()._fresh_nonterminal_thread_locked()
        except AppServerRpcError as error:
            factory = _ADAPTERS.get(self)
            if not (error.qualification_thread_unmaterialized is True
                    and (error.method, error.code) == ('thread/read', -32600)
                    and factory is not None and factory.server is self.server and _registered_live_profile(factory.spec)
                    and self.thread_response['thread'].get('historyMode') == qualification.HISTORY_MODE):
                raise
            self._pending_window_is_open_locked()
            return False

    def _registered_tool_projector(self):
        factory = _ADAPTERS.get(self)
        _need(factory is not None and factory.server is self.server,
              'Only the original adapter may observe finite reply evidence.')
        evidence = self.server.qualified_tool_evidence
        if evidence is None:
            return None
        return lambda turn, records, receipts, terminal: evidence.project(
            self.thread_id, turn, records, receipts, terminal)

    def _observe_forbidden_tool_activity(self, boundary):
        if self.server.qualified_tool_evidence is not None:
            # The descriptor-bound projector has already validated every
            # finite activity row against the original qualification transport.
            boundary = dict(boundary, trusted_tool_activity=[
                row for row in boundary.get('trusted_tool_activity', [])
                if not (row.get('registered_finite') is True
                        and row.get('tool') in ('finite_command', 'finite_poll'))])
        return super()._observe_forbidden_tool_activity(boundary)

    def _timed(self, name, action):
        try:
            if name == 'check':
                original_action = action
                def observe_then_wait():
                    result = original_action()
                    if result.get('decision') in {'continue', 'warn'}:
                        deadline = (self._materialization_deadline_ns / 1_000_000_000
                                    if self._session_boundary_baseline is None
                                    and self._materialization_deadline_ns is not None else None)
                        self.server.await_finite_progress(host_deadline=deadline)
                    return result
                action = observe_then_wait
            return super()._timed(name, action)
        except BaseException as failure:
            # Revoke before NativeControlTurn records the original failure and
            # before finalization/scratch persistence can block its cleanup.
            _observe_adapter_failure(self, failure)
            raise

    def _current_effective_boundary(self):
        factory = _ADAPTERS.get(self)
        _need(factory is not None, 'Only the original registered factory can bind the model task.')
        boundary = super()._current_effective_boundary()
        boundary['adapter']['registered_task'] = factory.model_task_binding()
        return boundary

    def final_summary(self):
        _require_summary_primary(self)
        summary = super().final_summary()
        if summary['turn_status'] == 'failed':
            blocker = provider_policy_blocker(
                self.server.notifications(self.thread_id, 'turn/completed'),
                thread_id=self.thread_id, turn_id=self.turn_id,
            )
            if blocker:
                summary['terminal_blockers'] = blocker
        return summary

    def _validate_effective_boundary(self, boundary):
        factory = _ADAPTERS.get(self)
        _need(factory is not None, "Only the registered factory can issue an adapter.")
        factory.guard()
        expected = factory.boundary
        _need(expected is not None and _snapshot(boundary) == expected, "Registered task/session/policy boundary changed.")
        _check_response(factory, boundary['thread_start']['request'], boundary['thread_response'])
        binding = factory.model_task_binding()
        _need(self.prompt.encode() == factory.model_task_bytes() and self.worktree == factory.host.worker,
              "Task or workspace identity differs from the original admission.")
        _need(boundary['adapter']['registered_task'] == binding
              and boundary['control_contract']['task_sha256'] == binding['model_task_sha256'],
              'The original admission, actual model task and native control binding differ.')

    def _record_complete_boundary_locked(self, boundary):
        observed = super()._record_complete_boundary_locked(boundary)
        self.server.requests.observe_trusted_terminal(self.thread_id, self.turn_id, observed)
        return observed


def is_registered_adapter(adapter):
    return type(adapter) is RegisteredAdapter


def require_adapter(adapter):
    _need(type(adapter) is RegisteredAdapter and adapter in _ADAPTERS, "An original registered adapter is required.")
    for name, (original, static) in native._METHODS.items():
        expected = _registered_adapter_method(name, original)
        method = getattr(adapter, name)
        actual = method if static else getattr(method, '__func__', None)
        _need(actual is expected, "Registered adapter methods changed.")
    _need(adapter.server is _ADAPTERS[adapter].server, "Registered transport identity changed.")


def observe_execution_failure(adapter, failure):
    """Revoke a registered invocation before original host failure persistence."""
    if not is_registered_adapter(adapter):
        return
    factory = _ADAPTERS.get(adapter)
    if factory is not None:
        factory.server._fail_transport(failure)


_VALIDATE = RegisteredAdapter._validate_effective_boundary
_RECORD_BOUNDARY = RegisteredAdapter._record_complete_boundary_locked
_TIMED = RegisteredAdapter._timed
_CURRENT_BOUNDARY = RegisteredAdapter._current_effective_boundary
_FINAL_SUMMARY = RegisteredAdapter.final_summary
_TOOL_PROJECTOR = RegisteredAdapter._registered_tool_projector
_FORBIDDEN_TOOLS = RegisteredAdapter._observe_forbidden_tool_activity
_FRESH_NONTERMINAL_THREAD = RegisteredAdapter._fresh_nonterminal_thread_locked


def _registered_adapter_method(name, original):
    return {'_validate_effective_boundary': _VALIDATE,
            '_fresh_nonterminal_thread_locked': _FRESH_NONTERMINAL_THREAD,
            '_registered_tool_projector': _TOOL_PROJECTOR,
            '_observe_forbidden_tool_activity': _FORBIDDEN_TOOLS,
            '_record_complete_boundary_locked': _RECORD_BOUNDARY,
            '_timed': _TIMED, '_current_effective_boundary': _CURRENT_BOUNDARY,
            'final_summary': _FINAL_SUMMARY}.get(name, original)


class RegisteredN1Factory:
    """One parent-selected operation. Construction grants no effect authority."""

    def __init__(self, capability, verifier, *, receipt, route, node_id, ledger, host, policy,
                 review_target=None, qualification_permit=None, production_guard=None):
        self.capability, self.verifier = capability, verifier
        require_maintenance_operation(capability, verifier=verifier)
        store = getattr(verifier._state_reader, '__self__', None)
        _need(type(store) is MaintenanceStateStore
              and getattr(verifier._claim, '__self__', None) is store,
              "The original verifier must bind one maintenance store.")
        self._store = store
        _need(capability.adapter_path == FACTORY_SOURCE, "The independently registered factory must select this source.")
        self.plan = capability.bound_plan()
        self.spec = json.loads(_snapshot(self.plan['registered_n1']))
        self.receipt = admitted._admission_snapshot(receipt)
        self.route, self.node_id, self.ledger, self.host = copy.deepcopy(route), node_id, ledger, host
        self.policy, self.policy_bytes = policy, _snapshot(policy.report)
        operation = capability.evidence()['operation']
        self.operation_id = operation['operation_id']
        self.dispatch_id = 'n1-' + hashlib.sha256(_snapshot({
            'operation_id': self.operation_id, 'state': str(host.state)})).hexdigest()
        self.host_records = configured_store()
        self.review_target = copy.deepcopy(review_target)
        self._review_target_bytes = _snapshot(review_target)
        self.dispatch_record_sha256 = self.return_record_sha256 = None
        self._model_selection = None
        self.boundary = self.server = self.adapter = None
        self.result = self.token = self.execution = None
        self._configured = False
        self._record_number = None
        self._started = False
        self._lock = threading.Lock()
        self._controlled_selected = False
        self._controlled_pending = None
        self._controlled_issued = None
        self._finite_approved_calls = set()
        self._host_bytes = admitted._host_snapshot(host)
        self._ledger_handles = admitted._ledger_handles(ledger)
        self._qualification_start = None
        self._provider_access_token = None
        self._production_live = self.spec.get(PRODUCTION_LIVE) is True
        self._production_owner = self._authorize_production(production_guard, operation, qualification_permit)
        self._production_guard = production_guard
        self._qualification_permit = copy.deepcopy(qualification_permit)
        self._qualification = self._authorize_qualification(self._qualification_permit, operation)
        self._managed_lease = self._managed_lifetime = None
        self._managed_login = self._select_managed_login()
        self._validate()
        admitted._require_primary(self.receipt)
        self._model_task = _model_task(self.receipt, self.spec, self.policy.report)
        self.home = _private(host.state / 'fake-server' / 'codex-home')
        _cold_spool(self.home, False)
        self.records = _private(host.state / 'records')
        self._identities = tuple(native._identity(path) for path in (host.state, host.worker, host.target, self.home, self.records))
        self._executables = (_file(self.spec['launcher']), _file(self.spec['executable']), _file(self.spec['validator']))
        for key, observed in zip(('launcher', 'executable', 'validator'), self._executables):
            _need(observed[1] == self.spec[key + '_sha256'], "Executable differs from independently registered bytes.")
        self._source = capability.read_adapter_source()

    @property
    def qualification(self):
        return self._qualification

    @property
    def production_live(self):
        return self._production_live

    def _authorize_production(self, guard, operation, qualification_permit):
        if not self.production_live:
            _need(guard is None, "A production guard requires signed registered production.")
            return None
        live_availability.require_registered_n1_live()
        _need(qualification_permit is None and self.review_target is None
              and qualification.MODEL_SELECTION not in self.spec and qualification.AUTHENTICATION not in self.spec,
              "Registered production requires an ordinary product operation without qualification authority.")
        owner = _production_guard_owner(guard)
        config = owner.config
        _need(self.verifier is owner.verifier is config.verifier and self.receipt == config.receipt
              and self.route == config.route and self.node_id == config.node_id
              and self.host is config.host and self.ledger is config.ledger and self.policy is config.policy
              and [self.plan, operation] == config.native_bundle[:2],
              "Registered production requires the original workflow's exact claimed operation and admission.")
        require_production_scope(self.spec, self.plan, operation, self.route)
        return owner

    def _authorize_qualification(self, permit, operation):
        if permit is None:
            if qualification.MODEL_SELECTION in self.spec:
                live_availability.require_n1_live()
                raise qualification.QualificationError('Qualification launch requires a signed permit.')
            return None
        _need(self.review_target is None, "Qualification cannot select a peer-review dispatch.")
        qualification.require_model_selection(self.spec, self.plan, operation)
        authority = qualification.verify_qualification_permit(permit, self.capability, self.verifier)
        _disjoint([qualification.campaign_directory(), self.host.worker, self.host.target,
                   self.host.state, self.ledger.root, self._store.directory, self.host_records.state_root])
        return authority

    def _select_managed_login(self):
        qualification.require_authentication_selection(self.spec)
        if self.production_live:
            mount = self._production_owner._worker_login
            _need(type(mount) is qualification.WorkerLoginMount,
                  "Registered production requires the original configured worker login.")
            return mount
        if qualification.AUTHENTICATION not in self.spec:
            return None
        _need(self.qualification is not None, "Managed login requires signed qualification.")
        home = native._path(qualification.managed_login_home())
        _disjoint([home, qualification.campaign_directory(), self.host.worker, self.host.target,
                   self.host.state, self.ledger.root, self._store.directory, self.host_records.state_root])
        return qualification.ManagedLoginMount(home)

    def appserver_home(self):
        return self.home if self._managed_login is None else qualification.LOGIN_MOUNT

    def _validate_spec_fields(self, spec, fields):
        if self.qualification is not None:
            _need(set(spec) - {qualification.AUTHENTICATION} == fields | {qualification.MODEL_SELECTION, 'finite_tool_mode'}
                  and spec['finite_tool_mode'] == 'captured-live-host-tools',
                  "Qualification requires the signed live finite tool mode.")
        elif self.production_live:
            _need(set(spec) - {'work_kind', 'escalation_reason'} == fields | {PRODUCTION_LIVE, 'finite_tool_mode'}
                  and spec['finite_tool_mode'] == finite_calls.LIVE_CAPTURE_MODE,
                  "Registered production requires the signed live finite tool mode.")
        else:
            _need(set(spec) == fields or (set(spec) == fields | {'finite_tool_mode'}
                  and spec['finite_tool_mode'] == 'captured-host-tools'), "Unsupported factory input fields.")

    def _validate(self):
        spec = self.spec
        _profile(spec)
        fields = {'launcher', 'executable', 'validator', 'model', 'provider', 'effort', 'thread_start',
                           'profile_readback', 'pre_effect', 'command', 'expected_token', 'configuration_pins',
                           'admission_sha256', 'validation_policy', 'max_steps', 'purpose', 'implementation_sha256',
                           'configuration_files', 'executable_sha256', 'launcher_sha256', 'validator_sha256', 'custody'}
        self._validate_spec_fields(spec, fields)
        _need(matches_custody(spec['custody'], self.host, self.ledger),
              "Registered custody store, workspace or target binding differs.")
        _configuration(spec, self.host.worker)
        _need(spec['purpose'] == 'local-engineering', "External execution-purpose disclosure/adjudication is not wired.")
        _need(0 < len(self.receipt.request_bytes) <= native.MAX_TASK_BYTES, "The original task byte bound is required before startup.")
        _need(type(spec['max_steps']) is int and 0 < spec['max_steps'] <= native.MAX_STEPS, "The original finite step bound is required.")
        _need(spec['admission_sha256'] == admission._receipt_sha256(self.receipt), "Whole-route admission differs from registered authority.")
        _need(spec['validation_policy'] == self.policy.report, "Only independently registered validation is supported.")
        execution = json.loads(self.receipt.execution_bytes)
        _need(execution['model'] == spec['model'] and execution['provider'] == spec['provider']
              and execution['effort'] == spec['effort'], "Admitted execution identity differs.")
        _need(execution['options'] == {'registered_n1': {k: v for k, v in spec.items() if k != 'admission_sha256'}},
              "Whole-workflow options must bind the actual registered specification.")
        _need(type(self.host) is native.OfflineN1Host and self.host._observe() == self.host._initial, "Original current host required.")
        require_private_roots(self._protected_roots(), visible_paths=self._visible_mount_sources())
        self.host_records.assert_worker_roots_excluded(self._worker_writable_roots())
        self._check_review_target()
        _private(self.host.state)
        _disjoint([self.host.state, self.host.worker, self.host.target,
                   self.ledger.root, self._store.directory])
        _need(len(self.policy.report['outputs']) == 1, "The initial registered factory supports one declared output.")
        _need(type(spec['command']) is str and 0 < len(spec['command']) <= 4096, "Bounded exact command required.")
        native._pins(spec['configuration_pins'])

    def guard(self):
        require_private_roots(self._protected_roots(), visible_paths=self._visible_mount_sources())
        self.host_records.assert_worker_roots_excluded(self._worker_writable_roots())
        _need(_snapshot(self.review_target) == self._review_target_bytes,
              "The protected review dispatch target changed.")
        self._check_review_target()
        _need(admitted._host_snapshot(self.host) == self._host_bytes, "Original host binding changed.")
        admitted._check_ledger(self.ledger, self._ledger_handles, self.host)
        _need(self.host._observe() == self.host._initial, "Current repository state drifted before a registered effect.")
        require_maintenance_operation(self.capability, verifier=self.verifier, plan=self.plan,
            runtime_scope={'workspace': str(self.host.worker), 'model': self.spec['model'], 'role': 'product',
                           'write_paths': [entry['path'] for entry in self.policy.report['outputs']]})
        _need(self.spec == self.plan['registered_n1'] and _snapshot(self.policy.report) == self.policy_bytes,
              "Registered policy or input drift.")
        _need(self.capability.read_adapter_source() == self._source, "Registered factory source drift.")
        _need(implementation_sha256() == self.spec['implementation_sha256'], "Registered host import image drift.")
        _need(tuple(native._identity(path) for path in (self.host.state, self.host.worker, self.host.target, self.home, self.records))
              == self._identities, "Registered workspace or custody directory changed.")
        _need(tuple(_file(self.spec[key]) for key in ('launcher', 'executable', 'validator')) == self._executables,
              "Registered executable drift.")
        _need(admission._receipt_sha256(self.receipt) == self.spec['admission_sha256'], "Registered admission changed.")
        _need(matches_custody(self.spec['custody'], self.host, self.ledger) and self.node_id == self.receipt.node_id
              and _snapshot(self.route) == self.receipt.route_input_bytes, "Registered custody or route replay differs.")
        self._require_model_task()
        if self._configured:
            self._check_configuration()
        if self.server is None:
            _cold_spool(self.home, self._configured)

    def _require_model_task(self):
        _need(type(self._model_task) is bytes
              and self._model_task == _model_task(self.receipt, self.spec, self.policy.report),
              'The model task changed from its original admitted inputs.')

    def model_task_bytes(self):
        self._require_model_task()
        return self._model_task

    def model_task_binding(self):
        return {'projection_version': 1,
                'original_request_sha256': hashlib.sha256(self.receipt.request_bytes).hexdigest(),
                'model_task_sha256': hashlib.sha256(self.model_task_bytes()).hexdigest()}

    def _protected_roots(self):
        roots = (self.host.target, self.host.state, self.ledger.root, self._store.directory,
                 self.host_records.root, self.host_records.audit_file)
        if self.qualification is not None:
            roots = (*roots, qualification.campaign_directory())
        if self._managed_login is not None:
            roots = (*roots, *self._managed_login.protected_roots())
        if self._production_owner is not None:
            roots = (*roots, *self._production_owner.config._project_roots())
        return roots

    def _worker_writable_roots(self):
        return (self.host.worker, self.host.state / 'fake-server' / 'codex-home')

    def _check_review_target(self):
        target = self.review_target
        if target is None:
            return
        _need(type(target) is dict and set(target) == {'dispatch_id', 'return_sha256', 'evaluation_sha256'},
              "A review dispatch requires its exact return and evaluation target.")
        _need(type(target['evaluation_sha256']) is str
              and re.fullmatch('[0-9a-f]{64}', target['evaluation_sha256']) is not None,
              "A review dispatch requires an exact evaluation digest.")
        self.host_records.require_return(target['dispatch_id'], target['return_sha256'])
        _need(self.host_records.require_dispatch(target['dispatch_id'])['dispatch_role'] == 'executor',
              "A review dispatch must target an original executor return.")

    def record_dispatch(self, session_id):
        """Persist the checked actual thread identity before the first task turn."""
        from cwo_core.peer_review_identity import registered_review_model

        self.guard()
        _need(type(self) is not RegisteredN1Factory or self.qualification is None,
              "Qualification dispatch evidence stays in disposable worker custody.")
        registered = registered_review_model(self.spec['provider'], self.spec['model']) or {}
        dispatch, metadata = ({}, {}) if self._production_owner is None else self._production_owner._delegation_dispatch()
        _need(not self.production_live or self._model_selection is not None, "The admitted model selection is missing.")
        if self._model_selection is not None:
            metadata['model_selection'] = self._model_selection
        self.dispatch_record_sha256 = self.host_records.write_dispatch(
            dispatch_id=self.dispatch_id,
            dispatch_role='peer-review' if self.review_target is not None else 'executor',
            provider=self.spec['provider'], model_family=registered.get('model_family'),
            model_id=self.spec['model'], reasoning_effort=self.spec['effort'], session_id=session_id,
            request_sha256=hashlib.sha256(self.receipt.request_bytes).hexdigest(),
            review_target=self.review_target,
            evaluation_metadata={'peer_review_required': True, 'dispatch_mode': 'registered-native-n1',
                                 'registered_task': self.model_task_binding(), **metadata},
            **dispatch,
        )

    def _record_qualification_dispatch(self, session_id, response):
        self.guard()
        self.require_qualification_rpc()
        self.record('qualification-dispatch', {'session_id': session_id,
            'selection': self.spec[qualification.MODEL_SELECTION],
            'actual_readback': {key: response[key] for key in (
                'model', 'modelProvider', 'reasoningEffort', 'serviceTier')},
            'operation_sha256': self.capability.operation_sha256,
            'start': self._qualification_start})

    def _visible_mount_sources(self):
        scripts = Path(__file__).resolve().parents[2]
        return (scripts, scripts.parent / 'policy', scripts.parent / 'schemas')

    def require_effect(self):
        self.require_launch_selection()
        attempt_id = admitted._intent(self.ledger, self.receipt)
        admission._graph_state(self.receipt, {}, self.ledger, attempt_id)
        self.guard()

    def require_launch_selection(self):
        if self.production_live:
            live_availability.require_registered_n1_live()
            guard = self._production_guard
            owner = _production_guard_owner(guard)
            _need(owner is self._production_owner and owner.factory is self and owner._worker_login is self._managed_login,
                  "Registered production requires the original workflow's retained factory.")
            guard(self)
        elif self.qualification is None:
            live_availability.require_n1_live()
            _need(qualification.MODEL_SELECTION not in self.spec, "Qualification requires its signed permit.")
        else:
            self._require_qualification_selection()

    def _require_qualification_selection(self):
        _need(qualification.MODEL_SELECTION in self.spec, "Qualification requires its signed model selection.")
        request = qualification.verify_qualification_permit(self._qualification_permit, self.capability, self.verifier)
        _need(request == self.qualification, "Qualification permit custody changed.")
        qualification.require_available(request, self._qualification_start)

    def require_qualification_rpc(self):
        _need(self.qualification is not None and self._qualification_start is not None,
              "The original qualification start receipt is required for model RPCs.")
        self.require_launch_selection()

    def require_production_rpc(self, server):
        try:
            _need(self.production_live and type(server) is _RegisteredServer and self.server is server
                  and server.factory is self and server.lifetime.provider_network is not None
                  and server.lifetime.receipt is not None and server.lifetime.process is server.process,
                  "Registered production requires the original owned transport receiver.")
            self.require_effect()
        except Exception as failure:
            raise live_availability.NativeLiveUnavailable('native-registered-production-authorization-unavailable') from failure

    def record_qualification_start(self):
        if self.qualification is not None:
            _need(self._qualification_start is None, "Qualification already started this worker.")
            self._qualification_start = qualification._campaign_start(self.qualification)

    def _check_configuration(self):
        for name, expected in self.spec['configuration_files'].items():
            _need(native._read(self.home, name, 32768) == expected.encode(), "Registered configuration bytes changed.")

    def _provision_configuration(self):
        for name, data in self.spec['configuration_files'].items():
            path = self.home / name
            if path.parent != self.home:
                path.parent.mkdir(mode=0o700)
            native._write_new(path, data.encode(), 0o400)
            native._sync(path.parent)
        self._configured = True
        self._check_configuration()
        if self._managed_login is not None:
            self._managed_login.prepare(self.home)

    def record(self, stage, observation):
        directory = self.records / 'transport-observations'
        if not directory.exists():
            directory.mkdir(mode=0o700)
            native._sync(self.host.state)
        # Directory enumeration may wait on storage. It is only an initial
        # observation; the shared lock serializes the actual number claim.
        initial_count = len(list(directory.iterdir())) if self._record_number is None else None
        with _LOCK:
            if self._record_number is None:
                self._record_number = initial_count
            number = self._record_number
            _need(number < 256, "Transport observation bound exceeded.")
            self._record_number += 1
        # Reserve once, then persist outside the shared numbering lock. A
        # blocked approval observation must not hold retained-child termination records.
        native._write_new(directory / ('observation-%04d.json' % number),
                          _snapshot({'stage': stage, 'observation': observation}), 0o400)
        native._sync(directory)

    def _thread_start_parameters(self):
        params = dict(self.spec['thread_start'], model=self.spec['model'],
                      allowProviderModelFallback=False, cwd=str(self.host.worker),
                      runtimeWorkspaceRoots=[str(self.host.worker)])
        mode = self.spec.get('finite_tool_mode')
        if mode in finite_calls.CAPTURE_MODES:
            params.update(finite_calls.RegisteredFiniteToolCalls.thread_parameters(
                live_capture=mode == finite_calls.LIVE_CAPTURE_MODE))
        if _registered_live_profile(self.spec):
            params.update(qualification.thread_selectors())
        return params

    def _preflight_qualification_thread(self):
        self.guard()
        method = 'thread/start'
        # The transport assigns the wire request ID and checks the resulting frame again.
        payload = {'id': 0, 'method': method, 'params': self._thread_start_parameters()}
        frame, binding = _prepare_native_frame(payload, method)
        _checked_native_frame(binding, frame, None, method)

    def _require_finite_capture(self, mode):
        self.guard()
        server = self.server
        _need(self.spec.get('finite_tool_mode') == mode
              and server is not None and server.finite_tools is not None
              and server.transport_failure is None and server.connection_epoch_sha256 is not None
              and server.lifetime.receipt is not None and server.lifetime.birth is not None
              and server.lifetime.process is server.process,
              "No protected original finite capture selection is active.")

    def require_finite_fake_capture(self):
        """Require the signed local fake-server catalog selection."""
        self._require_finite_capture(finite_calls.FAKE_CAPTURE_MODE)

    def require_finite_live_capture(self):
        """Require the signed live selection and original app-server."""
        _need(_registered_live_profile(self.spec) and type(self.server) is _RegisteredServer,
              "Live finite capture requires the original registered live selection.")
        self.require_launch_selection()
        self._require_finite_capture(finite_calls.LIVE_CAPTURE_MODE)

    def decide_finite_tool(self, tool, params):
        """Fresh protected decision for each actual dynamic command or poll."""
        self.require_effect()
        server = self.server
        producer = None if server is None else server.finite_tools
        call = params.get('callId') if type(params) is dict else None
        if (self.spec.get('finite_tool_mode') not in finite_calls.CAPTURE_MODES
                or producer is None or producer.state not in {'registered', 'active'}
                or type(call) is not str or call in self._finite_approved_calls
                or len(self._finite_approved_calls) >= 256 or tool != params.get('tool')
                or not self._finite_tool_shape(params)):
            raise native.OfflineHostError('No fresh source-approved finite tool decision is available.')
        self.record('finite-tool-decision', {'operation': self.operation_id,
            'call': call, 'tool': tool,
            'decision': 'route-to-byte-gate' if tool == 'finite_poll' else 'accept',
            'epoch': server.connection_epoch_sha256})
        with server.requests.lock:
            if not producer._current(params):
                raise native.OfflineHostError('Finite tool decision expired before issuance.')
            self._finite_approved_calls.add(call)
        return finite_calls.issue_finite_tool_decision(self, tool, params)

    def _finite_tool_shape(self, params):
        tool, args = params.get('tool'), params.get('arguments')
        if tool == 'finite_command':
            return args == {'command': self.spec['command']}
        if tool == 'finite_poll':
            return (type(args) is dict and set(args) == {'commandCallId', 'chars'}
                    and type(args['chars']) is str and len(args['chars'].encode('utf-8')) <= 4096
                    and self.server.finite_tools.command_call_id == args['commandCallId'])
        return False

    def _make_adapter(self, response):
        output = self.policy.report['outputs'][0]['path']
        adapter = RegisteredAdapter(self.server, response, prompt=self.model_task_bytes().decode(),
            expected_token=self.spec['expected_token'], worktree=self.host.worker, mutable=True,
            expected_mutation=output, record_dir=self.records, campaign_live_route=False)
        self.adapter = adapter
        _ADAPTERS[adapter] = self
        control = build_control_turn_contract(state_file=str(self.records / 'worker-state.json'),
            agent_id=adapter.thread_id, control_turn_id=self.operation_id,
            task_sha256=hashlib.sha256(self.model_task_bytes()).hexdigest(), poll_interval_ms=500)
        # This boundary binds the original *actual* planner result and claimed
        # operation. No serialized success flag stands in for an admission.
        sources = {'planned_child': json.loads(self.receipt.selected_node_bytes),
                   'runtime_child': self.capability.evidence(), 'pool_contract': json.loads(self.receipt.plan_bytes),
                   'control_contract': control, 'predispatch_proof': json.loads(self.receipt.aggregate_context_bytes),
                   'writable_roots': [str(self.host.worker)]}
        adapter._effective_boundary_sources = sources
        self.boundary = _snapshot(adapter._current_effective_boundary())
        adapter._effective_boundary = json.loads(self.boundary)
        adapter._effective_boundary_sha256 = canonical_sha256(adapter._effective_boundary)
        require_adapter(adapter)
        return adapter, control

    def _effect(self, request, execution, allowance, _report):
        _need(request == self.receipt.request_bytes and execution == json.loads(self.receipt.execution_bytes)
              and allowance == json.loads(self.receipt.amounts_bytes), "Original admission invocation binding differs.")
        attempt_id = admitted._intent(self.ledger, self.receipt)
        self.guard()
        if self._model_selection is not None:
            self.record('model-selection', {'attempt_id': attempt_id, 'dispatch_id': self.dispatch_id,
                                            'model_selection': self._model_selection})
        try:
            report = self.host.run_registered(self)
        except native.OfflineHostError as failure:
            self.execution = getattr(failure, 'native_report', None)
            raise
        self.execution = report
        _need(report['status'] == 'artifact-ready', report.get('error') or 'Native artifact unavailable.')
        self.record_native_return(report)
        try:
            self.token = validation.validate_artifact(self.host, report, self.host._initial['target'], self.policy)
        except validation.ValidationError as primary:
            if not self._controlled_selected or not self._known_output_rejection(report, primary):
                raise
            self._controlled_pending = (primary, _snapshot(report), self.server.lifetime.termination,
                                        admitted._intent(self.ledger, self.receipt))
            return admission.ledger_api.EffectResult('failed')
        self._isolated_validation(report)
        return admission.ledger_api.EffectResult('completed')

    def record_native_return(self, report):
        # The host's durable N1 report is the native return surface. Bind its
        # exact bytes before validation can produce any authorization.
        return_bytes = native._read(self.host.state, 'operation.json', native.MAX_RECORD_BYTES)
        _need(json.loads(return_bytes) == report, "The received native return differs from host custody.")
        if type(self) is RegisteredN1Factory and self.qualification is not None:
            self.record('qualification-return', {'return_sha256': hashlib.sha256(return_bytes).hexdigest()})
            return
        if self._model_selection is not None:
            self._record_model_completion(report['summary'], return_bytes)
        if self.review_target is None:
            selection = self._model_selection
            if selection is not None and (selection['role'], selection['source']) == ('sol', 'overlay'):
                self._observe_worker_completion(report['summary'], return_bytes)
            self.return_record_sha256 = record_received_return(self.host_records, self.dispatch_id, return_bytes)
        else:
            entries = report['artifact']['files']
            _need(len(entries) == 1, "A peer-review native return must contain one exact structured decision.")
            entry = entries[0]
            peer_bytes = native._immutable_read(self.host.state / 'artifact', entry['blob'], native.MAX_FILE_BYTES)
            _need(len(peer_bytes) == entry['size'] and hashlib.sha256(peer_bytes).hexdigest() == entry['sha256'],
                  "The peer-review native decision bytes differ from the captured artifact.")
            self.return_record_sha256 = record_received_return(self.host_records, self.dispatch_id, peer_bytes)

    def _record_model_completion(self, summary: Mapping[str, Any], return_bytes: bytes) -> None:
        selection = self._model_selection
        if selection is None or summary.get('turn_status') != 'completed' or summary.get('model_exact') is not True:
            return
        self.record('model-selection-confirmed', {'dispatch_id': self.dispatch_id,
                    'dispatch_record_sha256': self.dispatch_record_sha256,
                    'return_sha256': hashlib.sha256(return_bytes).hexdigest(),
                    'model_selection': {**selection, 'verification_status': 'confirmed'}})

    def _observe_worker_completion(self, summary: Mapping[str, Any], return_bytes: bytes) -> None:
        selection = self._model_selection
        boundary = summary['session_boundary']
        _need(selection is not None and summary['turn_status'] == 'completed' and summary['model_exact'] is True
              and summary['reroute_count'] == 0 and boundary['attested_models'] == [selection['model']]
              and boundary['attested_efforts'] == [selection['effort']],
              'The registered native worker completion does not attest its selected model and effort.')
        returned = hashlib.sha256(return_bytes).hexdigest()
        confirmation = {'verification_status': 'confirmed', 'session_id': summary['thread_id'],
            'turn_id': summary['turn_id'], 'model': boundary['attested_models'][0], 'effort': boundary['attested_efforts'][0],
            'boundary_sha256': boundary['boundary_sha256'], 'return_sha256': returned}
        dispatch = self.host_records.require_dispatch(self.dispatch_id)
        if dispatch.get('stage') == 'observed':
            _need(self.dispatch_record_sha256 in (dispatch['_record_sha256'], dispatch['prepared_record_sha256'])
                  and dispatch['observation_sha256'] == returned
                  and dispatch['evaluation_metadata'].get('model_confirmation') == confirmation,
                  'The prior registered native completion differs from the host observation.')
            self.dispatch_record_sha256 = dispatch['_record_sha256']
            return
        self.dispatch_record_sha256 = self.host_records.write_observed_dispatch(
            self.dispatch_id, prepared_record_sha256=self.dispatch_record_sha256, observation_sha256=returned,
            provider=self.spec['provider'], model_family='gpt', model_id=confirmation['model'],
            reasoning_effort=confirmation['effort'], session_id=confirmation['session_id'],
            evaluation_metadata={'model_confirmation': confirmation},
        )

    def select_controlled_failure(self):
        """Protected parent opt-in before invocation; no old failure is relabelled."""
        self.guard()
        with self._lock:
            _need(not self._started and not self._controlled_selected,
                  "Controlled failure selection requires a fresh original factory.")
            self._controlled_selected = True

    def _known_output_rejection(self, report, primary):
        """Fresh immutable comparisons, healthy archive and same-handle closure."""
        if not self._closed_ready_report(primary):
            return False
        observed = primary.report
        if (observed.get('offline_validation_complete') is not False
                or len(observed.get('host_checks', [])) < 2
                or len(observed.get('errors', [])) != 1
                or not any(entry.get('passed') is False for entry in observed.get('files', []))):
            return False
        try:
            binding = validation._inputs(self.host, report, self.host._initial['target'], self.policy)
            validation._check(self.host, binding)
            outputs = validation._blobs(self.host, report)
            policy = self.policy.report['outputs']
            comparisons = [validation._compare(entry, data) for entry, (_path, data) in zip(policy, outputs)]
            return (self.host._load() == report and len(comparisons) == len(policy)
                    and any(entry['passed'] is False for entry in comparisons)
                    and observed['files'] == comparisons)
        except (OSError, ValueError, TypeError, KeyError):
            return False

    def _closed_ready_report(self, primary):
        server = self.server
        if server is None or type(primary) is not validation.ValidationError:
            return False
        return (self._transport_archive_ready(server)
                and (server.finite_tools is None
                     or server.finite_input.cleanup_phase() in ('unselected', 'contained'))
                and self.token is None)

    @staticmethod
    def _transport_archive_ready(server):
        lifetime = server.lifetime
        termination = lifetime.termination
        observation = lifetime.observation_snapshot()
        return (server.archived and server.transport_failure is None
                and not observation[1] and not observation[2] and not observation[3]
                and server.requests.closed and lifetime.contained
                and lifetime.termination_recorded
                and lifetime.namespace_handle is None
                and type(termination) is dict and termination.get('child_exit_confirmed') is True
                and termination.get('child_reaped') is True)

    def _prepare_registered_adapter(self):
        self.require_effect()
        _need(not self.production_live or self._managed_lease is not None,
              "Registered production requires the original worker login lease before configuration.")
        self.record('startup-intent', {'operation': self.operation_id, 'admission': admission._receipt_sha256(self.receipt),
            'execution': json.loads(self.receipt.execution_bytes), 'allowance': json.loads(self.receipt.amounts_bytes)})
        self._provision_configuration()
        # AppServer reads HOME from the process environment before constructing
        # its child. The requested home is supplied by our own initialize wrapper.
        self.server = _RegisteredServer(self)
        response = self.server.start_registered_thread()
        return self._make_adapter(response)

    def _cleanup_owned(self, primary):
        if self.server is not None:
            self.server.requests.close()
            self.server.finite_input.close(primary)
            self.server.lifetime.cleanup_failure(primary)

    def _isolated_validation(self, report):
        outputs = validation.consume_validated(self.host, self.token, report, self.host._initial['target'], self.policy)
        data = _snapshot({'policy': self.policy.report, 'outputs': [[name, value.hex()] for name, value in outputs]})
        lifetime = _Containment(self, validator=True)
        try:
            process = lifetime.launch([self.spec['validator'], '-I', '-S', '-c', _VALIDATOR], None)
            output, _errors = process.communicate(data.decode(), timeout=10)
            lifetime.terminate()
            _need(process.returncode == 0 and output == 'validated\n', "Fresh credentialless deterministic validation failed.")
        except BaseException as primary:
            lifetime.cleanup_failure(primary)
            raise
        self.record('validated', {'artifact': report['artifact']['sha256'], 'policy': self.policy.report})

    def _selected_access_token(self, provider_access_token):
        if provider_access_token is not None:
            _need(self.qualification is not None, "Provider credential attachment requires signed qualification.")
            _need(self._managed_login is None, "Only one authentication mode may apply to an original launch.")
            return provider_network.personal_access_token_bytes(provider_access_token)
        return None

    def _claim_run(self, provider_access_token):
        provider_access_token = self._selected_access_token(provider_access_token)
        self.require_launch_selection()
        with self._lock:
            if self._started:
                _need(provider_access_token is None, "Provider credentials apply to one original launch only.")
                _need(self.result is not None, "Unknown execution requires reconciliation, never redispatch.")
                self.guard()
                return False
            if _registered_live_profile(self.spec):
                self._preflight_qualification_thread()
            if self._managed_login is not None:
                self._managed_lease = self._managed_login.claim()
            self._provider_access_token = provider_access_token
            self._started = True
            return True

    def _retire_managed_login(self, primary):
        if self._managed_lease is None:
            return
        lifetime = self._managed_lifetime
        try:
            _need(lifetime is None or not lifetime._managed_mount_started or lifetime.contained,
                  "The original managed login namespace remains unresolved.")
            self._managed_login.retire()
            self._managed_login.release(self._managed_lease)
            self._managed_lease = None
        except BaseException as failure:
            if primary is None:
                self.result = None
                raise
            admission.ledger_api.add_failure_note(primary, "Managed login retirement failed: " + type(failure).__name__)

    def _take_provider_access_token(self):
        token, self._provider_access_token = self._provider_access_token, None
        return token

    def _capture_model_selection(self) -> None:
        if self.production_live:
            self._model_selection = capture_worker_selection(self.spec['model'], self.spec['effort'],
                                                             escalation_reason=self.spec.get('escalation_reason'))

    def run(self, *, provider_access_token=None):
        """Run once. Signed qualification can accept a trusted embedder's access token."""
        if not self._claim_run(provider_access_token):
            return self.result
        del provider_access_token
        primary = None
        try:
            self.guard()
            self._capture_model_selection()
            result = admission.invoke_offline(self.receipt, self.route, self.node_id,
                ledger=self.ledger, effect=self._effect, observer=self._observer)
            if self._controlled_pending is not None:
                primary, report_bytes, termination, attempt_id = self._controlled_pending
                attempt = result['attempt']
                _need(attempt['attempt_id'] == attempt_id and attempt['state'] == 'terminal'
                      and attempt['outcome'] == 'failed' and attempt['charge'] == attempt['amount']
                      and self.execution is not None and _snapshot(self.execution) == report_bytes
                      and self.server.lifetime.termination is termination
                      and self._known_output_rejection(self.execution, primary),
                      "Controlled failure settlement or immutable closure changed.")
                self._controlled_issued = (primary, attempt_id, attempt['reservation_id'], report_bytes,
                                           termination, self.capability, self.verifier, self.receipt)
                raise primary
            _need(self.token is not None and self.execution is not None, "An original issued validated artifact is required.")
            self.server.close()
            self.server.finite_input.lifecycle.original_output_event('published')
            _ADAPTERS.pop(self.adapter, None)
            self.result = result
            return result
        except BaseException as failure:
            primary = failure
            if self.server is not None:
                self.server.finite_input.lifecycle.original_output_event('revoked')
                self.server.requests.close()
                self.server.lifetime.cleanup_failure(primary)
                try:
                    self.server.close()
                except BaseException as secondary:
                    admission.ledger_api.add_failure_note(primary, 'Transport cleanup failed: ' + type(secondary).__name__)
            if self.adapter is not None:
                _ADAPTERS.pop(self.adapter, None)
            raise
        finally:
            self._provider_access_token = None
            self._retire_managed_login(primary)

    def _observer(self, report):
        # A real observer is persisted by InvocationLedger before the effect.
        _need(type(report) is dict, "The original invocation observation is required.")

    def issued_artifact(self):
        _need(self.qualification is None, "Qualification output stays in disposable worker custody.")
        _need(self.result is not None and self.token is not None, "No accepted output is available.")
        self.guard()
        validation.consume_validated(self.host, self.token, self.execution, self.host._initial['target'], self.policy)
        return self.host, self.token, self.execution, self.host._initial['target'], self.policy

    def controlled_failure(self, primary=None):
        """Observe this factory's issued failed terminal; a report grants nothing."""
        issued = self._controlled_issued
        _need(self._issued_failure_current(issued, primary),
              "No issued original controlled validation failure is available.")
        self.guard()
        attempt = self.ledger.attempt(issued[2])
        _need(attempt['attempt_id'] == issued[1] and attempt['state'] == 'terminal' and attempt['outcome'] == 'failed'
              and attempt['charge'] == attempt['amount']
              and attempt['admission_sha256'] == admission._receipt_sha256(self.receipt),
              "Original failed attempt or full charge changed.")
        return {'operation': self.operation_id, 'attempt_id': issued[1],
                'admission_sha256': admission._receipt_sha256(self.receipt),
                'execution_sha256': hashlib.sha256(issued[3]).hexdigest(),
                'outcome': 'failed', 'charge': copy.deepcopy(attempt['charge'])}

    def _issued_failure_current(self, issued, primary):
        if issued is None or (primary is not None and primary is not issued[0]):
            return False
        if (not self._controlled_selected or not self._started or self.result is not None
                or self.capability is not issued[5] or self.verifier is not issued[6]
                or self.receipt is not issued[7] or self.token is not None
                or self.execution is None or self.server is None):
            return False
        return (_snapshot(self.execution) == issued[3]
                and self.server.lifetime.termination is issued[4]
                and self._known_output_rejection(self.execution, issued[0]))


_FACTORY_METHODS = method_table(RegisteredN1Factory)


def _require_launch_selection(factory):
    if type(factory) is RegisteredN1Factory:
        RegisteredN1Factory.require_launch_selection(factory)
    else:
        live_availability.require_n1_live()


def _record_appserver_start(factory, role):
    if role == 'appserver' and type(factory) is RegisteredN1Factory:
        RegisteredN1Factory.record_qualification_start(factory)


def _qualification_operation_metadata(factory):
    if type(factory) is RegisteredN1Factory and factory.qualification is not None:
        return {'cwo_bead': qualification.CAMPAIGN, 'cwo_mission': qualification.CAMPAIGN,
                'cwo_control_turn': factory.operation_id}
    return None


def require_factory(factory, host):
    require_original_methods(factory, RegisteredN1Factory, _FACTORY_METHODS)
    _need(factory.host is host, "The original registered host identity is required.")
    factory.require_effect()


# Registered pool preparation shares the executable metadata and digest check.
snapshot_registered_executable = _file
