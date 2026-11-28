"""Completed local reviews into existing adjudication, hold-clearance and risk validators.

Bootstrap owns the exact candidate, task, support and designated review tickets.
Only the original registered HTTP host can supply completions. These cooperative
in-process observations authenticate neither a live reviewer nor hostile hosts.
All public invocation flags remain disabled; no effect is launched here.
"""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

import qualified_adjudication as qualified
import qualified_risk_use as risk_use
import prepare_risk_narrowing as narrowing
import validate_run_readiness_plan as readiness
import prepare_delivery_closure as delivery
from cwo_core import adjudication_binding as binding
from cwo_core import adjudication_source as source
from cwo_core.supervision import completed_adjudication as _completed
from cwo_core.supervision import registered_review
from cwo_core.supervision.completed_adjudication import (
    CompletedAdjudicationControl as CompletedAdjudicationControl,
    adjudication_basis as adjudication_basis,
)
from prepare_hold_clearance import use_evidence

review = registered_review
_decision = _completed._decision
_host = _completed._host
_need = _completed._need
_pin_review = _completed._pin_review
_record_host_source = _completed._record_host_source
_completed_adjudicator = _completed._completed_adjudicator


def _publish(root, name, raw):
    _need(binding.path_components(name) == (name,), 'Observed output requires a single relative filename.')
    with (root / name).open('xb') as stream:
        stream.write(raw)
    (root / name).chmod(0o444)


def _metadata(observed):
    value = binding._parse(observed.result_bytes)
    wire = binding._parse(observed.binding_bytes)
    envelope, selected = wire['envelope'], wire['selected']
    metadata = dict(qualified.METADATA_DEFAULTS)
    metadata.update(wire['evaluation_requirements'])
    for name in ('share_boundary', 'job_description_label', 'local_profile', 'model_profile',
                 'expected_return_language'):
        metadata[name] = envelope[name]
    metadata.update(dispatch_mode=selected['dispatch_mode'],
        local_response_truncated=value['response_truncated'],
        local_finish_reasons=value['finish_reasons'],
        local_reasoning_malformed=value['reasoning_malformed'],
        local_completion_status=value['completion_status'],
        local_usable_final_content=value['usable_final_content'],
        local_expected_response_contract=wire['base_transport'].get('response_contract'),
        local_response_contract=value.get('response_contract'),
        local_response_contract_status=value.get('response_contract_status'),
        local_response_model_status=value['response_model_status'],
        local_model_preflight_status=(value['model_preflight'] or {}).get('status'),
        local_http_status=value['status_code'])
    return binding._json(metadata)


def source_basis(expected, task=None):
    """Pre-submission scope; the packet digest is derived from the actual request."""
    context = asdict(expected)
    context.pop('packet_sha256')
    scope = None if task is None else {key: value for key, value in narrowing._task_record(task).items()
                                      if key != 'context'}
    return binding._json({'purpose': 'observed-evidence-source', 'context': context, 'task_scope': scope})


def _delivery_basis(observation, expected, request):
    if observation is None:
        _need(not any(item['id'] == 'cwo-delivery-observations' for item in request['sources']),
              'Original final review requires its issued original delivery observation.')
        return None
    basis = delivery.final_review_basis(observation)
    context = dict(task=expected.task, scope=expected.scope, candidate=expected.candidate)
    _need(binding._parse(basis)['context'] == context,
          'Final delivery review must concern the independently declared baseline and candidate.')
    required = {'id': 'cwo-delivery-observations', 'text': basis.decode('utf-8')}
    _need(request['sources'].count(required) == 1,
          'Original final review request must contain the exact complete delivery observations.')
    return basis


class WorkflowSource:
    """Publish one exact original completion under independently declared scope.

    ExpectedContext is bootstrap configuration, never taken from output labels.
    Its dispatch/task/executor/packet identities must join the actual request.
    Optional task scope is an original TaskExpectation, not submitted JSON.
    """

    def __init__(self, root: Path, host, completion, expected, *, return_path, dispatch_path, task=None,
                 delivery_observation=None):
        self.root, self.host, self.completion = root.absolute(), _host(host), completion
        self.expected = expected
        self.observed = host.observe_completion(completion)
        self.return_path, self.dispatch_path = return_path, dispatch_path
        self._refusal = None
        wire = binding._parse(self.observed.binding_bytes)
        envelope = wire['envelope']
        _need(type(expected) is binding.ExpectedContext, 'An independent ExpectedContext is required.')
        actual = (envelope['bead_id'], envelope['dispatch_id'], envelope['executor_key'],
                  binding._sha(self.observed.ticket.prepared.request_bytes))
        _need(actual == (expected.task, expected.dispatch_id, expected.executor, expected.packet_sha256),
              'Expected source does not join the actual original dispatch/request.')
        request = binding._parse(self.observed.ticket.prepared.request_bytes)
        required = {'id': 'cwo-bound-source-context', 'text': source_basis(expected, task).decode()}
        _need(request['sources'].count(required) == 1,
              'Original submitted source request must bind the independently declared candidate/scope/task.')
        self.delivery_observation = delivery_observation
        self.delivery_basis = _delivery_basis(delivery_observation, expected, request)
        result = binding._parse(self.observed.result_bytes)
        self.raw = (result.get('normalized_return') or result['final_content']).encode('utf-8')
        _need(0 < len(self.raw) <= binding.MAX_SUPPORT_BYTES, 'Actual return is empty or exceeds the bound.')
        self.metadata = _metadata(self.observed)
        self.evaluation = qualified.evaluate_current(self.raw, expected, metadata_bytes=self.metadata)
        dispatch = {'record_type': 'cwo-dispatch-record', 'version': 1, **asdict(expected),
            'return_sha256': binding._sha(self.raw), 'provider_key': envelope['provider_key'],
            'evaluation_metadata': binding._parse(self.metadata),
            'original_review': {'registration_sha256': host.registration_sha256,
                'request_sha256': binding._sha(self.observed.ticket.prepared.request_bytes),
                'http_request_sha256': result['request_payload_sha256'],
                'raw_response_sha256': result['raw_response_sha256'],
                'result_sha256': binding._sha(self.observed.result_bytes),
                'attempt_sha256': binding._sha(self.observed.attempt_bytes)}}
        if task is not None:
            _need(type(task) is narrowing.TaskExpectation and task.context == expected,
                  'Original task scope must match the independently selected source.')
            dispatch.update({key: value for key, value in narrowing._task_record(task).items() if key != 'context'})
        self.dispatch_bytes = binding._json(dispatch)
        provenance = binding._dispatch_provenance(self.dispatch_bytes, self.raw, expected,
                                                 self.evaluation.policy_bytes)
        self.observation = source.SourceObservation(dispatch_path, self.dispatch_bytes,
                                                    self.evaluation, provenance)
        _publish(self.root, return_path, self.raw)
        _publish(self.root, dispatch_path, self.dispatch_bytes)
        self.current()

    def current(self):
        try:
            self.require_active()
            current = self._current()
            self.require_active()
            return current
        except Exception as exc:
            self._refusal = self._refusal or str(exc)
            raise

    def require_active(self):
        """Pure monotonic veto; do not run another evaluator or control callout."""
        _need(self._refusal is None, 'Original source refusal is terminal: ' + str(self._refusal))
        self.host.require_active_completion(self.observed.ticket)

    def require_current_delivery(self):
        """Recheck retained delivery observations without evaluation or persistence."""
        try:
            self.require_active()
            request = binding._parse(self.observed.ticket.prepared.request_bytes)
            _need(_delivery_basis(self.delivery_observation, self.expected, request) == self.delivery_basis,
                  'Original complete delivery observations changed after final review.')
            self.require_active()
        except Exception as failure:
            self._refusal = self._refusal or str(failure)
            raise

    def _current(self):
        _need(self.host.observe_completion(self.completion) == self.observed,
              'Original completed source changed.')
        self.require_current_delivery()
        _need(binding.read_support(self.root, self.return_path) == self.raw,
              'Actual original return changed.')
        source._revalidate(self.observation, self.expected, self.root)
        current = qualified.evaluate_current(self.raw, self.expected, metadata_bytes=self.metadata)
        _need(current == self.evaluation, 'Original current evaluation changed.')
        _need(self.host.observe_completion(self.completion) == self.observed,
              'Original completed source changed after evaluation.')
        return self.observation


def task_risk_basis(root, registered):
    """Reuse the existing task-risk producer's full independent authority basis."""
    return binding._json({'basis': risk_use._basis(root, registered),
        'scope_evidence': binding._parse(registered.scope.evidence_bytes),
        'documents': [{'path': name, 'text': raw.decode('utf-8')}
            for name, raw in zip(registered.task.paths, registered.scope.document_bytes)],
        'return_text': registered.receipt.source.evaluation.raw_return.decode('utf-8'),
        'source_adjudication': binding._parse(registered.adjudication_bytes)})


class CompletedTaskRiskControl:
    """Separate task-risk authority observed from its own designated original review."""

    def __init__(self, root, registered, host, ticket, control_id, *, adjudication):
        self.root, self.registered = root, registered
        _need(type(adjudication) is CompletedAdjudicationControl,
              'Task-risk use needs its original completed evidence adjudication.')
        self.adjudication = adjudication
        _need(adjudication.source_receipt() == registered.receipt,
              'Task-risk source is not the current original completed adjudication.')
        self.host, self.ticket, self.control_id = host, ticket, control_id
        self.basis = task_risk_basis(root, registered)
        _pin_review(host, ticket, self.basis)
        self.owner = None

    def claim(self, owner):
        _need(self.owner is None, 'Completed task-risk control is already claimed.')
        self.owner = owner

    def observe(self, owner, control_id):
        _need(owner is self.owner and owner is not None and control_id == self.control_id,
              'Completed task-risk owner/control identity mismatch.')
        return self.current()

    def current(self):
        _need(self.adjudication.source_receipt() == self.registered.receipt,
              'Original completed source changed before task-risk use.')
        _need(task_risk_basis(self.root, self.registered) == self.basis, 'Original task-risk basis changed.')
        _, decision = _decision(self.host, self.ticket, self.basis, ('decision', 'rationale'))
        raw = risk_use.produce_disposition(self.root, self.registered, **decision)
        self.host.observe_completion(self.host.completed(self.ticket))
        self.require_active()
        return risk_use.TaskRiskDecision(self.registered, raw)

    def require_active(self):
        self.adjudication.require_active()
        self.host.require_active_completion(self.ticket)

    def publish(self):
        """Persist actual controlled disposition bytes; original host validates at use."""
        observed = self.current()
        _publish(self.root, self.registered.disposition_path, observed.raw)
        return observed


def _readiness_binding(state):
    control = state.control
    return {'context': asdict(control.context), 'return_sha256': binding._sha(control.raw_return),
        'evaluation_sha256': binding._sha(control.evaluation_bytes),
        'adjudication_sha256': binding._sha(control.record_bytes)}


def _readiness_errors(record, state):
    if type(record) is not dict or state is None:
        return ['Readiness needs the actual issued current source.']
    selected = binding._parse(state.record_bytes)
    if (record.get('current_source') != _readiness_binding(state)
            or record.get('accepted_findings') != list(state.findings)
            or record.get('rejected_findings') != [] or record.get('quarantined_findings') != []
            or record.get('evidence_refs') != selected['supporting_evidence']):
        return ['Readiness differs from the exact original current adjudication/support.']
    return []


def _readiness_plan(plan, state):
    try:
        raw = binding._json(plan)
        current = binding._parse(raw)
        _need(type(current) is dict, 'Original current readiness requires a plan object.')
        errors = readiness.validate_plan(current)
        errors.extend(_readiness_errors(current.get('adjudication_record'), state))
        return raw, current, errors
    except source._REFUSALS as exc:
        return None, None, ['Original current readiness refused: ' + str(exc)]


def _readiness_drift(plan, current, raw):
    if raw is None:
        return []
    try:
        if binding._json(current) != raw or binding._json(plan) != raw:
            return ['Readiness input changed during current evidence use.']
    except source._REFUSALS as exc:
        return ['Readiness input became unreadable during current evidence use: ' + str(exc)]
    return []


def _held_readiness(view, errors):
    original = view['original_evaluation']
    return dict(view, evaluation=original, resolved_findings=[], synthesis=None,
        remaining_holds=(original['hold_reasons'] if original else view['remaining_holds']),
        affected_accepted_for_use=False, errors=errors)


def current_readiness(plan, broker, permit, expected, *, affected_findings):
    """Run original planning validation plus one exact, one-use current evidence use.

    Historical validate_plan remains a structural planning reader. This result
    never authorizes execution, task-risk changes or successful closure.
    """
    state = (broker._issued.get(permit)
        if type(broker) is qualified.QualifiedAdjudicationBroker and type(permit) is qualified.EvidencePermit else None)
    plan_bytes, current_plan, errors = _readiness_plan(plan, state)
    # Always spend through the original consumer, including malformed-plan
    # refusals. A later valid plan cannot revive this attempted evidence use.
    result = use_evidence(broker, permit, expected, affected_findings=affected_findings)
    view = result.projection()
    errors.extend(_readiness_drift(plan, current_plan, plan_bytes))
    if not view['affected_accepted_for_use'] or view['remaining_holds']:
        errors.append('Original current evidence remains held or restricted.')
    errors.extend(view.get('errors', []))
    if errors:
        view = _held_readiness(view, errors)
    return {'errors': errors, 'current_evidence_ready': not errors, 'evidence': view,
            'execution_permitted': False, 'completion_permitted': False}
