"""Protected runtime for an original ordinary contained pool cohort."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager, suppress
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from threading import Condition, Event, Lock, RLock, Timer
from time import monotonic, monotonic_ns, sleep
from types import MethodType, TracebackType
from typing import TYPE_CHECKING, Any, Callable, Never, Protocol, Sequence, TypeGuard

from cwo_core import native_live_availability
from cwo_core import native_pool_qualification_tasks as ordinary_tasks
from cwo_core.beads import run_bd_structured
from cwo_core.host_records import (
    HostRecordError, decode_host_record_json, open_owner_private_directory, read_host_audit_bytes,
)
from cwo_core.native_control import build_control_turn_contract
from cwo_core.native_pool_admission import (
    BeadsClaimAdapter,
    FixedCohortAdmissionCapability,
    PoolAdmissionReservation,
    build_admission_child_binding,
    validate_reservation_receipt,
)
from cwo_core.native_pool_config import build_pool_contract
from cwo_core.native_pool_contracts import (
    POOL_POLL_INTERVAL_MS,
    canonical_sha256,
    validate_capability_receipt,
    write_private_artifact,
    zero_usage,
)
from cwo_core.native_pool_leases import PoolLeaseRegistry
from cwo_core.native_pool_preflight import effective_child_packet_sha256, run_pool_preflight
from cwo_core.native_pool_qualification_errors import (
    OrdinaryWithdrawalDeferred, OrdinaryWithdrawalUnavailable, PoolPatchRefused, require,
)
from cwo_core.native_pool_qualification_evidence import WorkerToolObservation, observe_worker_tools
from cwo_core.native_pool_transaction import AdmittedPoolLaunch, TransactionJournal, TransactionRuntime
from cwo_core.native_pool_workspace import PoolWorkspaceMonitor, capture_workspace_snapshot
from cwo_core.native_session_boundary import (
    LocatedSession,
    NativeSessionBoundaryError,
    NativeSessionPartialRecordError,
    assert_prefix_intact,
    capture_boundary,
    locate_unique_session,
    record_indices,
    session_source_identity,
    telemetry_markers,
    trusted_terminal_event,
    trusted_turn_context,
)
from cwo_core.native_tool_isolation import CONTAINED_FINDINGS_TOOLS
from cwo_core.supervision.registered_host_roots import require_private_roots
from cwo_core.supervision.registered_pool_rollout import (
    ROLLOUT_BYTES, archive_stamp, assess_usage, cumulative_tokens, incomplete_usage, retain_retired_rollout, spool_identity,
)
from cwo_core.supervision.registered_request_census import RegisteredRequestCensus
from cwo_core.supervision.transport import app_server as _transport
from cwo_core.native_pool_qualification_errors import PoolQualificationAdapterError, require_pool_qualification as _require
from cwo_core.supervision.transport.private_io import load_private_bytes
from cwo_core.supervision.transport.registered_requests import RegisteredServerRequests as RegisteredServerRequests
from cwo_core.supervision.transport.registered_tool_observations import QualifiedToolEvidence as QualifiedToolEvidence
from cwo_core.policy_schema import strict_json_loads
from cwo_core.worker_findings import (
    FINDINGS_REPORT, MAX_COMMAND_COUNT, FindingsReportError, validate_findings_report, verify_findings_wire_proofs,
)
from cwo_core.worker_patch import WHOLE_FILE_OUTPUT
from .registered_pool_configuration import FINITE_TOOL_NAMESPACE, WRITER_TOOL, turn_selectors

if TYPE_CHECKING:
    from cwo_core.native_pool import NativePoolCoordinator
    from cwo_core.supervision.transport.registered_tool_observations import QualifiedCall

    from .registered_pool_containment import PoolWorkerContainment

_WorkerWire = _transport._WorkerWire
AppServerError = _transport.AppServerError
_ROLLOUT_RECHECK_SECONDS = .01
_ORDINARY_STOP_CLEANUP_SECONDS = .25
_ORDINARY_STOP_GRACE_SECONDS = 3.0
_ORDINARY_STOP_MIN_GRACE_SECONDS = .001
_ORDINARY_STOP_MAX_GRACE_SECONDS = 30.0
_ORDINARY_PROVIDER_PENDING = {"admitted-request-open", "request-roster-unconfirmed", "grace-expired"}
_ORDINARY_SCOPE = "stock-codex-registered-contained-pool"
_ORDINARY_MODE = "ordinary"
_CALIBRATION_MODE = ordinary_tasks.CALIBRATION_POOL_MODE
_OPPORTUNITY_FIELD = "capability_opportunity_sha256"
_AUTHORITY_FIELDS = frozenset({
    "scope", "mode", "fixture_root", "journal_path", "control_root", "spools", "host", "artifacts",
    "reservation_sha256", "render_request", "preflight_template", "release_artifacts",
    "readiness_evidence", "work_estimates", "initial_states", "beads",
})
_HOST_FIELDS = frozenset({"executable", "executable_sha256", "launcher", "launcher_sha256",
                          "validator", "validator_sha256"})
CALIBRATION_POOL_MODE = _CALIBRATION_MODE
CALLBACK_OPPORTUNITY_FIELD = _OPPORTUNITY_FIELD
ORDINARY_POOL_MODE = _ORDINARY_MODE
ORDINARY_POOL_SCOPE = _ORDINARY_SCOPE
_FINDINGS_TRANSCRIPT_REFUSALS = {
    "findings-transcript-incomplete": "An original findings request, reply, or completion was incomplete or inconsistent.",
    "findings-command-admission-refused": "An original findings command or poll could not be admitted for verification.",
    "findings-command-output-limit": "An original findings command exceeded the output limit and did not yield usable evidence.",
    "findings-command-output-screening": "An original findings command output failed screening.",
    "findings-command-result-refused": "An admitted findings command or poll did not return a verifiable result.",
}


class _CompleteRolloutGrowth(PoolQualificationAdapterError):
    """The owned file grew beyond a complete, strictly parsed boundary."""

    def __init__(
        self, boundary: Mapping[str, Any], records: list[dict[str, Any]], source_identity_sha256: str,
    ) -> None:
        super().__init__("pool-qualification-adapter-rollout-drift")
        self.prefix = {key: boundary[key] for key in ("byte_offset", "boundary_sha256")}
        self.records = records
        self.source_identity_sha256 = source_identity_sha256


def _digest(data):
    return sha256(data).hexdigest()


def _regular_rollout_stamp(path, *, allow_empty=False):
    info = path.lstat()
    minimum = 0 if allow_empty else 1
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
             and not info.st_mode & 0o022 and minimum <= info.st_size <= ROLLOUT_BYTES, "rollout-custody")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _capture_rollout(path, thread_id, *, baseline=None, allow_empty=False, observe_growth=False):
    allow_empty = allow_empty and (baseline is None or baseline["byte_offset"] == 0)
    stamp = _regular_rollout_stamp(path, allow_empty=allow_empty)
    source = session_source_identity(path, thread_id)
    if stamp[2] == 0:
        # Bind the empty file even if Codex starts filling it during this observation.
        boundary = {"byte_offset": 0, "record_count": 0, "boundary_sha256": _digest(b""), "token_snapshot": None}
        records = []
        same_stamp = stamp[:2] == _regular_rollout_stamp(path, allow_empty=True)[:2]
    else:
        boundary, records = capture_boundary(path, thread_id, baseline=baseline)
        after = _regular_rollout_stamp(path)
        if (observe_growth and stamp[:2] == after[:2] and stamp[2] < after[2]
                and stamp[2] <= boundary["byte_offset"] <= after[2]):
            _require(source == session_source_identity(path, thread_id), "rollout-drift")
            raise _CompleteRolloutGrowth(boundary, records, source)
        same_stamp = stamp == after and boundary["byte_offset"] == after[2]
    _require(same_stamp and source == session_source_identity(path, thread_id),
             "rollout-drift")
    return {**boundary, "source_identity_sha256": source}, records


class _PoolWorker:
    """An original pending callback and the host lifetime that can fulfill it."""

    def __init__(self, parent, child, task, worktree, spool, login_slot):
        self.parent, self.child, self.task = parent, child, task
        self._patch_preimage_sha256 = task.get("patch_preimage_sha256")
        self.worktree, self.spool, self.login_slot = worktree, spool, login_slot
        self.child_id = child["child_id"]
        self.containment = self.wire = None
        self.thread_id = self.turn_id = None
        self._rollout = self._startup = self._startup_prefix = self._writer_prefix = None
        self._calibration_prefix = self._calibration_recheck_prefix = None
        self._findings_prefix = None
        self._turn_ready = Event()
        self._result = self._archived = None
        self._start_attempted = self._archive_attempted = self._resources_closed = self._archive_final = False
        self._close_lock = RLock()
        self._archive_reason = "archive-unconfirmed"
        self._hard_stop_reason: str | None = None
        self._archive_stamp = self._archive_boundary = self._accounting_recorded = None
        self._spool_identity = None
        self._usage = incomplete_usage("turn-identity-unobserved")
        self._wire_tokens = None
        self._wire_usage_disqualified = False
        self._latest_wire_tokens: dict[str, int] | None = None
        self._wire_counter_regressed = False
        self._model_selection = None
        self._start_ns = self._end_ns = None
        self._writer_done = False
        self._writer_authorization = None
        self._widening_refused = None
        self._ordinary_stop: _OrdinaryStopController | None = None
        self._drain_archive_rows: Sequence[Mapping[str, Any]] | None = None

    @property
    def limits(self):
        return self.parent.limits

    @property
    def selection(self) -> tuple[str, str, str]:
        return self.parent._ordinary.selection

    @property
    def patch_mode(self) -> bool:
        return self._patch_preimage_sha256 is not None or self.task.get("new_output") is True

    @property
    def whole_file(self) -> bool:
        return self.task.get("output_mode") == WHOLE_FILE_OUTPUT

    @property
    def section_names(self) -> tuple[str, ...]:
        return tuple(section.name for section in self.task.get("sections", ()))

    @property
    def findings_mode(self) -> bool:
        return self.task.get("output_mode") == FINDINGS_REPORT

    def _writer_selection(self) -> tuple[str | None, str | None]:
        expected, preimage = self.task["expected_utf8"], self._patch_preimage_sha256
        if self.findings_mode:
            _require(expected is None and preimage is None and self.task["write_path"] is None,
                     "findings-writer-scope-refused")
            return None, None
        if self.task.get("new_output") is True:
            _require(expected is preimage is None and self.whole_file, "new-writer-task-invalid")
        elif self.patch_mode:
            _require(expected is None and type(preimage) is str and re.fullmatch(r"[0-9a-f]{64}", preimage) is not None,
                     "patch-writer-task-invalid")
        else:
            _require(type(expected) is str, "fixed-writer-task-invalid")
        return expected, preimage

    @property
    def production_login_home(self) -> Path:
        ordinary = self.parent._ordinary
        selected = ordinary.children.get(self.child_id)
        _require(selected is not None and isinstance(selected.login_home, Path),
                 "original-production-login-required")
        home = _private_path(selected.login_home)
        details = home.lstat()
        _require((details.st_dev, details.st_ino) == selected.login_identity and stat.S_ISDIR(details.st_mode)
                 and details.st_uid == os.geteuid() and stat.S_IMODE(details.st_mode) == 0o700,
                 "original-production-login-custody-drift")
        return home

    def remaining(self, *, settlement: bool = False):
        if settlement and self.parent._protected_stop_started:
            return self.limits._remaining_for_settlement()
        return self.limits.remaining()

    def require_effect(self, *, settlement: bool = False):
        _require(type(self.parent) is _PoolParent and self.parent.workers.get(self.child_id) is self,
                 "original-worker-not-retained")
        if settlement and self.parent._protected_stop_started:
            self.parent.require_effect(settlement=True)
        else:
            self.parent.require_effect()
        if self.wire is not None:
            _require(not self.wire._retiring.is_set() and self.wire.transport_failure is None,
                     "worker-wire-no-longer-available")

    def record(self, stage, observation):
        # Approval records contain only the original declined method and ID.
        self.containment.record(stage, {key: observation[key] for key in ("id", "method", "decision")})

    def start(self):
        from .registered_pool_containment import PoolWorkerContainment

        self.require_effect()
        expected_utf8, patch_preimage_sha256 = self._writer_selection()
        findings_options = self._findings_options()
        identity = canonical_sha256(capture_workspace_snapshot(self.worktree, allowed_paths=self.child["write_paths"])["identity"])
        _require(identity == self.child["worktree_identity_sha256"], "worker-worktree-identity-drift")
        self._spool_identity = spool_identity(self.spool)
        self.limits.before_session(self.child_id)
        self._model_selection = self.parent.authority.get("model_selection")
        self.parent.session_attempted()
        self._start_attempted = True
        self.containment = PoolWorkerContainment(
            worker_id=self.child_id, worktree=self.worktree, spool=self.spool, login_slot=self.login_slot,
            protected_roots=self.parent.protected_roots, write_path=self.task["write_path"],
            expected_utf8=expected_utf8, patch_preimage_sha256=patch_preimage_sha256,
            whole_file=self.whole_file, new_output=self.task.get("new_output") is True,
            tool_build=self.task.get("tool_build") is True, source_range=self.task.get("source_range"),
            sections=self.task.get("sections", ()),
            require_effect=self.require_effect, peer_worktrees=self._peer_worktrees(),
            **self.parent.host_inputs, **findings_options,
        )
        self.wire = _WorkerWire(self)
        selectors = self.containment.thread_start_selectors()
        response, _ = self.wire.request("thread/start", selectors)
        observed, exchange = self.wire.exchange("thread/start")
        _require(response == observed, "startup-response-drift")
        self.containment.require_thread_readback(response)
        thread = response["thread"]
        self.thread_id = self.wire.thread_id = thread["id"]
        self.wire.started_threads[self.thread_id] = None
        self._rollout = self.containment.rollout_path(thread.get("path"), thread_id=self.thread_id)
        self._startup = self._attest_startup(response, exchange, identity)
        self._widening_refused = self.wire.verify_profile_guard()
        _require(self._widening_refused, "original-profile-widening-refusal-required")
        self.limits.ack_session(self.child_id, self.thread_id)
        return self._startup

    def _findings_options(self) -> dict[str, Any]:
        if not self.findings_mode:
            return {}
        cap = self.task.get("command_count_cap")
        _require(type(cap) is int and 1 <= cap <= MAX_COMMAND_COUNT and self.child["write_paths"] == [],
                 "findings-worker-scope-refused")
        options: dict[str, Any] = {"findings_command_cap": cap}
        if (handoff := self.task.get("tool_handoff")) is not None:
            from cwo_core.accepted_tool_library import load, release_if_current
            from .registered_findings_commands import PinnedTool

            approved = self.parent._ordinary
            coordinates = approved.project, approved._scope["database"]["sha256"], handoff
            options["pinned_tool"] = PinnedTool(handoff, load(*coordinates), release=partial(release_if_current, *coordinates))
        return options

    def _peer_worktrees(self):
        return tuple(self.parent._worktree_for(key) for key in self.parent.tasks if key != self.child_id)

    def _read_startup_prefix(self):
        if not os.path.lexists(self._rollout):
            try:
                locate_unique_session(self.spool, self.thread_id)
            except NativeSessionBoundaryError as failure:
                if str(failure) == "trusted session file is missing":
                    return None
                raise
            raise PoolQualificationAdapterError("pool-qualification-adapter-unreported-startup-rollout")
        boundary, rows = self._capture_active_rollout()
        _require(len(rows) == 1 and rows[0]["type"] == "session_meta", "materialized-startup-is-not-preturn")
        self._verify_session_meta(rows)
        return boundary

    def _attest_startup(self, response: Mapping[str, Any], exchange, worktree_identity):
        from cwo_core.native_pool_deferred_attestation import verify_deferred_startup

        self._startup_prefix = self._read_startup_prefix()
        prefix = self._startup_prefix or {}
        plan = self.parent.plan
        readback = {"thread_id": self.thread_id, "model": response["model"], "effort": response["reasoningEffort"],
                    "service_tier": response["serviceTier"], "profile": response["activePermissionProfile"]["id"],
                    "worktree": response["cwd"], "session_path": str(self._rollout),
                    "epoch": self.wire.connection_epoch_sha256, "owner_identity_sha256": self.containment.owner_identity_sha256,
                    "worktree_identity_sha256": worktree_identity, "session_sha256": prefix.get("boundary_sha256"),
                    "session_source_identity_sha256": prefix.get("source_identity_sha256"), "thread_start": exchange}
        return verify_deferred_startup(
            plan, journal=self.parent.journal, child_id=self.child_id, approved_plan_sha256=plan["plan_sha256"],
            trusted_factories={plan["runtime_adapter_path"]: plan["runtime_adapter_sha256"]}, readback=readback,
            worktree=self.worktree, session_path=self._rollout, connection_epoch_sha256=self.wire.connection_epoch_sha256,
            selection=self.selection, prompt_sha256=self._prompt_sha256(), deadline=self.limits.deadline,
        )

    def _prompt_sha256(self):
        return _digest(self.task["prompt"].encode("utf-8"))

    def turn_parameters(self):
        return {**turn_selectors(self.thread_id, self.selection),
                "input": [{"type": "text", "text": self.task["prompt"], "text_elements": []}]}

    def start_turn(self):
        self.wire.require_callback_effects()
        self.limits.before_turn(self.child_id, self.thread_id)
        self._start_ns = monotonic_ns()
        result, _ = self.wire.request("turn/start", self.turn_parameters())
        observed, exchange = self.wire.exchange("turn/start")
        turn_id = result["turn"]["id"]
        _require(result == observed and self.wire._wire_turn == (self.thread_id, turn_id, exchange["request_id"]),
                 "turn-response-drift")
        self.turn_id = turn_id
        self.wire.started_threads[self.thread_id] = turn_id
        self.limits.ack_turn(self.child_id, self.thread_id, turn_id)
        self._turn_ready.set()
        return turn_id

    def _original_turn_is_open(self) -> bool:
        wire = self.wire
        return (self._turn_ready.is_set() and not self._resources_closed and not wire.lifetime._ending
                and wire.terminal is None and wire.process.poll() is None
                and wire._turn_is_open((self.thread_id, self.turn_id)))

    def _retains_request_owner(self, owner: object) -> bool:
        wire, lifetime = self.wire, self.wire.lifetime
        return (wire.factory is self and self.containment._appserver is lifetime
                and lifetime.process is wire.process and lifetime.provider_network is owner
                and callable(getattr(owner, "revoke", None)))

    def _capture_active_rollout(self, *, baseline=None, allow_empty=False, observe_growth=False):
        located = locate_unique_session(self.spool, self.thread_id, reported_path=self._rollout)
        _require(located.path == self._rollout and located.store == "sessions", "active-rollout-path-drift")
        try:
            boundary, rows = _capture_rollout(located.path, self.thread_id, baseline=baseline,
                                               allow_empty=allow_empty, observe_growth=observe_growth)
        except (NativeSessionPartialRecordError, _CompleteRolloutGrowth) as advance:
            _require(located.source_identity_sha256 == advance.source_identity_sha256, "active-rollout-source-drift")
            raise
        _require(located.source_identity_sha256 == boundary["source_identity_sha256"], "active-rollout-source-drift")
        return boundary, rows

    def _verify_session_meta(self, rows):
        meta = [item.get("payload") for item in rows if item.get("type") == "session_meta"]
        _require(len(meta) == 1 and rows[0].get("type") == "session_meta" and type(meta[0]) is dict
                 and meta[0].get("cwd") == str(self.worktree) and meta[0].get("history_mode") == "legacy",
                 "rollout-session-meta-binding")

    def calibration_context_ready(self) -> bool:
        self.require_effect()
        _require(self.parent.calibration_only and self.turn_id is not None, "original-calibration-turn-required")
        prefix = self._calibration_recheck_prefix or self._calibration_prefix or self._startup_prefix
        try:
            boundary, rows = self._capture_active_rollout(baseline=prefix, allow_empty=True, observe_growth=True)
        except (NativeSessionPartialRecordError, _CompleteRolloutGrowth) as advance:
            source = advance.source_identity_sha256
            _require(prefix is None or source == prefix["source_identity_sha256"], "calibration-rollout-replaced")
            _require(advance.prefix["byte_offset"] <= ROLLOUT_BYTES, "rollout-custody")
            self._require_calibration_turn_open(advance.records if isinstance(advance, _CompleteRolloutGrowth) else ())
            # Archive custody requires a fully verified session metadata record.
            self._calibration_recheck_prefix = {**advance.prefix, "source_identity_sha256": source}
            return False
        except NativeSessionBoundaryError as failure:
            if prefix is not None or os.path.lexists(self._rollout) or str(failure) != "trusted session file is missing":
                raise
            self._require_calibration_turn_open()
            return False
        _require(prefix is None or boundary["source_identity_sha256"] == prefix["source_identity_sha256"],
                 "calibration-rollout-replaced")
        if rows:
            self._verify_session_meta(rows)
        self._require_calibration_turn_open(rows)
        self._calibration_prefix = boundary
        self._calibration_recheck_prefix = None
        contexts = record_indices(rows, "turn_context")
        if not contexts:
            return False
        _require(len(contexts) == 1, "calibration-turn-context-not-singular")
        trusted_turn_context(rows, turn_id=self.turn_id, model=self.selection[0], effort=self.selection[1])
        return True

    def _require_calibration_turn_open(self, rows: Sequence[Mapping[str, Any]] = ()) -> None:
        _require(self.wire.terminal is None and trusted_terminal_event(rows, turn_id=self.turn_id) is None,
                 "calibration-worker-ended-before-interrupt")

    def _capture_pending_rollout(self, pending: _transport.PoolWriterRequest) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        prefix = self._findings_prefix or self._startup_prefix
        source = prefix["source_identity_sha256"] if prefix is not None else None
        replacement = "findings-callback-source-drift" if self.findings_mode else "startup-rollout-replaced"
        while True:
            self._recheck_pending(pending)
            try:
                boundary, records = self._capture_active_rollout(baseline=prefix, observe_growth=True)
            except (NativeSessionPartialRecordError, _CompleteRolloutGrowth) as advance:
                _require(source is None or advance.source_identity_sha256 == source, replacement)
                _require(advance.prefix["byte_offset"] <= ROLLOUT_BYTES, "rollout-custody")
                # Each observation must preserve all prior bytes, even a split record.
                prefix, source, replacement = advance.prefix, advance.source_identity_sha256, "callback-rollout-replaced"
                sleep(min(_ROLLOUT_RECHECK_SECONDS, self.remaining()))
            else:
                _require(source is None or boundary["source_identity_sha256"] == source, replacement)
                self._recheck_pending(pending)
                return boundary, records

    def _attest_turn(self, pending):
        from cwo_core.native_pool_deferred_attestation import attest_deferred_turn

        boundary, records = self._capture_pending_rollout(pending)
        self._verify_session_meta(records)
        model, effort, _tier = self.selection
        index, _ = trusted_turn_context(records, turn_id=self.turn_id, model=model, effort=effort)
        _require(trusted_terminal_event(records, turn_id=self.turn_id) is None, "callback-after-durable-terminal")
        if self._startup_prefix is not None:
            _require(boundary["source_identity_sha256"] == self._startup_prefix["source_identity_sha256"],
                     "startup-rollout-replaced")
        _, startup_wire = self.wire.exchange("thread/start")
        _, turn_wire = self.wire.exchange("turn/start")
        owner, epoch = self.containment.owner_identity_sha256, self.wire.connection_epoch_sha256
        provenance = {"thread_start": startup_wire, "turn_start": {**turn_wire, "turn_id": self.turn_id,
                        "prompt_sha256": self._prompt_sha256()}, "turn_context_index": index,
                      "turn_context": {"turn_id": self.turn_id, "model": model, "effort": effort},
                      "startup_rollout_prefix_sha256": (self._startup_prefix or {}).get("boundary_sha256")}
        evidence = {"thread_id": self.thread_id, "turn_id": self.turn_id, "epoch": epoch,
                    "owner_identity_sha256": owner, "session_path": str(self._rollout),
                    "startup_to_turn": provenance, "terminal_boundary": boundary}
        params = pending.params
        callback = {"request_id": pending.request_id, "request_sha256": pending.request_sha256,
                    "thread_id": params["threadId"], "turn_id": params["turnId"], "epoch": epoch,
                    "owner_identity_sha256": owner, "tool": f"{params['namespace']}.{params['tool']}",
                    "arguments": params["arguments"]}
        acknowledgement = {"child_id": self.child_id, "thread_id": self.thread_id, "turn_id": self.turn_id}
        self._writer_prefix = boundary
        return attest_deferred_turn(self._startup, turn_ack=acknowledgement, evidence=evidence,
                                    pending_callback=callback, patch_mode=self.patch_mode, whole_file=self.whole_file,
                                    section_names=self.section_names)

    def write(self, pending):
        from .registered_pool_containment import WriterRetiredBeforeRelease

        _require(not self.findings_mode, "findings-writer-closed")
        _require(not self.parent.calibration_only, "calibration-writer-closed")
        _require(self._turn_ready.wait(self.remaining()), "turn-acknowledgement-unavailable")
        self._recheck_pending(pending)
        proof = self._attest_turn(pending)
        self.limits.record_provisional_turn_proof(proof)
        if not self.limits.charge_tool(self.child_id, self.thread_id, self.turn_id, pending.request_id):
            return self._withheld_writer_reply(pending, "ordinary-stop-provisional-writer-drift")
        authorization = self._writer_authorization = _PoolWriterAuthorization(self, pending, proof)
        try:
            output = self.containment.run_writer(pending.params["callId"],
                authorize=authorization, deadline=self.limits.deadline)
        finally:
            self._writer_authorization = None
        if type(output) is WriterRetiredBeforeRelease:
            _require(output.authorization is authorization and output.pending is pending
                     and output.containment is self.containment and output.lifetime is self.containment._writer,
                     "ordinary-stop-writer-retirement-drift")
            return self._withheld_writer_reply(pending, "ordinary-stop-writer-retirement-drift")
        self.limits.ack_tool(self.child_id, self.thread_id, self.turn_id, pending.request_id)
        self._writer_done = True
        return output

    def _withheld_writer_reply(self, pending: _transport.PoolWriterRequest, reason: str) -> _transport.PoolWriterRefusal:
        stop = self._active_ordinary_stop
        _require(stop is not None, reason)
        return _transport.PoolWriterRefusal(request=pending, decision=stop.decision)

    def begin_findings_tool(self, pending: _transport.PoolWriterRequest) -> None:
        """Debit an original same-turn read-only tool request before its effect."""
        _require(self.findings_mode and not self.parent.calibration_only, "original-findings-turn-required")
        _require(self._turn_ready.wait(self.remaining()), "turn-acknowledgement-unavailable")
        self._recheck_pending(pending)
        boundary, rows = self._capture_pending_rollout(pending)
        self._require_rollout_context(boundary, rows, self._findings_prefix or self._startup_prefix, "findings-callback-source-drift")
        _require(trusted_terminal_event(rows, turn_id=self.turn_id) is None, "callback-after-durable-terminal")
        self._recheck_pending(pending)
        self._findings_prefix = boundary
        self.limits.charge_findings_tool(self.child_id, self.thread_id, self.turn_id,
                                         pending.request_id, pending.request_sha256)

    def ack_findings_tool(self, pending: _transport.PoolWriterRequest) -> None:
        """Acknowledge an original read-only tool only after the wire committed it."""
        _require(self.findings_mode and not self.parent.calibration_only, "original-findings-turn-required")
        self.require_effect()
        with self.wire.requests.lock:
            self.wire._require_findings_ack(pending)
            self.limits.ack_findings_tool(self.child_id, self.thread_id, self.turn_id, pending.request_id)

    def refuse_calibration_write(self):
        _require(self.parent.calibration_only, "calibration-refusal-outside-calibration")
        _require(self._turn_ready.wait(self.remaining()), "turn-acknowledgement-unavailable")
        # The non-writing reply is checked under the original request lock at commit.
        return _transport.POOL_CALIBRATION_REFUSAL

    def _recheck_pending(self, pending):
        self.require_effect()
        with self.wire.requests.lock:
            self.wire._require_pending(pending)

    def _authorize_writer(self, pending, proof, release):
        from .registered_pool_containment import WriterReleaseWithheld

        self.require_effect()
        _require(not self.parent.calibration_only, "calibration-writer-closed")
        _transport.record_pool_containment(self.containment, "tool-contained", readonly=False, network="isolated", login=False)
        stamp = _regular_rollout_stamp(self._rollout)
        assert_prefix_intact(self._rollout, self._writer_prefix)
        source = session_source_identity(self._rollout, self.thread_id)
        with self.wire.requests.lock:
            stop = self._ordinary_stop
            withheld = stop is not None and stop.withholds_writer(pending)
            if not withheld:
                self.wire._require_pending(pending)
            _require(stamp == _regular_rollout_stamp(self._rollout) and source == proof.session_source_identity_sha256
                     and self.containment.owner_identity_sha256 == proof.startup.owner_identity_sha256
                     and self.wire.connection_epoch_sha256 == proof.startup.connection_epoch_sha256,
                     "writer-gate-custody-drift")
            if withheld:
                raise WriterReleaseWithheld(self.containment, self._writer_authorization, release)
            self.limits.authorize_writer(self.child_id, self.thread_id, self.turn_id, pending.request_id,
                                        pending.request_sha256, release)

    def poll(self):
        self.require_effect(settlement=True)
        # The reader publishes terminal status once under the request lock.
        # A pending writer may hold that lock across its release checks.
        if self.wire.terminal is None:
            return None
        with self.wire.requests.lock:
            terminal = self.wire.terminal
            if self._awaiting_provider():
                return None
        if self._result is None:
            self._result = self._verify_result(terminal)
            self._end_ns = monotonic_ns()
        return self._result

    def _verify_result(self, status):
        prefix = self.rollout_prefix
        boundary, rows = self._capture_active_rollout(baseline=prefix)
        context_index, context = self._require_rollout_context(boundary, rows, prefix, "terminal-source-drift")
        terminal = trusted_terminal_event(rows, turn_id=self.turn_id)
        _require(terminal is not None and terminal["status"] == status, "durable-terminal-missing")
        self._capture_usage(rows)
        result = {"task_completed": False}
        if status == "completed" and not self.parent.calibration_only:
            payload = rows[terminal["record_index"]]["payload"]
            if self.findings_mode:
                result.update(self._findings_result(payload))
            elif self.wire._ordinary_stop is None:
                result["task_completed"] = self._verify_marker(payload)
        if self._model_selection is not None and status == "completed":
            model, effort = context["model"], context.get("effort") or context.get("reasoning_effort")
            if ((model, effort) == (self._model_selection["model"], self._model_selection["effort"])
                    and not telemetry_markers(rows, turn_id=self.turn_id)["reroute_indices"]):
                result["model_selection_observation"] = {"record_index": context_index, "model": model, "effort": effort}
        return {"terminal": terminal, "boundary": boundary, "tools": self._observe_tools(rows), **result}

    def _findings_result(self, terminal_payload: Mapping[str, Any]) -> dict[str, Any]:
        from .registered_findings_commands import FindingsCommandRefused, verify_tool_receipt

        report = terminal_payload.get("last_agent_message")
        with self.wire.requests.lock:
            if type(report) is not str or self.wire.marker != report:
                return {"findings_refusal": "Final findings report differs from the original app-server message."}
        try:
            receipt = validate_findings_report(report, self.wire.findings_transcript(),
                                               command_budget=self.task["command_count_cap"])
            proofs = self.wire.findings_wire_proofs()
            verify_findings_wire_proofs(proofs, receipt["transcript"])
            result = {"task_completed": True, "findings_receipt": receipt, "findings_wire_proofs": proofs}
            if self.containment is not None and self.containment.pinned_tool is not None:
                evidence = self.containment.pinned_tool.receipt()
                verify_tool_receipt(evidence, self.task["tool_handoff"], receipt)
                result["tool_run_receipt"] = evidence
        except (FindingsReportError, FindingsCommandRefused) as failure:
            return {"findings_refusal": str(failure)}
        except PoolQualificationAdapterError as failure:
            reason = str(failure).removeprefix("pool-qualification-adapter-")
            return {"findings_refusal": _FINDINGS_TRANSCRIPT_REFUSALS.get(
                reason, "Original findings command transcript could not be verified.")}
        return result

    def _verify_marker(self, terminal_payload):
        pending = self.wire._pending
        _require(self._writer_done and self._writer_prefix is not None and pending is not None,
                 "successful-terminal-requires-original-writer")
        identity = self.wire._identity(pending.params)
        with self.wire.requests.lock:
            completion = self.wire.qualified_tool_evidence.completion(identity)
            _require(completion == "committed" and self.wire.marker is not None
                     and terminal_payload.get("last_agent_message") == self.wire.marker, "completion-marker-drift")
            return self.wire.marker == self.task["completion_marker"]

    def retained_tools(self):
        if self._result is not None:
            return self._result["tools"]
        if self.turn_id is None or self._rollout is None:
            return asdict(WorkerToolObservation())
        try:
            prefix = self.rollout_prefix
            source = locate_unique_session(self.spool, self.thread_id)
            boundary, rows = _capture_rollout(source.path, self.thread_id, baseline=prefix)
            self._require_rollout_context(boundary, rows, prefix, "retained-tool-rollout-source-drift")
            return self._observe_tools(rows)
        except (OSError, ValueError):
            return asdict(WorkerToolObservation())

    def _observe_tools(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        if self.findings_mode:
            return asdict(observe_worker_tools(rows, turn_id=self.turn_id, expected_tools=CONTAINED_FINDINGS_TOOLS))
        return asdict(observe_worker_tools(rows, turn_id=self.turn_id))

    def _require_rollout_context(self, boundary: Mapping, rows: list[dict], prefix: Mapping | None,
                                 reason: str) -> tuple[int, dict[str, Any]]:
        _require(prefix is None or boundary["source_identity_sha256"] == prefix["source_identity_sha256"], reason)
        self._verify_session_meta(rows)
        return trusted_turn_context(rows, turn_id=self.turn_id, model=self.selection[0], effort=self.selection[1])

    def interrupt(self):
        controller = self._active_ordinary_stop
        unavailable = self.turn_id is None or self.wire.terminal is not None or self.wire.transport_failure is not None
        if controller is not None and (not unavailable or not controller.applied):
            controller.preempt()
        if unavailable:
            return
        self.wire.requests.cancel_turn(self.thread_id, self.turn_id)
        self.wire.interrupt_turn(self.thread_id, self.turn_id, timeout=min(15, self.remaining(settlement=True)))
        response, _ = self.wire.exchange("turn/interrupt")
        _require(response == {}, "interrupt-acknowledgement-drift")

    def archive(self) -> None:
        with self._close_lock:
            if self._archived is not None:
                return
            _require(not self._archive_attempted and self.poll() is not None, "archive-without-observed-completion")
            self._archive_attempted = True
            self.wire.archive_thread(self.thread_id)
            response, exchange = self.wire.exchange("thread/archive")
            _require(response == {}, "archive-acknowledgement-drift")
            source = locate_unique_session(self.spool, self.thread_id)
            self._capture_archive(source, self._result["boundary"])
            self._archived = exchange

    def _capture_archive(self, source: LocatedSession, baseline: Mapping[str, Any]) -> None:
        _require(source.store == "archived_sessions" and source.source_identity_sha256 == baseline["source_identity_sha256"],
                 "archive-did-not-preserve-original-rollout")
        stamp = archive_stamp(self.spool, source)
        archived, rows = _capture_rollout(source.path, self.thread_id, baseline=baseline)
        _require(archived["source_identity_sha256"] == source.source_identity_sha256, "archive-source-replaced")
        _require(stamp == archive_stamp(self.spool, source), "archive-rollout-changed")
        self._capture_usage(rows)
        self._archive_stamp, self._archive_boundary = stamp, archived
        if self._active_ordinary_stop is not None:
            self._drain_archive_rows = rows

    def observe_token_usage(self, params: Mapping[str, Any]) -> None:
        wire = self.wire
        turn = wire._wire_turn if wire is not None else None
        if turn is None or (params.get("threadId"), params.get("turnId")) != turn[:2]:
            return
        usage = params.get("tokenUsage")
        tokens = cumulative_tokens(usage.get("total"), wire=True) if isinstance(usage, Mapping) else None
        # Malformed scoped evidence supersedes the prior receipt for exact drain, while a valid maximum remains a lower bound.
        self._latest_wire_tokens = tokens
        if tokens is None:
            return
        previous = self._wire_tokens
        # Until a regression, the greatest receipt is also the latest valid receipt.
        if previous is not None and wire.terminal is None and any(count < previous[key] for key, count in tokens.items()):
            self._wire_counter_regressed = True
        if previous is None or tokens["total"] >= previous["total"]:
            self._wire_tokens = tokens

    def _capture_usage(self, rows: Sequence[Mapping[str, Any]] = (), *, incomplete_reason: str | None = None) -> None:
        turn_id, status = self.turn_id, None
        if (wire := self.wire) is not None:
            status = wire.terminal
            if turn_id is None and (wire_turn := wire._wire_turn) is not None and wire_turn[0] == self.thread_id:
                turn_id = wire_turn[1]
        wire_counter = None if self._wire_usage_disqualified else self._wire_tokens
        usage, repeated = assess_usage(rows, self.thread_id, turn_id, status, wire_counter,
                                       incomplete_reason=incomplete_reason)
        if repeated:
            self._wire_usage_disqualified = True
            self._usage = usage
            return
        previously = self._usage["tokens"]
        observed = usage["tokens"]
        if previously is not None and (observed is None or previously["total"] >= observed["total"]):
            if not rows and incomplete_reason is None:
                return
            if observed is None or previously["total"] > observed["total"]:
                usage = incomplete_usage(incomplete_reason or "terminal-counter-unobserved", previously)
        self._usage = usage

    def _recover_rollout_coordinates(self) -> None:
        if self._rollout is None and self.wire is not None:
            response, _ = self.wire.exchange("thread/start")
            thread = response.get("thread")
            thread_id = thread.get("id") if isinstance(thread, Mapping) else None
            _require(isinstance(thread_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", thread_id),
                     "archive-thread-identity-unobserved")
            self._rollout = self.containment.rollout_path(thread.get("path"), thread_id=thread_id)
            self.thread_id = thread_id

    def _retain_retired_archive(self) -> None:
        self._drain_archive_rows = None
        self._archive_reason = "thread-identity-unobserved"
        try:
            self._recover_rollout_coordinates()
            if self._rollout is None:
                return
            self._archive_reason = "original-rollout-unavailable"
            self._require_original_spool()
            baseline = self._archive_boundary or (self._result or {}).get("boundary") or self.rollout_prefix
            witness, self._archive_stamp, rows = retain_retired_rollout(
                self.spool, self._rollout, self.worktree, self.thread_id, baseline)
        except (KeyError, OSError, ValueError):
            return
        self._archived = witness
        try:
            if rows:
                self._verify_session_meta(rows)
            reason = None
            if witness["partial"]:
                reason = "partial-rollout-tail" if rows else "rollout-counter-unreadable"
            self._capture_usage(rows, incomplete_reason=reason)
            if reason is None and self._active_ordinary_stop is not None:
                self._drain_archive_rows = rows
        except ValueError:
            self._capture_usage(incomplete_reason="rollout-counter-unreadable")

    @property
    def rollout_prefix(self) -> Mapping[str, Any] | None:
        return self._writer_prefix or self._findings_prefix or self._calibration_prefix or self._startup_prefix

    @property
    def wire_settled(self) -> bool:
        return (self._archived is not None and self._archived.get("method") != "contained-spool-retention"
                and self.wire.transport_failure is None)

    def close(self, cutoff: float, *, before_reap: Callable[[], None] | None = None) -> bool:
        with self._close_lock:
            if not self._resources_closed:
                self._reap_after_archive(cutoff, before_reap)
            if self._start_attempted:
                self._finish_archive()
            return self._resources_closed and (not self._start_attempted or self._archived is not None)

    def _finish_archive(self) -> None:
        if self._archive_final:
            self._verify_retained_archive()
            return
        if not self._resources_closed:
            self._archive_reason = "original-containment-unconfirmed"
            self._capture_usage()
            return
        self._capture_usage()
        self._verify_retained_archive(allow_append=True)
        if self._archived is None:
            self._retain_retired_archive()
        self._archive_final = self._archived is not None
        self._capture_drained_usage()

    @property
    def _active_ordinary_stop(self) -> _OrdinaryStopController | None:
        return stop if (stop := self._ordinary_stop) is not None and stop.latched else None

    def _awaiting_provider(self) -> bool:
        return (stop := self._active_ordinary_stop) is not None and stop.awaiting_provider()

    def _withdrew_provisional_writer(self) -> bool:
        return (withdrawal := self.limits._provisional_withdrawal) is not None and withdrawal[0][0] == self.child_id

    def _capture_drained_usage(self) -> None:
        if (stop := self._active_ordinary_stop) is None:
            return
        census = stop.census
        rows, self._drain_archive_rows = self._drain_archive_rows, None
        if monotonic() >= self.limits.deadline:
            census.preempt("hard-deadline")
        elif self.wire.transport_failure is not None:
            census.preempt("original-wire-unconfirmed")
        if self._archived is None or rows is None:
            phase = census.readiness()
            reason = phase if phase in {"grace-expired", "hard-deadline", "hard-stop"} else "drain-archive-unconfirmed"
            self._usage = incomplete_usage(reason, self._usage["tokens"])
            return
        candidate = census.settle(rows, thread_id=self.thread_id, turn_id=self.turn_id,
            wire_counter=self.wire.ordinary_stop_wire_counter, wire_status=self.wire.terminal,
            wire_observed_at=self.wire.terminal_observed_at)
        if candidate["state"] == "drained":
            reason = stop._revocation_reason or ("drain-counter-regressed" if self._wire_counter_regressed else None)
            if reason is not None:
                candidate = incomplete_usage(reason, candidate["tokens"])
        known, reconciled = self._usage["tokens"], candidate["tokens"]
        if known is not None and (reconciled is None or reconciled["total"] < known["total"]):
            candidate = incomplete_usage(candidate["reason"] or "drain-counter-regressed", known)
        self._usage = candidate

    def _reap_after_archive(self, cutoff: float, before_reap: Callable[[], None] | None) -> None:
        from .registered_pool_containment import measure_calibration_close_phase

        try:
            if (controller := self._active_ordinary_stop) is not None:
                controller.prepare_reap(cutoff)
                if monotonic() >= cutoff:
                    return
            if self.wire is not None and self.wire.terminal is not None:
                with measure_calibration_close_phase("archive_us"):
                    self.archive()
        except (OSError, ValueError, AppServerError):
            # Terminal verification authorizes the RPC route. The retired spool
            # can still preserve evidence after an unsuccessful exchange.
            pass
        finally:
            try:
                if before_reap is not None:
                    before_reap()
            finally:
                self._resources_closed = self._close_wire(cutoff)

    def _verify_retained_archive(self, *, allow_append: bool = False) -> None:
        if self._archived is None:
            return
        try:
            self._require_original_spool()
            source = locate_unique_session(self.spool, self.thread_id)
            current = archive_stamp(self.spool, source)
            if current == self._archive_stamp:
                return
            _require(allow_append and current[:2] == self._archive_stamp[:2] and current[2] > self._archive_stamp[2],
                     "archive-settlement-drift")
            self._capture_archive(source, self._archive_boundary)
        except (OSError, ValueError):
            self._archived = None
            self._archive_reason = "verified-archive-no-longer-present"

    def _require_original_spool(self) -> None:
        _require(self._spool_identity == spool_identity(self.spool), "archive-spool-identity-drift")

    def _close_wire(self, cutoff: float) -> bool:
        if self.wire is None:
            return self.containment is None or self.containment.close().get("cleanup_confirmed") is True
        settled = self.wire.close(cutoff)
        if self._start_ns is not None and self._end_ns is None:
            self._end_ns = monotonic_ns()
        return settled["all_contained"] and settled["resources_closed"]

    def accounting_observation(self) -> dict[str, Any]:
        usage = self._usage
        state = usage["state"]
        if (state == "drained" and self._archived is None) or (state == "complete" and self._active_ordinary_stop is not None):
            usage = incomplete_usage("drain-archive-unconfirmed", usage["tokens"])
        elif state == "incomplete" and self._hard_stop_reason is not None:
            usage = incomplete_usage(self._hard_stop_reason, usage["tokens"])
        return {"session_id": self.thread_id, "usage": deepcopy(usage),
                "archive_state": "archived" if self._archived is not None else "unconfirmed",
                "archive_reason": None if self._archived is not None else self._archive_reason}

    def persist_accounting(self) -> None:
        with self._close_lock:
            if self._start_attempted and self.containment is not None:
                record = {**self.accounting_observation(), "archive": self._archived}
                if record != self._accounting_recorded:
                    self.containment.record("rollout-settlement", record)
                    self._accounting_recorded = record


_POOL_WORKER_EFFECT = _PoolWorker.require_effect


@dataclass(frozen=True, slots=True)
class _PoolWriterAuthorization:
    worker: _PoolWorker
    pending: _transport.PoolWriterRequest
    proof: object

    def __call__(self, release):
        self.worker._authorize_writer(self.pending, self.proof, release)

    def retain_patch_refusal(self, failure: PoolPatchRefused) -> None:
        # The reader or callback wakes waiters after the first fault is latched.
        self.worker.wire._publish_transport_failure(failure, source="writer-callback")


class _ExecutableSchemaCheck(Protocol):
    def require_current(self, executable: str, digest: str) -> None: ...


def original_worker_login(
    effect: object, worker_id: str, worktree: Path | None, spool: Path | None, login_slot: int,
    containment: PoolWorkerContainment | None = None,
) -> tuple[Path, tuple[Path, ...], tuple[str, str, str], _ExecutableSchemaCheck]:
    require(type(effect) is MethodType and effect.__func__ is _POOL_WORKER_EFFECT
            and type(effect.__self__) is _PoolWorker, 'Original retained pool worker required.')
    worker = effect.__self__
    require((worker.child_id, worker.worktree, worker.spool, worker.login_slot)
            == (worker_id, worktree, spool, login_slot) and worker.containment is containment,
            'Original retained pool worker required.')
    effect()
    ordinary = worker.parent._ordinary
    return worker.production_login_home, ordinary.login_homes, worker.selection, ordinary.executable_schema_check


def require_original_writer(effect: MethodType, authorize: object, call_id: str, deadline: float) -> None:
    worker = effect.__self__
    require(type(authorize) is _PoolWriterAuthorization and authorize.worker is worker
            and worker._writer_authorization is authorize and authorize.pending.params['callId'] == call_id
            and worker.limits.deadline == deadline, 'Original retained pool writer required.')


class _WorkerControl:
    """Coordinator callbacks backed by one original worker and state file."""

    def __init__(self, worker, contract):
        self.worker, self.contract = worker, contract

    def callbacks(self):
        return {key: getattr(self, key) for key in
                ("arm", "send_input", "mark_dispatched", "check", "interrupt", "finalize", "close", "sleep")}

    def arm(self, *, state_file, control_turn_id):
        self.worker.require_effect()
        _require((state_file, control_turn_id) == (self.contract["state_file"], self.contract["control_turn_id"]),
                 "control-arm-binding")
        return {"ack": "armed"}

    def send_input(self, *, agent_id, message):
        _require(agent_id == self.worker.thread_id and message == self.worker.task["prompt"], "control-input-binding")
        return {"submission_id": self.worker.start_turn()}

    def mark_dispatched(self, *, submission_id, **_binding):
        _require(submission_id == self.worker.turn_id and self.worker._turn_ready.is_set(), "control-dispatch-binding")

    def check(self, **_binding):
        result = self.worker.poll()
        if result is None:
            return {"decision": "continue"}
        calibrated = self.worker.parent.calibration_only and result["terminal"]["status"] == "interrupted"
        return {"decision": "complete" if result["task_completed"] or calibrated else "interrupt"}

    def interrupt(self, **_binding):
        self.worker.interrupt()

    def finalize(self, *, control_action, **_binding):
        result = self.worker._result
        if self.worker.parent.calibration_only:
            _require(control_action == "interrupt-confirmed" and result is not None
                     and result["terminal"]["status"] == "interrupted", "calibration-interruption-required")
        if control_action == "worker-completed":
            _require(result is not None and result["task_completed"], "control-finalize-without-completion")

    def close(self, **_binding):
        worker = self.worker
        if worker._awaiting_provider():
            return {"close_wait_required": True}
        close_gate = None if worker._withdrew_provisional_writer() else worker.parent.cancel_unreleased_cohort
        _require(worker.close(worker.limits.deadline, before_reap=close_gate), "control-close-unconfirmed")
        if worker.parent.calibration_only or (worker._result or {}).get("task_completed"):
            _require(worker.wire_settled, "control-archive-exchange-unconfirmed")
        return {"ack": "closed"}

    def sleep(self, *, seconds):
        sleep(min(seconds, self.worker.remaining()))

    def evidence(self, state_file):
        _require(state_file == self.contract["state_file"], "control-evidence-binding")
        worker = self.worker
        result = worker._result
        session_disposition, artifact_disposition = "accepted-with-warning", "independent-validation-required"
        if result is not None:
            if result["task_completed"]:
                session_disposition, artifact_disposition = "accepted", "accepted"
            elif not worker.parent.calibration_only:
                # The coordinator closes an unsuccessful worker as interrupted.
                session_disposition, artifact_disposition = "quarantined", "rejected"
        # Verified provider counters belong to the terminal rollout boundary.
        # Pool accounting requires stable token availability through settlement.
        usage = zero_usage()
        tool_calls = worker.wire.findings_tool_count if worker.findings_mode and worker.wire is not None else int(worker._writer_done)
        usage.update(tool_calls=tool_calls, mutations=int(worker._writer_done))
        if worker._start_ns is not None:
            elapsed = (worker._end_ns or monotonic_ns()) - worker._start_ns
            usage["runtime_seconds"] = (elapsed + 999_999_999) // 1_000_000_000
        # The signed cohort cannot release its effects after one original callback withdraws.
        blocked = worker._resources_closed and worker._withdrew_provisional_writer() and not worker.parent._protected_stop_started
        state = canonical_sha256({"terminal": result, "archive": worker._archived})
        return {"state_sha256": state, "usage": usage, "protected_fault": blocked, "control_loss": False,
                "failure_class": "contained-semantic-no-op" if blocked else None,
                "recovery_evidence_sha256": state if blocked else None,
                "reasons": ["original-writer-cohort-withdrawn"] if blocked else [],
                "session_disposition": session_disposition, "artifact_disposition": artifact_disposition}


def _private_path(raw):
    path = Path(raw)
    _require(path.is_absolute() and path == path.resolve() and path != path.parent, "noncanonical-private-path")
    return path


def _inside(path, root):
    _require(path != root and path.is_relative_to(root), "controller-output-outside-control-root")
    return path


def _private_artifact(path, digest, label):
    data = load_private_bytes(path, label)
    _require(_digest(data) == digest, "protected-artifact-drift")
    return data


def _check_factory_source(plan):
    path = Path(__file__).resolve().parents[2] / "registered_pool_qualification.py"
    details = path.lstat()
    _require(Path(plan["runtime_adapter_path"]) == path and stat.S_ISREG(details.st_mode)
             and details.st_uid in (0, os.geteuid()) and details.st_nlink == 1 and not details.st_mode & 0o022
             and _digest(path.read_bytes()) == plan["runtime_adapter_sha256"], "installed-factory-source-drift")


def _read_authority(path: Path, digest: str, *, single_worker: bool) -> dict[str, Any]:
    contents = _private_artifact(path, digest, "contained-pool-authority")
    value = strict_json_loads(contents.decode("utf-8"))
    _require(type(value) is dict and value.get("scope") == _ORDINARY_SCOPE, "unknown-controller-authority")
    _check_authority_phase(value, single_worker=single_worker)
    return value


def _valid_ordinary_stop_grace(value: object) -> TypeGuard[int | float]:
    return ((type(value) is int or type(value) is float)
            and _ORDINARY_STOP_MIN_GRACE_SECONDS <= value <= _ORDINARY_STOP_MAX_GRACE_SECONDS)


def _read_ordinary_stop_grace(state_root: Path) -> float:
    try:
        directory = open_owner_private_directory(state_root)
        try:
            settings = decode_host_record_json(read_host_audit_bytes(directory, "pool-stop.json", 128))
        finally:
            os.close(directory)
    except (OSError, HostRecordError):
        return _ORDINARY_STOP_GRACE_SECONDS
    grace = settings.get("ordinary_stop_grace_seconds")
    return float(grace) if len(settings) == 1 and _valid_ordinary_stop_grace(grace) else _ORDINARY_STOP_GRACE_SECONDS


def _check_authority_phase(value: dict[str, Any], *, single_worker: bool) -> None:
    # The selection is audit evidence. Older authority records remain readable.
    fields = value.keys() - {"model_selection"}
    mode = value.get("mode")
    if single_worker:
        _require(mode == _ORDINARY_MODE and fields == _AUTHORITY_FIELDS, "invalid-single-worker-authority")
    elif mode == _ORDINARY_MODE:
        opportunity = value.get(_OPPORTUNITY_FIELD)
        _require(fields == _AUTHORITY_FIELDS | {_OPPORTUNITY_FIELD} and type(opportunity) is str
                 and re.fullmatch(r"[0-9a-f]{64}", opportunity) is not None, "invalid-qualification-authority")
    else:
        _require(mode == _CALIBRATION_MODE and fields == _AUTHORITY_FIELDS, "invalid-calibration-authority")


def _check_admission(admission, authority):
    _require(type(admission) is PoolAdmissionReservation and type(admission.capability) is FixedCohortAdmissionCapability
             and admission.capability.state == "available" and admission.admitted, "original-admission-required")
    _require(type(admission.receipt) is dict and not validate_reservation_receipt(admission.receipt)
             and admission.receipt["reservation_sha256"] == authority["reservation_sha256"], "admission-receipt-drift")
    beads = authority["beads"]
    required_beads = {"directory", "database", "actor"}
    _require(type(beads) is dict and required_beads <= beads.keys() <= required_beads | {"timeout"}, "beads-binding-invalid")
    claim = admission.claim_adapter
    _require(type(claim) is BeadsClaimAdapter and claim._runner is run_bd_structured
             and (str(claim.directory), claim.database, claim.actor, claim.timeout)
                 == (beads["directory"], beads["database"], beads["actor"], beads.get("timeout")),
             "protected-beads-reader-required")


require_original_pool_admission = _check_admission


@dataclass(frozen=True, slots=True)
class _RetainHardStopFailure(AbstractContextManager):
    """Hold the exact failure from one independently attempted stop operation."""

    failures: list[BaseException]
    operation: str

    def __exit__(self, _kind: type[BaseException] | None, failure: BaseException | None,
                 _traceback: TracebackType | None) -> bool:
        if failure is None:
            return False
        self.failures.append(failure)
        with suppress(BaseException):
            BaseException.add_note(failure, self.operation)
        return True


_MISSING_REQUEST_CAPABILITY = object()


class _OrdinaryStopOwner(Protocol):
    """Begin closing admission and poll for the retained acknowledgement without waiting."""

    census: RegisteredRequestCensus
    def begin_seal(self, cutoff: float) -> None: ...
    def poll_seal(self) -> float | None: ...
    def revoke(self) -> None: ...


def _has_request_acknowledgement(owner: object) -> bool:
    return callable(getattr(owner, "begin_seal", None)) and callable(getattr(owner, "poll_seal", None))


@contextmanager
def _ordinary_selection_lock(lock: Lock | Condition) -> Iterator[None]:
    # A writer may hold either lock across durable journaling and gate release.
    if not lock.acquire(blocking=False):
        def available() -> bool:
            if not lock.acquire(blocking=False):
                return False
            lock.release()
            return True

        raise OrdinaryWithdrawalDeferred("pool-qualification-adapter-ordinary-stop-selection-busy", available)
    try:
        yield
    finally:
        lock.release()


@dataclass(frozen=True, slots=True)
class _OrdinaryStopBinding:
    transaction_id: str
    pool_id: str
    pool_epoch: str
    contract_sha256: str
    reservation_sha256: str
    child_id: str
    wire_epoch: str
    turn: tuple[str, str]


@dataclass(frozen=True, slots=True)
class _OrdinaryStopDecision:
    binding: _OrdinaryStopBinding
    cutoff: float


_WriterHold = tuple[_PoolWriterAuthorization, object]


class _OrdinaryStopController:
    """Seal one original turn before a writer starts or after it settles."""

    def __init__(self, parent: _PoolParent, coordinator: NativePoolCoordinator,
                 worker: _PoolWorker, owner: _OrdinaryStopOwner):
        self.parent, self.coordinator, self.worker, self.owner = parent, coordinator, worker, owner
        self.wire, self.limits = worker.wire, worker.limits
        self.lifetime, self.containment = self.wire.lifetime, worker.containment
        self.signed_deadline = self.limits.deadline
        self.binding = self._original_binding(worker, owner)
        self.decision: _OrdinaryStopDecision | None = None
        census = getattr(owner, "census", _MISSING_REQUEST_CAPABILITY)
        if census is _MISSING_REQUEST_CAPABILITY and all(
            getattr(owner, method, _MISSING_REQUEST_CAPABILITY) is _MISSING_REQUEST_CAPABILITY
            for method in ("begin_seal", "poll_seal")
        ):
            raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-ordinary-stop-request-seal-unavailable")
        _require(_has_request_acknowledgement(owner), "ordinary-stop-original-request-owner-required")
        _require(type(census) is RegisteredRequestCensus, "ordinary-stop-original-request-census-required")
        if not self.wire._has_original_admission_epoch():
            raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-ordinary-stop-request-seal-unavailable")
        _require(self.wire._retains_original_census(census, owner), "original-admission-census-binding")
        self.census = census
        self.applied = self._expired = self._provider_revoked = False
        self._revocation_lock = Lock()
        self._revocation_reason: str | None = None
        self._grace_timer: Timer | None = None
        self._grace_failures: list[BaseException] = []
        self._writer_hold: _WriterHold | None = None
        self._queued_writer: _transport.PoolWriterRequest | None = None

    def _original_binding(self, worker: _PoolWorker, owner: _OrdinaryStopOwner) -> _OrdinaryStopBinding:
        parent, wire, coordinator = self.parent, self.wire, self.coordinator
        child_id = worker.child_id
        _require(worker is self.worker and worker.parent is parent and parent.workers.get(child_id) is worker
                 and not parent.calibration_only and not worker.findings_mode
                 and coordinator.pool_callbacks.get("read_child_evidence") == parent._child_evidence
                 and coordinator._admission_reservation == parent.receipt,
                 "ordinary-stop-original-controller-required")
        self._require_retained_request_owner(worker, owner)
        _require(worker.limits is self.limits and self.limits.deadline == self.signed_deadline
                 and worker._turn_ready.is_set() and worker.thread_id == wire.thread_id
                 and worker.turn_id == self.limits._turns.get(child_id) and wire._wire_turn is not None
                 and wire._wire_turn[:2] == (worker.thread_id, worker.turn_id),
                 "ordinary-stop-original-turn-required")
        contract = coordinator.contract
        return _OrdinaryStopBinding(parent.plan["transaction_id"], contract["pool_id"], contract["pool_epoch"],
                                    contract["contract_sha256"], parent.receipt["reservation_sha256"], child_id,
                                    wire.connection_epoch_sha256, (worker.thread_id, worker.turn_id))

    def _require_retained_request_owner(self, worker: _PoolWorker, owner: _OrdinaryStopOwner) -> None:
        wire = self.wire
        _require(worker.wire is wire and worker.containment is self.containment and wire.lifetime is self.lifetime
                 and owner is self.owner and worker._retains_request_owner(owner),
                 "ordinary-stop-original-request-owner-required")

    def _require_bound(self, worker: _PoolWorker, owner: _OrdinaryStopOwner) -> None:
        binding = self._original_binding(worker, owner)
        _require(_has_request_acknowledgement(owner), "ordinary-stop-original-request-owner-required")
        _require(binding == self.binding and worker._ordinary_stop is self
                 and getattr(owner, "census", None) is self.census and self.wire._retains_original_census(self.census, owner),
                 "ordinary-stop-binding-drift")

    def _require_available(self, worker: _PoolWorker,
                           owner: _OrdinaryStopOwner) -> _WriterHold | _transport.PoolWriterRequest | None:
        self._require_bound(worker, owner)
        progress = self.coordinator.progress()
        if not (progress["status"] in {"admitting", "running", "draining"}
                and worker.child_id in progress["state"]["active_children"]
                and worker._original_turn_is_open()):
            raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-ordinary-stop-original-turn-unavailable")
        if self.latched:
            return None
        if not self.census.can_seal_original(*self.binding.turn, hard_deadline=self.signed_deadline):
            raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-ordinary-stop-request-seal-unavailable")
        if self.limits._provisional_withdrawal is not None:
            raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-original-writer-cohort-withdrawn")
        return self._require_writer_boundary()

    def _require_writer_boundary(self) -> _WriterHold | _transport.PoolWriterRequest | None:
        # A request marks the cohort barrier. A hold identifies the physical gate.
        worker, wire, limits = self.worker, self.wire, self.limits
        pending = wire._pending
        _require(self._queued_writer is None or pending is self._queued_writer, "ordinary-stop-original-writer-unsettled")
        if pending is None:
            _require(self._before_writer_request(), "ordinary-stop-original-writer-unsettled")
            return None
        identity, receipt = self._require_original_writer_reply(pending)
        key = worker.child_id, pending.request_id
        if key in limits._writer_releases:
            self._require_released_writer(pending, key, identity, receipt)
            return None
        if (hold := self._original_writer_hold(pending)) is not None:
            return hold
        _require(not worker._writer_done and not self._child_writer_released()
                 and self._writer_reply_pending(receipt, False) and self._original_writer_item(pending)
                 and self._preparing_writer_lifetime(pending), "ordinary-stop-original-writer-unsettled")
        if self._at_unreleased_writer_barrier(pending):
            return pending
        self._wait_for_original_writer(pending)

    def _at_unreleased_writer_barrier(self, pending: _transport.PoolWriterRequest) -> bool:
        limits = self.limits
        child_id = self.worker.child_id
        if limits._provisional_withdrawal is not None or limits._tools_released or child_id not in limits._provisional_arrivals:
            return False
        if not limits._tools:
            return not limits._provisional_cohort_ready()
        return (limits._provisional_arrivals == limits._children and limits._tools.get((child_id, pending.request_id)) is False
                and bool(limits._overlap_debits.get(child_id)) and not limits._tool_overlap_ready())

    def _before_writer_request(self) -> bool:
        worker, wire, containment = self.worker, self.wire, self.containment
        # The request reader takes the same lock before admitting the callback.
        return (wire._ordinary_refusal is None and not worker._writer_done and worker._writer_authorization is None
                and containment._writer is None and containment._call is None and not wire.qualified_tool_evidence.calls
                and not self._child_tool_debits() and not self._child_writer_released() and self._original_writer_item())

    def _original_writer_item(self, pending: _transport.PoolWriterRequest | None = None) -> bool:
        wire, worker = self.wire, self.worker
        items = [(identity, item) for identity, item in wire._items.items() if item.get("type") == "dynamicToolCall"]
        if len(items) != 1:
            return not items and pending is None
        identity, item = items[0]
        return (identity == (*self.binding.turn, item.get("id"))
                and identity not in wire.requests.completed_items and item.get("status") == "inProgress"
                and (item.get("namespace"), item.get("tool")) == (FINITE_TOOL_NAMESPACE, WRITER_TOOL)
                and (pending is None or wire._matches_writer_item(identity, item, pending.params))
                and _transport.writer_arguments_match(item.get("arguments"), patch_mode=worker.patch_mode,
                    whole_file=worker.whole_file, section_names=worker.section_names))

    def _child_tool_debits(self) -> dict[tuple[str, int | str], bool]:
        return {key: debit for key, debit in self.limits._tools.copy().items() if key[0] == self.worker.child_id}

    def _child_writer_released(self) -> bool:
        return any(child_id == self.worker.child_id for child_id, _ in self.limits._writer_releases.copy())

    def _preparing_writer_lifetime(self, pending: _transport.PoolWriterRequest) -> bool:
        worker, containment = self.worker, self.containment
        # Before release, custody advances from authorization to call to lifetime.
        writer, call, authorization = containment._writer, containment._call, worker._writer_authorization
        debits = self._child_tool_debits()
        if debits and (len(debits) != 1 or debits.get((worker.child_id, pending.request_id)) is not False):
            return False
        if authorization is None:
            return call is None and writer is None
        if not debits or not self._authorizes_writer(authorization, pending) or not self.limits._tools_released:
            return False
        if call is None:
            return writer is None
        return call.authorize is authorization and (writer is None or (writer.factory is containment
                and not writer.gate_released and not writer.contained and not writer.termination_recorded))

    def _wait_for_original_writer(self, pending: _transport.PoolWriterRequest) -> Never:
        self._queued_writer = pending
        raise OrdinaryWithdrawalDeferred("pool-qualification-adapter-ordinary-stop-original-writer-busy",
                                         self._writer_boundary_ready)

    def _writer_boundary_ready(self) -> bool:
        wire = self.wire
        if not wire.requests.lock.acquire(blocking=False):
            return False
        try:
            if not wire._turn_is_open(self.binding.turn):
                return False
            self._require_writer_boundary()
        except OrdinaryWithdrawalDeferred:
            return False
        except PoolQualificationAdapterError:
            # The coordinator checks hard control before revalidating withdrawal.
            return True
        finally:
            wire.requests.lock.release()
        return True

    def _authorizes_writer(self, authorization: object, pending: _transport.PoolWriterRequest) -> TypeGuard[_PoolWriterAuthorization]:
        return (type(authorization) is _PoolWriterAuthorization and authorization.worker is self.worker
                and authorization.pending is pending)

    def _original_writer_hold(self, pending: _transport.PoolWriterRequest) -> _WriterHold | None:
        worker, containment, limits = self.worker, self.containment, self.limits
        authorization, writer, call = worker._writer_authorization, containment._writer, containment._call
        key = worker.child_id, pending.request_id
        if (pending is self.wire._pending and self._authorizes_writer(authorization, pending)
                and writer is not None and call is not None and call.authorize is authorization
                and writer.factory is containment and not worker._writer_done and limits._tools_released
                and limits._tools.get(key) is False and key not in limits._writer_releases
                and writer.awaiting_writer_release()):
            return authorization, writer
        return None

    def withholds_writer(self, pending: _transport.PoolWriterRequest) -> bool:
        """Recheck the original unopened effect while the wire release lock is held."""
        decision = self.decision
        original = self._writer_hold
        if decision is None or original is None or not self.latched:
            return False
        current = self._original_writer_hold(pending)
        return (current is not None and original[0] is current[0] and original[1] is current[1]
                and monotonic() < decision.cutoff and self.wire._turn_is_open(self.binding.turn))

    def _require_released_writer(self, pending: _transport.PoolWriterRequest, key: tuple[str, int | str],
                                 identity: tuple[str, str, str], receipt: QualifiedCall) -> None:
        worker, containment = self.worker, self.containment
        writer, call = containment._writer, containment._call
        _require(self.limits._tools_released and writer is not None and writer.factory is containment
                 and writer.gate_released and call is not None
                 and self._authorizes_writer(call.authorize, pending),
                 "ordinary-stop-original-writer-unsettled")
        if (worker._writer_authorization is call.authorize and not worker._writer_done
                and self.limits._tools.get(key) is False and self.wire.transport_failure is None):
            self._wait_for_original_writer(pending)
        _require(worker._writer_authorization is None and writer.contained and writer.termination_recorded,
                 "ordinary-stop-original-writer-unsettled")
        self._require_retired_writer_reply(pending, key, identity, receipt)

    def _require_retired_writer_reply(self, pending: _transport.PoolWriterRequest, key: tuple[str, int | str],
                                      identity: tuple[str, str, str], receipt: QualifiedCall) -> None:
        # The callback acknowledges the debit before it marks the writer done.
        writer_done = self.worker._writer_done
        debit = self.limits._tools.get(key)
        item_completed = identity in self.wire.requests.completed_items
        if (writer_done and debit is True and receipt.reply is not None and receipt.reply[0]
                and receipt.reply_sent and receipt.completed and item_completed):
            return
        if ((debit is True or debit is False and not writer_done) and not item_completed
                and self._writer_reply_pending(receipt, writer_done)):
            self._wait_for_original_writer(pending)
        _require(False, "ordinary-stop-original-writer-unsettled")

    def _require_original_writer_reply(self, pending: _transport.PoolWriterRequest) -> tuple[tuple[str, str, str], QualifiedCall]:
        wire = self.wire
        identity = wire._identity(pending.params)
        call = wire.qualified_tool_evidence.calls.get(identity)
        _require(identity[:2] == self.binding.turn and call is not None and call.epoch == wire.connection_epoch_sha256
                 and call.request_key == _transport._registered_protocol().request_id_key(pending.request_id)
                 and call.request_sha256 == pending.request_sha256 and not call.reply_failed,
                 "ordinary-stop-original-writer-unsettled")
        return identity, call

    @staticmethod
    def _writer_reply_pending(call: QualifiedCall, writer_done: bool) -> bool:
        return ((not call.reply_sent and not call.completed) if call.reply is None
                else writer_done and call.reply_sent and call.reply[0])

    def decide(self, *, grace_seconds: float = _ORDINARY_STOP_GRACE_SECONDS) -> _OrdinaryStopDecision:
        self.worker.require_effect()
        with _ordinary_selection_lock(self.wire.requests.lock):
            self._require_available(self.worker, self.owner)
            if self.decision is None:
                _require(_valid_ordinary_stop_grace(grace_seconds), "ordinary-stop-invalid-grace")
                now = monotonic()
                signed_deadline = min(self.signed_deadline, now + self.worker.remaining())
                cutoff = min(now + grace_seconds, signed_deadline - _ORDINARY_STOP_CLEANUP_SECONDS)
                if cutoff <= now:
                    raise OrdinaryWithdrawalUnavailable("pool-qualification-adapter-ordinary-stop-signed-grace-unavailable")
                self.decision = _OrdinaryStopDecision(self.binding, cutoff)
            return self.decision

    def apply(self, decision: _OrdinaryStopDecision, worker: _PoolWorker, owner: _OrdinaryStopOwner) -> float:
        self.worker.require_effect()
        with self._apply_locks():
            _require(decision is not None and decision is self.decision, "ordinary-stop-original-decision-required")
            boundary = self._require_available(worker, owner)
            self.limits.remaining()
            _require(not self.latched or monotonic() < decision.cutoff, "ordinary-stop-grace-expired")
            if self.accepts_refusal:
                return decision.cutoff
            self.wire.require_callback_effects()
            self.coordinator._register_ordinary_grace(worker.child_id, int(decision.cutoff * 1_000_000_000) + 1,
                self.expire, preempt=self.preempt, acknowledgement=(self.poll_acknowledgement, self.commit_acknowledgement))
            if monotonic() >= decision.cutoff:
                self.coordinator._discard_ordinary_grace(worker.child_id)
                raise OrdinaryWithdrawalDeferred("pool-qualification-adapter-ordinary-stop-grace-expired", lambda: True)
            self._writer_hold = boundary if isinstance(boundary, tuple) else None
            self.wire._ordinary_stop = decision
            if type(boundary) is _transport.PoolWriterRequest:
                self.limits._provisional_withdrawal = (worker.child_id, boundary.request_id), False
        with self._recover_failed_acknowledgement():
            self._arm_grace_timer(decision.cutoff)
            _require(owner.begin_seal(decision.cutoff) is None, "ordinary-stop-request-cutoff-drift")
        return decision.cutoff

    @contextmanager
    def _apply_locks(self) -> Iterator[None]:
        try:
            with _ordinary_selection_lock(self.wire.requests.lock), _ordinary_selection_lock(self.limits._condition):
                yield
        except OrdinaryWithdrawalDeferred:
            # A deferred selection uses fresh grace until it latches.
            if not self.latched:
                self.decision = None
            raise

    @property
    def latched(self) -> bool:
        return self.decision is not None and self.wire._ordinary_stop is self.decision

    @property
    def accepts_refusal(self) -> bool:
        return self.can_record_seal_cutoff and self._revocation_reason is None

    @property
    def can_record_seal_cutoff(self) -> bool:
        return self.latched and not self.parent._protected_stop_started and self._revocation_reason in (None, "grace-expired")

    def poll_acknowledgement(self) -> float | None:
        if self.applied or not self.accepts_refusal:
            return None
        with self._recover_failed_acknowledgement():
            return self.owner.poll_seal()

    def _notify_provisional_writer(self, cutoff: float) -> bool:
        withdrawal = self.limits._provisional_withdrawal
        if withdrawal is None or withdrawal[0][0] != self.worker.child_id or withdrawal[1]:
            return True
        # Leave the original writer held until the seal frame is on the wire.
        condition = self.limits._condition
        if _transport._REQUEST_ADMISSION_SEAL in self.wire._sent:
            with suppress(OrdinaryWithdrawalDeferred), _ordinary_selection_lock(condition):
                if self.accepts_refusal and monotonic() < cutoff:
                    self.limits._provisional_withdrawal = withdrawal[0], True
                    condition.notify_all()
                    return True
        return False

    def commit_acknowledgement(self, cutoff: float | None) -> bool:
        decision = self.decision
        if self.applied or decision is None or not self.accepts_refusal:
            return True
        if monotonic() >= decision.cutoff:
            self.expire()
            return True
        wire = self.wire
        with self._recover_failed_acknowledgement():
            if cutoff is None:
                self._notify_provisional_writer(decision.cutoff)
                return False
            self.worker.require_effect()
            if not wire.requests.lock.acquire(blocking=False):
                return False
            try:
                self._require_bound(self.worker, self.owner)
                _require(not self.worker._resources_closed and not self.lifetime._ending
                         and wire.process.poll() is None, "ordinary-stop-original-turn-required")
                _require(cutoff == decision.cutoff, "ordinary-stop-request-cutoff-drift")
                _require(self.census.sealed_cutoff == cutoff, "ordinary-stop-request-census-cutoff-drift")
                _require(wire._has_original_admission_ack(cutoff), "ordinary-stop-original-admission-ack-required")
                if not self._notify_provisional_writer(cutoff):
                    return False
                with wire._transport_failure_lock:
                    _require(not wire._retiring.is_set() and wire.transport_failure is None,
                             "worker-wire-no-longer-available")
                    self.applied = self.accepts_refusal and monotonic() < decision.cutoff
            finally:
                wire.requests.lock.release()
        if not self.applied:
            self.expire()
        return True

    @contextmanager
    def _recover_failed_acknowledgement(self) -> Iterator[None]:
        accepted = False
        try:
            yield
            accepted = True
        except OrdinaryWithdrawalUnavailable as failure:
            raise PoolQualificationAdapterError("pool-qualification-adapter-ordinary-stop-owner-seal-failed") from failure
        finally:
            if not accepted:
                try:
                    self.preempt()
                finally:
                    if self.worker._withdrew_provisional_writer():
                        self.limits._latch_protected_stop()
                    self.coordinator._discard_ordinary_grace(self.worker.child_id)

    def _grace_resolved(self, cutoff: float) -> bool:
        observed_at = self.wire.terminal_observed_at
        return (self.applied and self._revocation_reason is None and observed_at is not None and observed_at < cutoff
                and self.census.readiness() is None)

    def _arm_grace_timer(self, cutoff: float) -> None:
        with self._revocation_lock:
            if not self.accepts_refusal:
                return
            timer = self._grace_timer = Timer(max(0, cutoff - monotonic()), self._revoke_at_cutoff, args=(cutoff,))
            timer.daemon = True
        timer.start()

    def _revoke_at_cutoff(self, cutoff: float) -> None:
        # A synchronous peer callback can outlast grace. The scheduler still owns the child transition.
        with self._revocation_lock, _RetainHardStopFailure(self._grace_failures, "Provider grace cutoff failed"):
            if monotonic() >= cutoff and not self._grace_resolved(cutoff):
                self._revoke_locked("grace-expired")

    def expire(self) -> bool:
        decision = self.decision
        if not self.latched or decision is None or monotonic() < decision.cutoff:
            return False
        with self._revocation_lock:
            if self._expired:
                return True
            if self._grace_resolved(decision.cutoff):
                return False
            _require(self._original_binding(self.worker, self.owner) == self.binding,
                     "ordinary-stop-binding-drift")
            failures = self._grace_failures
            try:
                with _RetainHardStopFailure(failures, "Provider grace cutoff retry failed"):
                    self._revoke_locked("grace-expired")
                if failures:
                    raise BaseExceptionGroup("Pool grace cutoff failed", failures)
            finally:
                self._expired = True
                self.coordinator._interrupt_expired_withdrawal(self.worker.child_id)
            return True

    def awaiting_provider(self) -> bool:
        return (self.latched and not self._provider_revoked
                and (not self.applied or self.census.readiness() in _ORDINARY_PROVIDER_PENDING))

    def prepare_reap(self, cutoff: float) -> None:
        if not self.awaiting_provider():
            if self.decision is not None and self._grace_resolved(self.decision.cutoff):
                self._cancel_grace_timer()
            return
        if not self.applied or self.wire.transport_failure is not None:
            self.preempt()
            return
        if (phase := self.census.wait_until_ready(cutoff=cutoff)) in _ORDINARY_PROVIDER_PENDING:
            self.preempt(reason="grace-expired" if phase == "grace-expired" else "hard-stop")

    def preempt(self, *, reason: str = "hard-stop") -> None:
        """Revoke the retained request owner even after the wire reports terminal."""
        with self._revocation_lock:
            self._revoke_locked(reason)

    def confirm_protected_revocation(self) -> None:
        with self._revocation_lock:
            self._provider_revoked = True
            self._cancel_grace_timer()

    def _cancel_grace_timer(self) -> None:
        if self._grace_timer is not None:
            self._grace_timer.cancel()

    def _revoke_locked(self, reason: str) -> None:
        if self._provider_revoked:
            return
        # Fence settlement before provider shutdown. Cohort preemption must reach
        # every provider before interrupt or retirement takes a wire request lock.
        try:
            self.fence(reason)
        finally:
            self.owner.revoke()
        self._provider_revoked = True
        self._cancel_grace_timer()

    def fence(self, reason: str) -> None:
        with self.wire._transport_failure_lock, self.census._changed:
            reason = self._revocation_reason = self._revocation_reason or self.census._stop_reason or reason
            if reason == "grace-expired" and self.latched and (decision := self.decision) is not None:
                self.census.seal(decision.cutoff)
            self.census.preempt(reason)


class _PoolParent:
    """One selected source, approved plan and immutable controller inputs."""

    _protected_stop_started = False

    def __init__(self, plan, authority_path, admission, capability, ordinary):
        self.plan = deepcopy(plan)
        self._ordinary = ordinary
        self.authority_path = _private_path(authority_path)
        self.authority = self._read_authority()
        if (selection := self.authority.get("model_selection")) is not None:
            _require(type(selection) is dict and (selection.get("model"), selection.get("effort")) == ordinary.selection[:2],
                     "audit-model-selection-drift")
        self._capability = capability
        _check_admission(admission, self.authority)
        self.admission = admission
        self.receipt = deepcopy(dict(admission.receipt))
        self.claim_adapter = BeadsClaimAdapter(**self.authority["beads"])
        self.workers, self.controls = {}, {}
        self.limits = None
        self._ordinary_stop_grace_seconds: float | None = None
        self._started = 0
        self._prepare_paths()
        self._prepare_children()
        if self.calibration_only:
            _require(capability is None, "calibration-capability-attachment-refused")
        else:
            self._validate_capability()

    @property
    def calibration_only(self):
        return self.authority["mode"] == _CALIBRATION_MODE

    def _prepare_paths(self):
        settings = self.authority
        fixture = _private_path(settings["fixture_root"])
        root = _private_path(settings["control_root"])
        _require(not (fixture.is_relative_to(root) or root.is_relative_to(fixture)), "fixture-and-control-roots-overlap")
        require_private_roots((fixture, root, self.authority_path.parent))
        details = root.lstat()
        _require(stat.S_ISDIR(details.st_mode) and details.st_uid == os.geteuid() and not details.st_mode & 0o022,
                 "control-root-not-private")
        self.fixture_root, self.control_root = fixture, root
        ordinary = self._ordinary
        self.protected_roots = (root, self.authority_path.parent, ordinary.project, ordinary.integration_root,
                                ordinary.ledger.root, ordinary.lease_registry_path)
        journal_path = _inside(_private_path(settings["journal_path"]), root)
        self.journal = TransactionJournal(journal_path, self.plan["transaction_id"])
        self.files = {key: root / name for key, name in (("state_file", "pool-state.json"),
            ("decision_file", "pool-decision.json"), ("control_file", "pool-control.json"))}
        self.leases = PoolLeaseRegistry(ordinary.lease_registry_path)

    def _worktree_for(self, child_id):
        return self._ordinary.children[child_id].worktree

    def _prepare_children(self):
        children = self.plan["children"]
        self.children = {row["child_id"]: row for row in children}
        self.tasks = ordinary_tasks.ordinary_pool_tasks(self._ordinary, children, self.authority)
        spools = self.authority["spools"]
        _require(type(spools) is dict and spools.keys() == self.children.keys(), "worker-spool-set-drift")
        self.spools = {key: _private_path(value) for key, value in spools.items()}
        self._verify_spool_topology()

    def _verify_spool_topology(self):
        custody = {spool.parent for spool in self.spools.values()}
        _require(len(custody) == len(self.spools), "worker-spool-custody-reused")
        for root in (self.fixture_root, *self.protected_roots, *custody):
            _require(not any(other != root and (other.is_relative_to(root) or root.is_relative_to(other))
                             for other in custody), "worker-spool-overlap")
        _require(not custody.intersection((self.fixture_root, *self.protected_roots)), "worker-spool-visible-to-parent")
        require_private_roots((*custody, *self.spools.values()))

    def _read_host_inputs(self):
        host = self.authority["host"]
        _require(type(host) is dict and _HOST_FIELDS <= host.keys() <= _HOST_FIELDS | {"model_catalog"}, "host-inputs-invalid")
        inputs = {key: host[key] for key in _HOST_FIELDS}
        if catalog := host.get("model_catalog"):
            path, digest = catalog["path"], catalog["sha256"]
            inputs["model_catalog"] = (_private_artifact(_private_path(path), digest, "contained-pool-catalog"), digest)
        return inputs

    def bind_limits(self, limits):
        from cwo_core.native_pool_deferred_context import is_claimed_contained_pool_admission
        from cwo_core.native_pool_qualification_stage import PoolQualificationRunLimits

        _require(type(limits) is PoolQualificationRunLimits and self.limits is None, "original-stage-limits-required")
        self._require_stage_mode(limits)
        admission = getattr(limits, "_contained_admission", None)
        _require(is_claimed_contained_pool_admission(admission)
                 and admission._selection.runtime.start_worker_session.__self__ is self
                 and limits._allowance.ordinary is self._ordinary, "original-contained-stage-limits-required")
        self.limits = limits
        self.require_effect()

    def _require_stage_mode(self, limits):
        _require(self.calibration_only is (getattr(limits, "calibration_only", False) is True),
                 "original-stage-mode-drift")

    def require_effect(self, *, settlement: bool = False):
        native_live_availability.require_registered_contained_pool_live()
        _require(self.limits is not None, "stage-limits-unbound")
        self._require_stage_mode(self.limits)
        if self._protected_stop_started:
            _require(settlement, self.limits._refusal or "run-effects-closed")
            self.limits._remaining_for_settlement()
        else:
            self.limits.remaining()
        self.limits._require_intent()

    def cancel_unreleased_cohort(self):
        # A closed worker can no longer contribute to the one-shot barrier.
        # Release the waiting receivers before joining their transport threads.
        if self.calibration_only or all(task.get("output_mode") == FINDINGS_REPORT for task in self.tasks.values()):
            return
        limits = self.limits
        with limits._condition:
            if not limits._tools_released:
                limits._close_locked()

    def _ordinary_stop_controller(self, coordinator: NativePoolCoordinator,
                                  worker: _PoolWorker, owner: _OrdinaryStopOwner) -> _OrdinaryStopController:
        from cwo_core.native_pool import NativePoolCoordinator

        _require(type(coordinator) is NativePoolCoordinator and type(worker) is _PoolWorker
                 and worker.parent is self and self.workers.get(worker.child_id) is worker
                 and type(worker.wire) is _WorkerWire, "ordinary-stop-original-controller-required")
        with _ordinary_selection_lock(worker.wire.requests.lock):
            if worker._ordinary_stop is None:
                worker._ordinary_stop = _OrdinaryStopController(self, coordinator, worker, owner)
            controller = worker._ordinary_stop
            _require(controller.coordinator is coordinator and controller.owner is owner,
                     "ordinary-stop-original-controller-required")
            return controller

    def bind_withdrawal_eligibility(self, coordinator: NativePoolCoordinator) -> Callable[[frozenset[str]], frozenset[str]] | None:
        """Retain the original live-session request owners before publishing selections."""
        _require(coordinator.pool_callbacks.get("read_child_evidence") == self._child_evidence
                 and coordinator._admission_reservation == self.receipt, "ordinary-stop-original-controller-required")
        candidates = {}
        for child_id, worker in self.workers.items():
            owner = worker.wire.lifetime.provider_network
            census = getattr(owner, "census", None)
            if (type(census) is RegisteredRequestCensus and _has_request_acknowledgement(owner)
                    and worker._retains_request_owner(owner) and worker.wire._reserve_original_admission_census(census, owner)):
                candidates[child_id] = (worker, owner, census)

        def available(active: frozenset[str]) -> frozenset[str]:
            if (self.limits._provisional_withdrawal is not None
                    or self.limits._seconds_left() <= _ORDINARY_STOP_CLEANUP_SECONDS):
                return frozenset()
            return frozenset(child_id for child_id in active.intersection(candidates)
                             if self._withdrawal_eligible(*candidates[child_id]))

        return available if candidates else None

    def _withdrawal_eligible(self, worker: _PoolWorker, owner: _OrdinaryStopOwner, census: RegisteredRequestCensus) -> bool:
        wire = worker.wire
        return (getattr(owner, "census", None) is census and _has_request_acknowledgement(owner)
                and wire._retains_original_census(census, owner)
                and worker.parent is self and self.workers.get(worker.child_id) is worker and worker._retains_request_owner(owner)
                and worker.limits is self.limits and wire._ordinary_stop is None and worker._original_turn_is_open()
                and worker.thread_id == wire.thread_id and worker.turn_id == self.limits._turns.get(worker.child_id)
                and census.can_seal_original(worker.thread_id, worker.turn_id, hard_deadline=self.limits.deadline))

    def withdraw_worker(self, coordinator: NativePoolCoordinator, child_id: str) -> float:
        """Use the running child's original provider owner and wire turn."""
        worker = self.workers.get(child_id) if type(child_id) is str else None
        _require(worker is not None and worker.wire is not None and worker.wire.lifetime is not None,
                 "ordinary-stop-original-worker-required")
        worker.require_effect()
        owner = worker.wire.lifetime.provider_network
        controller = self._ordinary_stop_controller(coordinator, worker, owner)
        if self._ordinary_stop_grace_seconds is None:
            _require(worker.containment is not None, "ordinary-stop-original-worker-required")
            self._ordinary_stop_grace_seconds = _read_ordinary_stop_grace(worker.containment.host_records.state_root)
        return controller.apply(controller.decide(grace_seconds=self._ordinary_stop_grace_seconds), worker, owner)

    def read_bead(self, bead_id):
        native_live_availability.require_registered_contained_pool_live()
        self._ordinary.require_current()
        _require(bead_id in {child["bead_id"] for child in self.children.values()}, "unbound-bead-read")
        return self.claim_adapter.show_exact(bead_id)

    def _read_authority(self) -> dict[str, Any]:
        return _read_authority(self.authority_path, self.plan["authority_sha256"], single_worker=self._ordinary.single_worker)

    def _verify_artifacts(self):
        _check_factory_source(self.plan)
        _require(self._read_authority() == self.authority, "retained-authority-drift")
        for name in ("candidate_manifest", "controller_overlay"):
            path = _private_path(self.authority["artifacts"][name])
            _private_artifact(path, self.plan[name + "_sha256"], "contained-pool-" + name)

    def _validate_capability(self):
        if self._ordinary.single_worker:
            _require(self._capability is None and len(self.children) == 1 and self.receipt["candidate_mode"] == "single",
                     "original-single-worker-admission-required")
            return None
        from cwo_core.native_pool_deferred_context import QUALIFICATION_ADAPTER_VERSION, QUALIFICATION_SURFACE
        from .registered_pool_qualification_capability import (
            ConnectedPoolCallbackCapability,
            require_connected_callback_capability,
        )

        _require(not self.calibration_only and type(self._capability) is ConnectedPoolCallbackCapability,
                 "original-connected-capability-required")
        receipt = require_connected_callback_capability(self._capability, self, self.authority[_OPPORTUNITY_FIELD])
        _require(not validate_capability_receipt(receipt) and receipt["adapter_version"] == QUALIFICATION_ADAPTER_VERSION
                 and receipt["execution_surface"] == QUALIFICATION_SURFACE
                 and receipt["requested_cap"] == len(self.children), "independent-connected-capability-required")
        return deepcopy(receipt)

    def _validate_policy(self):
        from cwo_core.native_tool_isolation import (
            contained_findings_tool_policy, contained_findings_tool_surface,
            contained_pool_tool_policy, contained_pool_tool_surface,
        )

        rows = self.authority["preflight_template"]["children"]
        _require({row["child_id"] for row in rows} == self.children.keys() and len(rows) == len(self.children),
                 "preflight-child-set-drift")
        for row in rows:
            child_id = row["child_id"]
            task = self.tasks[child_id]
            findings = task.get("output_mode") == FINDINGS_REPORT
            policy = contained_findings_tool_policy() if findings else contained_pool_tool_policy()
            surface = contained_findings_tool_surface() if findings else contained_pool_tool_surface()
            approved_prompt = self._ordinary.children[child_id].prompt if findings and self.calibration_only else task["prompt"]
            _require(row.get("tool_policy") == policy and row.get("tool_surface") == surface
                     and row.get("prompt") == approved_prompt and row.get("worktree") == str(self._worktree_for(child_id)),
                     "preflight-contained-policy-drift")

    def _validate_static_admission(self):
        bindings = {row["child_id"]: row for row in self.receipt["child_bindings"]}
        _require(bindings.keys() == self.children.keys(), "admitted-child-set-drift")
        for child_id, child in self.children.items():
            binding = bindings[child_id]
            pinned = ("bead_id", "work_unit_id", "requested_model", "worktree_identity_sha256")
            _require(all(binding[field] == child[field] for field in pinned)
                     and binding == self._derive_admitted_binding(child_id), "admitted-child-before-session-drift")

    def prepare(self, plan):
        self.require_effect()
        _require(plan == self.plan, "approved-plan-drift")
        self._verify_artifacts()
        events = self.journal.read()
        _require(bool(events) and events[0]["details"].get("plan_sha256") == plan["plan_sha256"]
                 and any(row["event_type"] == "qualification-accounting-intent" for row in events), "original-run-journal-required")
        _check_admission(self.admission, self.authority)
        if not self.calibration_only:
            self._validate_capability()
        self._validate_policy()
        self._validate_static_admission()
        self.host_inputs = self._read_host_inputs()
        return {key: plan[key] for key in ("candidate_manifest_sha256", "controller_overlay_sha256",
                                           "authority_sha256", "runtime_adapter_sha256")}

    def release(self, plan, _context, _readiness):
        self.require_effect()
        _require(plan == self.plan, "release-plan-drift")
        self._verify_artifacts()
        return deepcopy(self.authority["release_artifacts"])

    def session_count(self):
        return self._started

    def session_attempted(self):
        self._started += 1

    def start_prelude(self, *_args):
        raise PoolQualificationAdapterError("pool-qualification-adapter-prelude-unavailable")

    def start_worker(self, child, context):
        self.require_effect()
        child_id = child["child_id"]
        _require(self.children.get(child_id) == child and child_id not in self.workers
                 and context["transaction_allocation"]["child_id"] == child_id, "worker-allocation-drift")
        task = self.tasks[child_id]
        login_slot = int(task["worker_slot"].rsplit("-", 1)[1])
        worker = _PoolWorker(self, child, task, self._worktree_for(child_id), self.spools[child_id], login_slot)
        self.workers[child_id] = worker
        return worker.start()

    def _bind_worker_control(self, render):
        child_id = render["child_id"]
        worker = self.workers[child_id]
        root = self.control_root
        state_file = _inside(_private_path(render["state_file"]), root)
        control_file = _inside(_private_path(render["control_contract_file"]), root)
        _require(state_file != control_file and not os.path.lexists(state_file) and not os.path.lexists(control_file),
                 "controller-artifact-already-present")
        control = build_control_turn_contract(state_file=str(state_file), agent_id=worker.thread_id,
            control_turn_id=render["control_turn_id"], task_sha256=worker._prompt_sha256(), poll_interval_ms=POOL_POLL_INTERVAL_MS)
        ids = {"agent_id": worker.thread_id, "session_id": worker.thread_id}
        state = deepcopy(self.authority["initial_states"][child_id])
        write_private_artifact(state_file, {**state, **ids})
        write_private_artifact(control_file, control)
        self.controls[child_id] = _WorkerControl(worker, control)
        return {**render, **ids}

    def _live_revalidate(self, binding):
        self.require_effect()
        self._verify_artifacts()
        return self._derive_admitted_binding(binding["child_id"])

    def _derive_admitted_binding(self, child_id):
        effective = next(row for row in self.authority["preflight_template"]["children"] if row["child_id"] == child_id)
        worktree = self._worktree_for(child_id)
        scope = self.children[child_id]["write_paths"]
        identity = canonical_sha256(capture_workspace_snapshot(worktree, allowed_paths=scope)["identity"])
        bead_id = self.children[child_id]["bead_id"]
        return build_admission_child_binding(self.authority["readiness_evidence"],
            self.authority["work_estimates"][bead_id], bead_id=bead_id, child_id=child_id,
            packet_id=effective["packet_id"], packet_sha256=effective_child_packet_sha256(effective),
            worktree_identity_sha256=identity)

    def _launch_options(self, contract, capability):
        monitor = PoolWorkspaceMonitor(contract, integration_root=self._ordinary.integration_root,
            child_worktrees={key: worker.worktree for key, worker in self.workers.items()})
        guards = {key: worker.containment._workspace_capture_guard for key, worker in self.workers.items()
                  if worker.patch_mode}

        def compare_workspaces(*, contract: Mapping[str, Any], phase: str) -> dict[str, Any]:
            return monitor.compare(contract=contract, phase=phase, child_capture_guards=guards)

        return {**self.files, "lease_registry": self.leases, "claim_adapter": self.claim_adapter,
                "live_revalidate": self._live_revalidate, "capability_receipt": capability,
                "pool_callbacks": {"monotonic_ns": monotonic_ns, "now_utc": lambda: datetime.now(timezone.utc),
                    "sleep": self._pool_sleep, "read_child_evidence": self._child_evidence, "compare_workspaces": compare_workspaces}}

    def _pool_sleep(self, *, seconds):
        sleep(min(seconds, self.limits.remaining()))

    def _child_evidence(self, *, child_id, state_file):
        return self.controls[child_id].evidence(state_file)

    def bind_admitted_launch(self, plan, allocations, _context):
        self.require_effect()
        _require(not self.calibration_only, "calibration-cannot-bind-productive-launch")
        self._require_original_cohort(plan, allocations)
        _check_admission(self.admission, self.authority)
        capability = self._validate_capability()
        render = deepcopy(self.authority["render_request"])
        _require(render["integration_root"] == str(self._ordinary.integration_root), "integration-root-drift")
        render["children"] = [self._bind_worker_control(child) for child in render["children"]]
        render["admission_reservation"] = self.receipt
        contract = build_pool_contract(render, capability_receipt=capability, enable_concurrency=True)
        request = self._bind_preflight(contract)
        preflight = run_pool_preflight(request)
        _require(preflight.get("accepted") is True, "original-pool-preflight-refused")
        self._bind_protected_stop()
        return AdmittedPoolLaunch(self.receipt, self.admission.capability, contract, request, preflight,
            {key: control.contract for key, control in self.controls.items()},
            {key: task["prompt"] for key, task in self.tasks.items()},
            {key: control.callbacks() for key, control in self.controls.items()}, self._launch_options(contract, capability))

    def _bind_protected_stop(self) -> None:
        revocations = []
        for child_id, worker in self.workers.items():
            lifetime = worker.wire.lifetime
            _require(worker.parent is self and worker.child_id == child_id and lifetime is worker.containment._appserver
                     and worker.wire.process is lifetime.process, "protected-stop-original-lifetime-required")
            provider = lifetime.provider_network
            if provider is not None:
                revocations.append((worker, provider, provider.revoke))
        self.limits._contained_admission.bind_protected_stop(partial(self._stop_protected_cohort, tuple(revocations)))

    def _require_original_cohort(self, plan, allocations):
        threads = {key: worker.thread_id for key, worker in self.workers.items()}
        _require(plan == self.plan and not self.controls and len(allocations) == len(self.children)
                 and threads.keys() == self.children.keys() and all(threads.values())
                 and {row["child_id"]: row["session_id"] for row in allocations} == threads,
                 "admitted-startup-set-drift")

    def bind_calibration_controls(self, plan, allocations, _context):
        """Bind the original controls without building a productive dispatch contract."""
        self.require_effect()
        _require(self.calibration_only, "calibration-control-scope-required")
        self._require_original_cohort(plan, allocations)
        self._verify_artifacts()
        self._require_render_children()
        for child in self.authority["render_request"]["children"]:
            self._bind_worker_control(child)
        return dict(self.controls)

    def _require_render_children(self):
        children = self.authority["render_request"]["children"]
        _require(len(children) == len(self.children) and {row["child_id"] for row in children} == self.children.keys(),
                 "control-render-child-set-drift")

    def _bind_preflight(self, contract):
        request = deepcopy(self.authority["preflight_template"])
        request.update(pool_contract=contract, admission_reservation=self.receipt)
        for row in request["children"]:
            thread_id = self.workers[row["child_id"]].thread_id
            row.update(session_id=thread_id, agent_id=thread_id)
        return request

    def _record_hard_stop_usage(self, failures: list[BaseException], *, deadline_expired: bool = False) -> None:
        limits = self.limits
        expired = deadline_expired or (limits is not None and (
            limits._deadline_observed or limits._refusal == "run-deadline-expired" or monotonic() >= limits.deadline))
        reason = "hard-deadline" if expired else "hard-stop"
        for child_id, worker in self.workers.items():
            with _RetainHardStopFailure(failures, f"Original pool worker {child_id} hard-stop accounting failed"):
                if worker._resources_closed:
                    continue
                if (controller := worker._active_ordinary_stop) is not None:
                    controller.fence(reason)
                elif worker.wire is None or worker.wire.terminal is None:
                    worker._hard_stop_reason = worker._hard_stop_reason or reason

    def _close_stop_authority(self, failures: list[BaseException]) -> None:
        with _RetainHardStopFailure(failures, "Original pool effect authority closure failed"):
            if self.limits is not None:
                self.limits._close()

    def _begin_hard_stop(self, *, deadline_expired: bool = False) -> list[BaseException]:
        failures: list[BaseException] = []
        with _RetainHardStopFailure(failures, "Original pool effect authority latch failed"):
            if self.limits is not None:
                self.limits._latch_protected_stop()
        with _RetainHardStopFailure(failures, "Original pool hard-stop accounting failed"):
            self._record_hard_stop_usage(failures, deadline_expired=deadline_expired)
        return failures

    def _hard_cleanup(self, cutoff: float, *, deadline_expired: bool = False) -> bool:
        failures = self._begin_hard_stop(deadline_expired=deadline_expired)
        for child_id, worker in self.workers.items():
            if worker.containment is not None:
                with _RetainHardStopFailure(failures, f"Original pool worker {child_id} provider revocation failed"):
                    if (controller := worker._active_ordinary_stop) is not None:
                        controller.preempt()
                    else:
                        worker.containment.revoke_provider_network()
        self._close_stop_authority(failures)
        if not failures:
            return self.cleanup(cutoff)
        with _RetainHardStopFailure(failures, "Original pool worker settlement failed"):
            self.cleanup(cutoff)
        raise BaseExceptionGroup("Pool hard stop failed", failures)

    def _stop_protected_cohort(self, revocations: tuple[tuple[_PoolWorker, object, Callable[[], None]], ...]) -> None:
        self._protected_stop_started = True
        failures = self._begin_hard_stop()
        revoked = []
        for worker, provider, revoke in revocations:
            with _RetainHardStopFailure(failures, f"Original pool worker {worker.child_id} provider revocation failed"):
                revoke()
                revoked.append((worker, provider))
        for worker, provider in revoked:
            with _RetainHardStopFailure(failures, f"Original pool worker {worker.child_id} revocation recording failed"):
                if (controller := worker._active_ordinary_stop) is not None:
                    _require(controller.owner is provider, "protected-stop-original-request-owner-required")
                    controller.confirm_protected_revocation()
        self._close_stop_authority(failures)
        if failures:
            raise BaseExceptionGroup("Pool hard stop failed", failures)

    def cleanup(self, cutoff: float, *, hard: bool = False) -> bool:
        if hard:
            return self._hard_cleanup(cutoff)
        settled = True
        for worker in self.workers.values():
            try:
                settled = bool(worker.close(cutoff)) and settled
            except Exception:
                settled = False
            try:
                worker.persist_accounting()
            except (OSError, ValueError):
                settled = False
        return settled

    def worker_accounting(self, phase: str) -> list[dict[str, Any]]:
        return [{"worker_id": worker.child_id, "phase": phase, **worker.accounting_observation()}
                for worker in self.workers.values() if worker._start_attempted]

    def contain(self, _started, reason: str, _context):
        self._hard_cleanup(monotonic() + 1, deadline_expired=reason == "pool-qualification-run-deadline-expired")
        return {"all_contained": all(worker._resources_closed for worker in self.workers.values())}

    def validate(self, launched, _context):
        _require(not self.calibration_only, "calibration-cannot-validate-productive-launch")
        pool_receipt = launched.get("pool_receipt", {})
        hard = pool_receipt.get("pool_disposition") == "quarantined" and any(
            not worker._resources_closed for worker in self.workers.values())
        if not hard:
            self.cancel_unreleased_cohort()
        settled = self.cleanup(self.limits.deadline, hard=hard)
        retain_transport_failures(self.start_worker)
        workers = {key: self._settlement(worker) for key, worker in self.workers.items()}
        accepted = settled and pool_receipt.get("accepting") is True
        accepted = accepted and len(workers) == len(self.children) and all(row["task_completed"] and row["wire_settled"]
                                                                          for row in workers.values())
        return {"accepted": accepted, "healthy_evidence_retained": settled, "atomic_promotion_authorized": False,
                "worker_observations": workers}

    @staticmethod
    def _settlement(worker):
        startup = worker._startup
        profile = None if startup is None else {"id": startup.profile,
            "owner_identity_sha256": startup.owner_identity_sha256, "widening_refused": worker._widening_refused}
        report = {"archive": worker._archived, "tools": worker.retained_tools(), **worker.accounting_observation(),
                  "task_completed": worker._result is not None and worker._result["task_completed"],
                  "wire_settled": worker.wire_settled,
                  "thread_profile": profile,
                  "host": None if worker.containment is None else worker.containment.receipt()}
        result = worker._result or {}
        if worker._model_selection is not None:
            selection = dict(worker._model_selection)
            observation = result.get("model_selection_observation")
            report["model_selection_confirmed"] = observation is not None
            if observation is not None:
                selection["verification_status"] = "confirmed"
                report["model_selection_evidence"] = {"session_id": worker.thread_id, "turn_id": worker.turn_id,
                                                      "boundary_sha256": result["boundary"]["boundary_sha256"],
                                                      "turn_context": deepcopy(observation)}
            report["model_selection"] = selection
        for key in ("findings_receipt", "findings_refusal", "tool_run_receipt"):
            if key in result:
                report[key] = deepcopy(result[key])
        if "findings_receipt" in result and report["wire_settled"]:
            report["findings_origin"] = {
                "thread_id": worker.thread_id, "turn_id": worker.turn_id,
                "connection_epoch_sha256": worker.wire.connection_epoch_sha256,
                "terminal_boundary_sha256": result["boundary"]["boundary_sha256"],
                "rollout_source_identity_sha256": result["boundary"]["source_identity_sha256"],
                "archive_sha256": canonical_sha256(worker._archived),
                "wire_proofs": deepcopy(result["findings_wire_proofs"]),
            }
        return report

    def runtime(self):
        return TransactionRuntime(self.session_count, self.read_bead, self.prepare, self.start_prelude,
            self.release, self.release, self.start_worker, self.bind_admitted_launch, self.contain, self.validate)


def is_original_pool_parent(parent: object) -> TypeGuard[_PoolParent]:
    return type(parent) is _PoolParent


def is_original_pool_control(control: object) -> TypeGuard[_WorkerControl]:
    return type(control) is _WorkerControl


def original_calibration_parent(runtime: TransactionRuntime) -> _PoolParent:
    from .registered_pool_qualification_capability import CallbackCalibrationError

    starter, prepare = runtime.start_worker_session, runtime.prepare
    if (type(starter) is not MethodType or type(prepare) is not MethodType
            or type(starter.__self__) is not _PoolParent or starter.__func__ is not _PoolParent.start_worker
            or prepare.__self__ is not starter.__self__ or prepare.__func__ is not _PoolParent.prepare):
        raise CallbackCalibrationError("original-calibration-parent-required")
    return starter.__self__


def retain_transport_failures(start_worker: object) -> None:
    """Append private diagnostics for closed workers from the original pool."""
    if (type(start_worker) is not MethodType or type(start_worker.__self__) is not _PoolParent
            or start_worker.__func__ is not _PoolParent.start_worker):
        return
    for worker in start_worker.__self__.workers.values():
        try:
            if worker.wire is not None and worker.containment._closed:
                observation = worker.wire.take_transport_failure_observation()
                if observation is not None:
                    worker.containment.record("transport-failed", observation)
        except Exception:
            # An optional receipt cannot replace the already computed settlement.
            pass
