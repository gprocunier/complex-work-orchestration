"""Stdlib JSON-RPC client for one trusted Codex app-server over stdio.

Moved from ``scripts/run_native_pool_live_canaries.py``, which still re-exports
``AppServer``, its constants and helpers. The current client enforces the default-off native launch
hold; the recorded historical source remains unchanged.

Raw launch requires explicit absolute executable/home paths or a verified
capture binding. The child receives that home and the executable's directory
as PATH; construction never falls back to the user's default Codex home.
"""

from __future__ import annotations

import copy
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import re
import stat
import subprocess
import threading
import time
from types import ModuleType
from typing import Any, Callable, Mapping, TYPE_CHECKING
import uuid
from cwo_core import invocation_ledger
from cwo_core import native_live_availability as live_availability

from cwo_core.codex_protocol_capabilities import CapabilityError, check_codex_capabilities
from cwo_core.codex_tool_surface import (
    ALLOWLIST_PARAMETER as CONFIG_TOOL_ALLOWLIST_PARAMETER,
    CodexToolSurfaceError,
    DIRECT_TOOL_TRANSPORT,
    NAMESPACED_EXEC_TOOL_TRANSPORT,
    require_surface_proof,
    thread_start_enforcement_params,
    prepare_capture_binding,
    require_capture_binding,
    discover_codex_binary,
    tool_transport_instructions,
    tool_profile_is_mutable,
    require_zero_endpoint_inventory,
)
from cwo_core.native_canary_contracts import canonical_sha256 as domain_sha256
from cwo_core.native_live_allocation_ledger import (
    EXPECTED_ROLES,
    NativeLiveAllocationLedgerStore,
    IdentityCapabilityRegistry as _IdentityCapabilityRegistry,
    TurnNegativeResponseObserverBinding as _TurnNegativeResponseObserverBinding,
)
from cwo_core.native_pool_contracts import write_private_artifact
from cwo_core.native_pool_deferred_attestation import writer_arguments_match
from cwo_core.native_pool_deferred_context import DeferredAttestationError
from cwo_core.native_pool_qualification_errors import (
    PoolContainmentError, PoolPatchRefused, PoolQualificationAdapterError, require_pool_qualification as _require_pool_qualification,
)
from cwo_core.native_pool_qualification_patch import require_patch_preimage
from cwo_core.native_pool_transaction import NativePoolTransactionError
from cwo_core.native_session_boundary import NativeSessionBoundaryError, NativeSessionPartialRecordError
from cwo_core.native_tool_isolation import CONTAINED_POOL_WRITER_NAME as WRITER_TOOL
from .. import registered_findings_commands as findings
from .protocol_pipes import DeadlineProtocolInput
from cwo_core.outbound_screen import OutboundRefused
from cwo_core.prepared_outbound import PreparedSource, prepare_json_frame
from cwo_core.native_turn_dispatch import (
    TURN_ABSENCE_PROOF_ARTIFACT_TYPE,
    TurnDispatchReservation,
    evolve_turn_dispatch_record,
    seal_turn_absence_proof,
    validate_turn_dispatch_record,
)
from cwo_core.supervision.transport.errors import (
    AmbiguousTurnStartError,
    AppServerError,
    AppServerRpcError,
    OfflineHostError,
)
from cwo_core.supervision.transport.private_io import (
    ensure_private_control_directory as _private_control_directory,
    open_private_control_lock as _open_private_control_lock,
    load_private_json,
)

if TYPE_CHECKING:
    from .. import original_wire_receipts as original_receipts
    from ..registered_request_census import RegisteredRequestCensus
    from .registered_tool_observations import QualifiedCall


EXACT_MODEL = "gpt-5.3-codex-spark"
THREAD_PHASE_LIVE_CANARY = "live-canary"
THREAD_PHASE_PRECOMMIT_FIT = "precommit-fit"
THREAD_START_PHASES = frozenset(
    {
        THREAD_PHASE_LIVE_CANARY,
        THREAD_PHASE_PRECOMMIT_FIT,
    }
)
CONTROL_TURN_ID = "complex-work-orchestration-18w.6-live-canary-control-turn"
THREAD_READ_TIMEOUT_SECONDS = 15.0
AMBIGUOUS_TURN_DISCOVERY_TIMEOUT_SECONDS = 5.0
AMBIGUOUS_TURN_DISCOVERY_POLL_SECONDS = 0.05
# Limits cover one connection. Overflow refuses the connection instead of
# dropping history that callers use for turn correlation and accounting.
MAX_FRAME_BYTES = 1024 * 1024
MAX_RESPONSES = 128
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_NOTIFICATIONS = 4096
MAX_NOTIFICATION_BYTES = 8 * 1024 * 1024
_HOST_MODEL_CONTEXT_METHODS = frozenset({
    "turn/start", "turn/steer", "review/start", "thread/start", "thread/resume",
    "thread/fork", "thread/goal/set", "thread/inject_items", "thread/attachment/add",
    "thread/metadata/update",
})
_QUALIFICATION_RPC = _IdentityCapabilityRegistry()
_PRODUCTION_RPC = _IdentityCapabilityRegistry()
_REGISTERED_EFFECT_RPCS = frozenset({"thread/start", "turn/start"})
_CONTAINMENT_PROOF_DOMAIN = "app-server-same-process-containment"
_CONTAINMENT_PROOF_FIELDS = {
    "proof_type", "version", "kind", "thread_id_sha256", "turn_id_sha256",
    "connection_epoch_sha256", "fresh_thread_proof_sha256", "terminal_evidence_sha256",
}


def _prepare_native_frame(payload, method):
    source = PreparedSource.capture(payload)
    value = source.value()
    if not isinstance(value, dict) or value.get("method") != method:
        raise OutboundRefused("native outbound refused: request method differs")
    frame = (json.dumps(value, separators=(",", ":")) + "\n").encode("utf-8")
    if len(frame) > MAX_FRAME_BYTES:
        raise AppServerError("app-server-request-size-limit:" + method)
    prepared = None
    if method in _HOST_MODEL_CONTEXT_METHODS:
        prepared = prepare_json_frame(payload, frame, surface="native model request")
    source.require_unchanged(_decode_stdout_frame(frame.decode("utf-8")))
    return frame, (source, payload, frame, prepared)


def _checked_native_frame(binding, frame, deadline, method):
    source, payload, original, prepared = binding
    source.require_unchanged(payload)
    if frame != original:
        raise OutboundRefused("native outbound refused: prepared frame differs")
    if prepared is not None:
        frame = prepared.require_unchanged(payload, frame)
    if deadline is not None and time.monotonic() >= deadline:
        raise AppServerError("app-server-request-write-timeout:" + method)
    return frame


def _note_native_cleanup(primary, phase, cleanup):
    try:
        primary.add_note("native " + phase + " also failed: " + type(cleanup).__name__)
    except BaseException:
        pass


def _native_write_failure_reason(primary):
    if isinstance(primary, OutboundRefused):
        return "app-server-outbound-frame-refused"
    return str(primary)


def _unique_json_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise AppServerError("app-server-duplicate-json-key")
        value[key] = item
    return value


def _decode_stdout_frame(raw):
    try:
        message = json.loads(raw, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError) as exc:
        raise AppServerError("app-server-non-json-output") from exc
    if not isinstance(message, Mapping):
        raise AppServerError("app-server-non-object-output")
    return message


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def seal_same_process_proof(
    payload: Mapping[str, Any],
    *,
    domain: str,
) -> dict[str, Any]:
    proof = dict(payload)
    proof["proof_sha256"] = domain_sha256(proof, domain=domain)
    return proof


def validated_same_process_proof(
    value: Any,
    *,
    domain: str,
    expected_fields: set[str],
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or set(value) != {
        *expected_fields,
        "proof_sha256",
    }:
        return None
    proof = dict(value)
    supplied = proof.pop("proof_sha256")
    if (
        not isinstance(supplied, str)
        or re.fullmatch(r"[0-9a-f]{64}", supplied) is None
        or domain_sha256(proof, domain=domain) != supplied
    ):
        return None
    return dict(value)


def _explicit_launch_home(executable, codex_home) -> Path:
    """Raw transports never choose an executable or home from ambient state."""
    if not isinstance(executable, (str, Path)) or not isinstance(codex_home, (str, Path)):
        raise AppServerError("app-server-explicit-launch-required")
    if not Path(executable).is_absolute() or not Path(codex_home).is_absolute():
        raise AppServerError("app-server-explicit-launch-required")
    return Path(codex_home).resolve()


def _registered_rpc_binding(transport):
    return _QUALIFICATION_RPC.get(transport) or _PRODUCTION_RPC.get(transport)


def _require_native_rpc(method: str, transport=None) -> None:
    """Keep only the reviewed containment RPCs usable under the closed hold."""
    if method not in {"initialize", "initialized", "thread/read", "turn/interrupt", "thread/archive",
                      "thread/delete", "model/list", "mcpServerStatus/list"}:
        binding = _registered_rpc_binding(transport)
        if binding is None:
            live_availability.require_n1_live()
        elif method in _REGISTERED_EFFECT_RPCS:
            binding[0]()
        else:
            reason = ("native-qualification-rpc-unavailable" if _QUALIFICATION_RPC.get(transport) is not None
                      else "native-registered-production-rpc-unavailable")
            raise live_availability.NativeLiveUnavailable(reason)


def _qualification_turn_options(transport):
    binding = _registered_rpc_binding(transport)
    return {} if binding is None else {"serviceTier": binding[2]}


def _qualification_thread_unmaterialized(transport, payload, error):
    """Classify only the pinned cold-history diagnostic for the original thread."""
    if _registered_rpc_binding(transport) is None or payload["method"] != "thread/read" or error["code"] != -32600:
        return False
    thread_id = transport.thread_id
    params = payload["params"]
    return (
        isinstance(thread_id, str) and bool(thread_id)
        and set(params) == {"threadId", "includeTurns"}
        and params["threadId"] == thread_id and params["includeTurns"] is True
        and error["message"] == (
            f"thread {thread_id} is not materialized yet; "
            "includeTurns is unavailable before first user message"
        )
    )


def _explicit_probe_binding(executable, codex_home, requested_model, catalog):
    home = _explicit_launch_home(executable, codex_home)
    try:
        binding = prepare_capture_binding(home, requested_model=requested_model,
            permitted_tools=["exec_command", "write_stdin"], catalog_projection=catalog,
            expected_binary=executable)
    except CodexToolSurfaceError as exc:
        if str(exc) == "codex-capture-binding-drift:codex_binary":
            raise AppServerError("app-server-explicit-executable-mismatch") from exc
        raise
    if binding["codex_binary"] != str(Path(executable).resolve()):
        raise AppServerError("app-server-explicit-executable-mismatch")
    return binding


def _require_launch_capabilities(executable: str) -> None:
    try:
        check_codex_capabilities(executable)
    except CapabilityError as exc:
        raise AppServerError(str(exc)) from exc


def _initialize_parameters() -> dict[str, Any]:
    return {
        "clientInfo": {
            "name": "cwo-supervisor-concurrency-canary",
            "title": "CWO supervisor concurrency canary",
            "version": "1.0.0",
        },
        "capabilities": {"experimentalApi": True},
    }


def _thread_acceptance_response(thread_id: str, epoch: str, result: object, *, delete: bool) -> dict[str, Any]:
    kind = "delete" if delete else "archive"
    domain = "app-server-connection-local-thread-proof"
    return _seal_same_process_proof({
        "proof_type": domain, "version": 1, "kind": f"{kind}-accepted",
        "thread_id_sha256": sha256_text(thread_id), "connection_epoch_sha256": epoch,
        f"{kind}_response_sha256": domain_sha256(result, domain=f"app-server-thread-{kind}-response"),
    }, domain=domain)


class AppServer:
    """Minimal stdlib JSON-RPC client for one trusted Codex app-server."""

    def __init__(
        self,
        *,
        requested_model: str = EXACT_MODEL,
        reasoning_effort: str = "low",
        tool_surface_proof: Mapping[str, Any] | None = None,
        tool_surface_probe_catalog: Path | None = None,
        tool_surface_probe_binding: Mapping[str, Any] | None = None,
        operation_metadata: Mapping[str, str] | None = None,
        executable: Path | str | None = None,
        codex_home: Path | str | None = None,
    ) -> None:
        AppServer._init_construction_state(self)
        try:
            live_availability.require_n1_live()
            AppServer._validate_settings(self, requested_model, reasoning_effort,
                                         operation_metadata, tool_surface_proof)
            home = None
            startup_config: dict[str, Any] = {}
            binding = AppServer._verify_tool_binding(
                self, tool_surface_proof, tool_surface_probe_catalog, tool_surface_probe_binding)
            if tool_surface_proof is None and tool_surface_probe_binding is None and tool_surface_probe_catalog is not None:
                binding = _explicit_probe_binding(executable, codex_home,
                    self.requested_model, tool_surface_probe_catalog)
            if binding is not None:
                home = Path(binding["codex_home"])
                startup_config = binding["startup_config"]
            else:
                home = _explicit_launch_home(executable, codex_home)
            AppServer._initialize_mcp_state(self, binding)
            self.launched_executable = binding["codex_binary"] if binding else str(Path(executable).resolve())
            command = AppServer._startup_command(self, startup_config)
            # The requested home is process-local, never a global config mutation.
            environment = dict(os.environ, CODEX_HOME=str(home),
                               PATH=str(Path(self.launched_executable).parent))
            live_availability.require_n1_live()
            _require_launch_capabilities(self.launched_executable)
            live_availability.require_n1_live()
            self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, bufsize=1, umask=0o077, env=environment)
            if self.process.stdin is None or self.process.stdout is None or self.process.stderr is None:
                raise AppServerError("app-server-pipes-unavailable")
            AppServer._prepare_rpc_state(self, bounded_storage=True)
            AppServer._start_readers(self)
            result, _ = self.request("initialize", _initialize_parameters(), timeout=10)
            AppServer._adopt_initialized_home(self, result, home)
            self._ensure_startup_open()
            if binding is not None:
                require_capture_binding(binding)
            self.notify("initialized", {})
            self._ensure_startup_open()

        except BaseException as exc:
            cleanup = AppServer._construction_cleanup(self, exc)
            if isinstance(exc, CodexToolSurfaceError):
                wrapped = AppServerError(str(exc))
                wrapped.app_server_cleanup = cleanup
                raise wrapped from exc
            raise

    def _adopt_initialized_home(self, result: object, home: Path) -> None:
        if (not isinstance(result, Mapping) or not isinstance(result.get("codexHome"), str)
                or not result["codexHome"].strip()):
            raise AppServerError("app-server-initialize-invalid")
        self.codex_home = Path(result["codexHome"]).resolve()
        if self.codex_home != home:
            raise AppServerError("codex-tool-surface-home-drift")

    def _init_construction_state(self) -> None:
        self.process = None
        self._reader_threads: list[threading.Thread] = []
        self._close_lock = threading.RLock()
        self._closing = False
        self._cleanup_result: dict[str, Any] | None = None

    def _validate_settings(self, requested_model: str, reasoning_effort: str,
                           operation_metadata: Mapping[str, str] | None,
                           tool_surface_proof: Mapping[str, Any] | None) -> None:
        if not isinstance(requested_model, str) or not requested_model.strip():
            raise AppServerError("app-server-requested-model-invalid")
        if not isinstance(reasoning_effort, str) or reasoning_effort not in {"low", "medium", "high", "xhigh", "max", "ultra"}:
            raise AppServerError("app-server-reasoning-effort-invalid")
        if operation_metadata is not None and (
            type(operation_metadata) is not dict or
            set(operation_metadata) != {"cwo_bead", "cwo_control_turn", "cwo_mission"} or
            any(type(v) is not str or not v.strip() for v in operation_metadata.values())
        ):
            raise AppServerError("app-server-operation-metadata-invalid")
        self.operation_metadata = dict(operation_metadata) if operation_metadata is not None else None
        self.requested_model = requested_model.strip()
        self.reasoning_effort = reasoning_effort
        self._tool_surface_proof = (
            dict(tool_surface_proof)
            if isinstance(tool_surface_proof, Mapping)
            else None
        )

    def _verify_tool_binding(self, tool_surface_proof: Mapping[str, Any] | None,
                             tool_surface_probe_catalog: Path | None,
                             tool_surface_probe_binding: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
        binding = None
        if tool_surface_proof is not None:
            if tool_surface_probe_catalog is not None or tool_surface_probe_binding is not None:
                raise AppServerError("tool-proof-and-probe-catalog-conflict")
            verified = require_surface_proof(tool_surface_proof,
                requested_model=self.requested_model,
                permitted_tools=tool_surface_proof.get("requested_tools") if isinstance(tool_surface_proof, Mapping) else None)
            binding = require_capture_binding(verified["capture_binding"])
        elif tool_surface_probe_binding is not None:
            binding = require_capture_binding(tool_surface_probe_binding)
            if (binding["requested_model"] != self.requested_model
                    or (tool_surface_probe_catalog is not None and
                        binding["startup_config"].get("model_catalog_json") != str(tool_surface_probe_catalog.absolute()))):
                raise AppServerError("tool-probe-binding-mismatch")
        return binding

    def _initialize_mcp_state(self, binding: Mapping[str, Any] | None) -> None:
        # Register invalidation state BEFORE stdout readers and thread/start.
        self._mcp_guard_required = binding is not None and "effect_policy" in binding
        self._mcp_endpoint_fault = None
        self._mcp_notification_generation = 0
        self._zero_mcp_observations = {}
        self._mcp_finalized_threads = set()

    def _startup_command(self, startup_config: Mapping[str, Any]) -> list[str]:
        command = [self.launched_executable]
        for key, value in sorted(startup_config.items()):
            command.extend(["-c", key + "=" + json.dumps(value)])
        command.extend(["app-server", "--stdio"])
        return command

    def _prepare_rpc_state(self, *, bounded_storage: bool = False) -> None:
        self._condition = threading.Condition()
        self._responses: dict[int, dict[str, Any]] = {}
        self._notifications: list[tuple[int, dict[str, Any]]] = []
        if bounded_storage:
            self._response_sizes: dict[int, int] = {}
            self._notification_bytes = 0
        self._request_id = 0
        self._reader_error: str | None = None
        self._stderr_line_count = 0
        self.connection_epoch_sha256 = domain_sha256(
            {"epoch": str(uuid.uuid4())}, domain="app-server-stdio-connection-epoch"
        )
        self.rpc_latencies: dict[str, list[float]] = {}
        self.started_threads: dict[str, str | None] = {}
        self._known_thread_turn_ids: dict[str, set[str]] = {}
        self._turn_dispatch_records: dict[str, dict[str, Any]] = {}
        self._fresh_never_turned_thread_proofs: dict[str, dict[str, Any]] = {}
        self._archive_acceptance_proofs: dict[str, dict[str, Any]] = {}
        self._staged_archives: dict[str, Any] = {}
        self._delete_acceptance_proofs: dict[str, dict[str, Any]] = {}
        self._same_process_containment_proofs: dict[str, dict[str, Any]] = {}
        self._pending_turn_start_response_observers: dict[int, dict[str, Any]] = {}
        self._observed_negative_turn_response_capabilities_by_request: dict[
            int, object
        ] = {}
        self._negative_turn_response_capabilities = _IdentityCapabilityRegistry()
        self.allocation_ledger: NativeLiveAllocationLedgerStore | None = None

    def _start_readers(self) -> None:
        for target in (self._read_stdout, self._drain_stderr):
            reader = threading.Thread(target=target, daemon=True)
            self._reader_threads.append(reader)
            reader.start()
            self._ensure_startup_open()

    def _construction_cleanup(self, exc: BaseException) -> dict[str, Any]:
        try:
            cleanup = self.close()
        except BaseException as cleanup_exc:
            cleanup = getattr(cleanup_exc, "app_server_cleanup", None) or {
                "all_contained": False, "resources_closed": False,
                "errors": [f"{type(cleanup_exc).__name__}:{cleanup_exc}"],
            }
        if type(cleanup) is not dict:
            cleanup = {"all_contained": False, "resources_closed": False,
                       "errors": ["cleanup-result-invalid"]}
        exc.app_server_cleanup = cleanup
        if cleanup.get("errors") or cleanup.get("all_contained") is not True:
            exc.add_note("app-server construction cleanup: " + json.dumps(cleanup, sort_keys=True, default=str))
        return cleanup

    def _ensure_startup_open(self) -> None:
        if self._closing or self._cleanup_result is not None:
            raise AppServerError("app-server-closed-during-startup")

    def attach_allocation_ledger(self, ledger: NativeLiveAllocationLedgerStore) -> None:
        if self.started_threads or self.allocation_ledger is not None:
            raise AppServerError("allocation-ledger-attach-state-invalid")
        state = ledger.load()
        self.allocation_ledger = ledger
        try:
            self._load_durable_turn_dispatch_records(state)
        except BaseException:
            self._turn_dispatch_records = {}
            self.started_threads = {}
            self.allocation_ledger = None
            raise

    def _load_durable_turn_dispatch_records(
        self, ledger_state: Mapping[str, Any]
    ) -> None:
        """Recover private dispatch correlations before containment resumes."""

        ledger = self.allocation_ledger
        if ledger is None:
            raise AppServerError("turn-dispatch-recovery-ledger-missing")
        directory = ledger.directory / "turn-dispatch"
        if not directory.exists():
            self._turn_dispatch_records = {}
            return
        metadata = directory.lstat()
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise AppServerError("turn-dispatch-recovery-directory-invalid")
        intent_entries = {
            str(entry["turn_intent_id"]): entry
            for entry in ledger_state.get("entries", [])
            if isinstance(entry, Mapping)
            and entry.get("event") == "turn-intent"
            and isinstance(entry.get("turn_intent_id"), str)
        }
        recovered: dict[str, dict[str, Any]] = {}
        recovered_threads: dict[str, str | None] = {}
        for path in sorted(directory.iterdir(), key=lambda item: item.name):
            if path.suffix != ".json":
                raise AppServerError("turn-dispatch-recovery-file-invalid")
            record = load_private_json(path, "turn-dispatch-recovery")
            errors = validate_turn_dispatch_record(record)
            intent_id = record.get("turn_intent_id")
            intent_entry = intent_entries.get(str(intent_id))
            if (
                errors
                or path.name != f"{intent_id}.json"
                or record.get("ledger_id") != ledger_state.get("ledger_id")
                or intent_entry is None
                or record.get("thread_id") != intent_entry.get("thread_id")
                or record.get("turn_intent_entry_sha256")
                != intent_entry.get("entry_sha256")
                or record.get("ledger_head_entry_sha256")
                != intent_entry.get("entry_sha256")
            ):
                raise AppServerError("turn-dispatch-recovery-link-invalid")
            thread_id = str(record["thread_id"])
            if thread_id in recovered:
                raise AppServerError("turn-dispatch-recovery-thread-duplicate")
            resolution = ledger.turn_intent_resolution(str(intent_id))
            durable_resolution = str(resolution["resolution"])
            record_resolution = str(record["ledger_resolution"])
            if record_resolution != "pending" and record_resolution != durable_resolution:
                raise AppServerError("turn-dispatch-recovery-resolution-mismatch")
            turn_id = resolution.get("turn_id")
            recovered[thread_id] = dict(record)
            recovered_threads[thread_id] = (
                str(turn_id) if isinstance(turn_id, str) and turn_id else None
            )
        self._turn_dispatch_records = recovered
        self.started_threads.update(recovered_threads)

    def _bounded_protocol_lines(self):
        """Read bytes before decoding, including an unterminated hostile frame."""
        stdout = self.process.stdout
        stream = getattr(stdout, "buffer", None)
        # In-memory historical fixtures supply an iterator instead of a pipe.
        source = iter(stdout) if stream is None else iter(lambda: stream.readline(MAX_FRAME_BYTES + 1), b"")
        for raw in source:
            data = raw.encode("utf-8") if isinstance(raw, str) else raw
            if len(data) > MAX_FRAME_BYTES:
                raise AppServerError("app-server-frame-size-limit")
            if not data.endswith(b"\n"):
                raise AppServerError("app-server-partial-frame")
            try:
                yield data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AppServerError("app-server-non-utf8-output") from exc

    def _reserve_response_storage(self, response_id, size):
        if response_id in self._responses:
            raise AppServerError("app-server-duplicate-response-id")
        sizes = getattr(self, "_response_sizes", {})
        if len(self._responses) >= MAX_RESPONSES or sum(sizes.values()) + size > MAX_RESPONSE_BYTES:
            raise AppServerError("app-server-response-storage-limit")
        sizes[response_id] = size
        self._response_sizes = sizes

    def _pop_response(self, request_id):
        getattr(self, "_response_sizes", {}).pop(request_id, None)
        return self._responses.pop(request_id, None)

    def _turn_start_response(self, request_id, ambiguity_reason):
        if self._reader_error:
            return "reader-error", None
        if ambiguity_reason is not None:
            return ambiguity_reason, None
        return None, self._pop_response(request_id)

    def _retain_notification(self, message, size):
        retained = getattr(self, "_notification_bytes", 0)
        if len(self._notifications) >= MAX_NOTIFICATIONS or retained + size > MAX_NOTIFICATION_BYTES:
            raise AppServerError("app-server-notification-storage-limit")
        self._observe_mcp_notification(message)
        self._notifications.append((time.monotonic_ns(), dict(message)))
        self._notification_bytes = retained + size

    def _write_fault(self, reason):
        self._reader_error = self._reader_error or reason
        self._condition.notify_all()
        try:
            self.process.terminate()
        except OSError:
            pass
        raise AppServerError(self._reader_error)

    def _checked_write_frame(self, binding, frame, deadline, method):
        try:
            return _checked_native_frame(binding, frame, deadline, method)
        except (OutboundRefused, AppServerError) as primary:
            self._reader_error = self._reader_error or _native_write_failure_reason(primary)
            self._condition.notify_all()
            try:
                self.process.terminate()
            except BaseException as cleanup:
                _note_native_cleanup(primary, "transport termination", cleanup)
            raise

    def _restore_wire_writer(self, fd, blocking, primary):
        try:
            os.set_blocking(fd, blocking)
        except BaseException as cleanup:
            if primary is None:
                raise
            _note_native_cleanup(primary, "descriptor restoration", cleanup)
        finally:
            self._wire_writing = False
            self._condition.notify_all()

    @contextmanager
    def _wire_writer_mode(self, fd):
        blocking = os.get_blocking(fd)
        self._wire_writing = True
        primary = None
        try:
            os.set_blocking(fd, False)
            yield
        except BaseException as exc:
            primary = exc
            raise
        finally:
            self._restore_wire_writer(fd, blocking, primary)

    def _write_wire_bytes(self, fd, frame, deadline, method, binding):
        offset = 0
        while offset < len(frame):
            self._raise_reader_fault()
            if getattr(self, "_closing", False):
                raise AppServerError("app-server-closed-during-write")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._write_fault("app-server-request-write-timeout:" + method)
            try:
                _require_native_rpc(method, self)
            except live_availability.NativeLiveUnavailable as exc:
                self._write_fault(str(exc))
            frame = self._checked_write_frame(binding, frame, deadline, method)
            try:
                count = os.write(fd, frame[offset:])
            except BlockingIOError:
                self._condition.wait(timeout=min(remaining, 0.01))
                continue
            except OSError:
                self._write_fault("app-server-request-write-failed:" + method)
            if count <= 0:
                self._write_fault("app-server-request-write-failed:" + method)
            offset += count

    def _qualification_wire_guard(self, method: str, payload: Mapping[str, Any]) -> None:
        binding = _registered_rpc_binding(self)
        if binding is not None and method in _REGISTERED_EFFECT_RPCS:
            binding[1](method, payload)

    def _write_payload(self, payload, *, method, timeout):
        """Serialize frames while releasing the reader lock under backpressure."""
        deadline = time.monotonic() + timeout
        AppServer._qualification_wire_guard(self, method, payload)
        frame, binding = _prepare_native_frame(payload, method)
        while getattr(self, "_wire_writing", False):
            self._raise_reader_fault()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AppServerError("app-server-request-write-timeout:" + method)
            self._condition.wait(timeout=remaining)
        self._raise_reader_fault()
        stream = self.process.stdin
        # Historical in-memory writer fixtures have no file descriptor.
        try:
            fd = stream.fileno()
        except (AttributeError, io.UnsupportedOperation):
            fd = None
        if type(fd) is not int:
            stream.write(self._checked_write_frame(binding, frame, None, method).decode("utf-8"))
            stream.flush()
            return deadline
        with self._wire_writer_mode(fd):
            self._write_wire_bytes(fd, frame, deadline, method, binding)
        return deadline

    def _refuse_server_request(self, message):
        """Never grant a required request or block the sole stdout reader."""
        if getattr(self, "_wire_writing", False):
            raise AppServerError("app-server-server-request-reply-blocked")
        request_id = message.get("id")
        valid = (type(request_id) in {int, str} and isinstance(message.get("method"), str)
                 and isinstance(message.get("params", {}), dict)
                 and "result" not in message and "error" not in message)
        reply = {"id": request_id if type(request_id) in {int, str} else None}
        method = message.get("method") if valid else None
        if not valid:
            reply["error"] = {"code": -32600, "message": "Invalid server request"}
        elif method in {"item/commandExecution/requestApproval", "item/fileChange/requestApproval"}:
            reply["result"] = {"decision": "decline"}
        elif method == "item/permissions/requestApproval":
            reply["result"] = {"permissions": {}}
        else:
            reply["error"] = {"code": -32601, "message": "Unsupported server request"}
        frame = (json.dumps(reply, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            fd = self.process.stdin.fileno()
            if len(frame) > min(4096, os.fpathconf(fd, "PC_PIPE_BUF")):
                raise AppServerError("app-server-server-request-reply-size-limit")
            blocking = os.get_blocking(fd)
            try:
                os.set_blocking(fd, False)
                if os.write(fd, frame) != len(frame):
                    raise AppServerError("app-server-server-request-reply-incomplete")
            finally:
                os.set_blocking(fd, blocking)
        except OSError as exc:
            raise AppServerError("app-server-server-request-reply-blocked") from exc
        raise AppServerError("app-server-unexpected-server-request")

    def _raise_reader_fault(self):
        if self._reader_error:
            raise AppServerError(self._reader_error)

    def _pending_response_binding_matches(self, pending: Mapping[str, Any], response_id: int) -> bool:
        return (
            isinstance(pending.get("thread_id"), str)
            and isinstance(pending.get("turn_intent_id"), str)
            and pending.get("request_id") == response_id
            and pending.get("connection_epoch_sha256") == self.connection_epoch_sha256
            and isinstance(pending.get("wire_request_sha256"), str)
            and isinstance(pending.get("dispatch_record_sha256"), str)
        )

    def _ledger_binding_matches(self, binding: Any, pending: Mapping[str, Any], response_id: int) -> bool:
        return (
            binding.thread_id == pending.get("thread_id")
            and binding.turn_intent_id == pending.get("turn_intent_id")
            and binding.request_id == response_id
            and binding.connection_epoch_sha256 == pending.get("connection_epoch_sha256")
            and binding.wire_request_sha256 == pending.get("wire_request_sha256")
            and binding.dispatch_record_sha256 == pending.get("dispatch_record_sha256")
        )

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        try:
            for raw in self._bounded_protocol_lines():
                AppServer._consume_raw_stdout_line(self, raw, bounded=True)
        except AppServerError as exc:
            with self._condition:
                self._reader_error = self._reader_error or str(exc)
                self._condition.notify_all()
            # Termination is nonblocking; close() still owns reaping, bounded
            # kill escalation and resource accounting.
            try:
                self.process.terminate()
            except OSError:
                pass
        finally:
            self._signal_stdout_closed()

    def _consume_raw_stdout_line(self, raw: str, *, bounded: bool = False) -> None:
        """Only raw stdout enters this parser and its observation transition."""
        message = AppServer._read_stdout_message(self, raw, bounded)
        if message is None:
            return

        def promote_negative(pending: Mapping[str, Any], pending_capability: object,
                             response_id: int, error: Mapping[str, Any]) -> object | None:
            # This capability is minted only from the original parsed stdout frame.
            witness = {
                "request_id": response_id,
                "connection_epoch_sha256": str(pending["connection_epoch_sha256"]),
                "wire_request_sha256": str(pending["wire_request_sha256"]),
                "code": int(error["code"]),
                "response_sha256": domain_sha256(dict(message), domain="app-server-turn-start-negative-response"),
            }
            observed = object()
            ledger = self.allocation_ledger
            if ledger is not None:
                with ledger._instance_lock:
                    try:
                        binding = ledger._pending_turn_negative_response_observer_capabilities.pop(pending_capability)
                    except (KeyError, TypeError):
                        binding = None
                    if binding is None or not AppServer._ledger_binding_matches(self, binding, pending, response_id):
                        return None
                    ledger._turn_negative_response_observer_capabilities.register(
                        observed,
                        _TurnNegativeResponseObserverBinding(
                            thread_id=str(pending["thread_id"]),
                            turn_intent_id=str(pending["turn_intent_id"]),
                            request_id=response_id,
                            connection_epoch_sha256=str(pending["connection_epoch_sha256"]),
                            wire_request_sha256=str(pending["wire_request_sha256"]),
                            response_sha256=str(witness["response_sha256"]),
                            response_code=int(witness["code"]),
                        ),
                    )
            capabilities = getattr(self, "_negative_turn_response_capabilities", None)
            if capabilities is None:
                capabilities = _IdentityCapabilityRegistry()
                self._negative_turn_response_capabilities = capabilities
            by_request = getattr(self, "_observed_negative_turn_response_capabilities_by_request", None)
            if by_request is None:
                by_request = {}
                self._observed_negative_turn_response_capabilities_by_request = by_request
            capabilities.register(observed, witness)
            by_request[response_id] = observed
            return observed

        with self._condition:
            response_id = AppServer._route_stdout_frame(self, raw, message, bounded)
            if response_id is not None:
                pending = getattr(
                    self, "_pending_turn_start_response_observers", {}
                ).pop(response_id, None)
                observed_capability: object | None = None
                error = message.get("error")
                exact_negative = (
                    "result" not in message
                    and isinstance(error, Mapping)
                    and type(error.get("code")) is int
                    and isinstance(error.get("message"), str)
                )
                if isinstance(pending, Mapping):
                    pending_capability = pending.get("capability")
                    if exact_negative and pending_capability is not None and AppServer._pending_response_binding_matches(
                            self, pending, response_id):
                        observed_capability = promote_negative(pending, pending_capability, response_id, error)
                    AppServer._discard_pending_negative(
                        self, pending_capability, observed_capability
                    )
                if response_id in self._responses:
                    self._reader_error = "app-server-duplicate-response-id"
                    if observed_capability is not None:
                        AppServer._discard_observed_negative(self, observed_capability, response_id)
                else:
                    self._responses[response_id] = dict(message)
            self._condition.notify_all()

    def _route_stdout_frame(self, raw: str, message: Mapping[str, Any], bounded: bool) -> int | None:
        if bounded and "id" in message and "method" in message:
            self._refuse_server_request(message)
        response_id = message.get("id")
        if type(response_id) is int and not message.keys().isdisjoint(("result", "error")):
            if bounded:
                self._reserve_response_storage(response_id, len(raw.encode("utf-8")))
            return response_id
        if isinstance(message.get("method"), str):
            if bounded:
                self._retain_notification(message, len(raw.encode("utf-8")))
            else:
                self._receive_method(message)
        return None

    def _read_stdout_message(self, raw: str, bounded: bool) -> Mapping[str, Any] | None:
        if bounded:
            return _decode_stdout_frame(raw)
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            self._reader_fault("app-server-non-json-output")
            return None
        if not isinstance(message, Mapping):
            self._reader_fault("app-server-non-object-output")
            return None
        return message

    def _discard_pending_negative(self, pending_capability, observed_capability):
        ledger = self.allocation_ledger
        if (observed_capability is None and ledger is not None
                and pending_capability is not None):
            ledger._discard_turn_negative_response_observer_capability(pending_capability)

    def _discard_observed_negative(self, observed_capability, response_id):
        getattr(self, "_negative_turn_response_capabilities", {}).pop(
            observed_capability, None
        )
        getattr(self, "_observed_negative_turn_response_capabilities_by_request", {}).pop(
            response_id, None
        )
        ledger = self.allocation_ledger
        if ledger is not None:
            ledger._discard_turn_negative_response_observer_capability(observed_capability)

    def _signal_stdout_closed(self):
        with self._condition:
            if self.process.poll() is None:
                self._reader_error = self._reader_error or "app-server-output-closed"
            self._condition.notify_all()

    def _observe_mcp_notification(self, message: Mapping[str, Any]) -> None:
        if (getattr(self, "_mcp_guard_required", False)
                and message.get("method") in {"mcpServer/startupStatus/updated", "config/mcpServer/reload"}):
            self._mcp_notification_generation += 1
            self._mcp_endpoint_fault = "app-server-mcp-endpoint-appearance"

    def _require_mcp_guard(self, thread_id: str | None = None) -> None:
        if not getattr(self, "_mcp_guard_required", False):
            return
        if self._mcp_endpoint_fault is not None or self._mcp_notification_generation != 0:
            raise AppServerError(self._mcp_endpoint_fault or "app-server-mcp-inventory-invalidated")
        if thread_id is not None and thread_id not in self._zero_mcp_observations:
            raise AppServerError("app-server-mcp-inventory-before-turn-required")

    def require_zero_mcp_endpoints(self, thread_id: str) -> dict[str, Any]:
        """Read the actual owned thread's full inventory; empty is not assumed."""
        with self._condition:
            self._require_mcp_guard()
            if type(thread_id) is not str or thread_id not in self.started_threads:
                raise AppServerError("app-server-mcp-inventory-thread-not-owned")
            generation = getattr(self, "_mcp_notification_generation", 0)
        pages, cursor, seen = [], None, set()
        for _ in range(100):
            params = {"threadId": thread_id, "detail": "full", "limit": 100, "cursor": cursor}
            response, _latency = self.request("mcpServerStatus/list", params, timeout=15)
            pages.append({"request": params, "response": copy.deepcopy(response)})
            with self._condition:
                self._require_mcp_guard()
                if getattr(self, "_mcp_notification_generation", 0) != generation:
                    raise AppServerError("app-server-mcp-inventory-reentrant-invalidation")
            if (type(response) is not dict or set(response) not in ({"data"}, {"data", "nextCursor"})
                    or response.get("data") != []):
                self._mcp_endpoint_fault = "app-server-mcp-endpoints-not-empty"
                raise AppServerError(self._mcp_endpoint_fault)
            cursor = response.get("nextCursor")
            if cursor is None:
                break
            if type(cursor) is not str or not cursor or cursor in seen:
                raise AppServerError("app-server-mcp-inventory-cursor-invalid")
            seen.add(cursor)
        observation = {"source": "app-server-thread-mcp-inventory-v1", "version": 1,
            "thread_id": thread_id, "pid": self.process.pid,
            "connection_epoch_sha256": self.connection_epoch_sha256,
            "notification_generation": generation, "pages": pages}
        try:
            checked = require_zero_endpoint_inventory(observation, thread_id=thread_id,
                pid=self.process.pid, connection_epoch_sha256=self.connection_epoch_sha256)
        except CodexToolSurfaceError as exc:
            raise AppServerError(str(exc)) from exc
        with self._condition:
            self._require_mcp_guard()
            self._zero_mcp_observations.setdefault(thread_id, []).append(copy.deepcopy(checked))
        return checked

    def _guard_thread_observation(self, thread_id: str, thread: Mapping[str, Any]) -> None:
        if not getattr(self, "_mcp_guard_required", False):
            return
        with self._condition:
            self._require_mcp_guard()
        turns = thread.get("turns")
        if type(turns) is not list:
            raise AppServerError("app-server-mcp-final-thread-turns-invalid")
        terminal = any(type(turn) is dict and turn.get("status") in {"completed", "failed", "interrupted"}
                       for turn in turns)
        if terminal and thread_id not in self._mcp_finalized_threads:
            self.require_zero_mcp_endpoints(thread_id)
            with self._condition:
                self._require_mcp_guard()
                self._mcp_finalized_threads.add(thread_id)

    def _drain_stderr(self) -> None:
        assert self.process.stderr is not None
        stream = getattr(self.process.stderr, "buffer", None)
        chunks = iter(self.process.stderr) if stream is None else iter(lambda: stream.read1(4096), b"")
        partial = False
        for raw in chunks:
            data = raw.encode("utf-8") if isinstance(raw, str) else raw
            self._stderr_line_count += data.count(b"\n")
            partial = not data.endswith(b"\n")
        if partial:
            self._stderr_line_count += 1

    def notify(self, method: str, params: Mapping[str, Any]) -> None:
        payload = {"method": method, "params": dict(params)}
        assert self.process.stdin is not None
        with self._condition:
            self._raise_reader_fault()
            _require_native_rpc(method, self)
            self._write_payload(payload, method=method, timeout=1)

    def request(
        self,
        method: str,
        params: Mapping[str, Any],
        *,
        timeout: float = 30,
    ) -> tuple[dict[str, Any], float]:
        _require_native_rpc(method, self)
        assert self.process.stdin is not None
        with self._condition:
            self._raise_reader_fault()
            self._request_id += 1
            request_id = self._request_id
            payload = {"id": request_id, "method": method, "params": dict(params)}
            if method in {"turn/start", "thread/start", "thread/resume", "thread/fork", "config/mcpServer/reload"}:
                self._require_mcp_guard(params.get("threadId") if method == "turn/start" else None)
                if method == "config/mcpServer/reload" and getattr(self, "_mcp_guard_required", False):
                    self._mcp_endpoint_fault = "app-server-mcp-reload-forbidden"
                    raise AppServerError(self._mcp_endpoint_fault)
            started = time.monotonic_ns()
            _require_native_rpc(method, self)
            deadline = self._write_payload(payload, method=method, timeout=timeout)
            message = AppServer._await_rpc_response(self, method, request_id, deadline, guarded=False)
        return AppServer._rpc_response_result(self, method, request_id, message, started, qualification_payload=payload)

    def request_once_with_guard(
        self,
        method: str,
        params: Mapping[str, Any],
        *,
        timeout: float,
        pre_dispatch_guard: Callable[[], Mapping[str, Any]],
    ) -> tuple[dict[str, Any], float, dict[str, Any], int, str]:
        """Issue one non-replayable wire request after an in-lock guard."""

        _require_native_rpc(method, self)
        assert self.process.stdin is not None
        with self._condition:
            if self.process.poll() is not None:
                raise AppServerError(
                    f"app-server-exited-before-guarded-request:{method}:"
                    f"{self.process.returncode}"
                )
            if self._reader_error:
                raise AppServerError(self._reader_error)
            guarded = dict(pre_dispatch_guard())
            if method in {"turn/start", "thread/start", "thread/resume", "thread/fork", "config/mcpServer/reload"}:
                self._require_mcp_guard(params.get("threadId") if method == "turn/start" else None)
                if method == "config/mcpServer/reload" and getattr(self, "_mcp_guard_required", False):
                    self._mcp_endpoint_fault = "app-server-mcp-reload-forbidden"
                    raise AppServerError(self._mcp_endpoint_fault)
            self._request_id += 1
            request_id = self._request_id
            payload = {"id": request_id, "method": method, "params": dict(params)}
            payload_sha256 = domain_sha256(
                payload, domain="app-server-single-wire-request"
            )
            started = time.monotonic_ns()
            # There is one wire frame. Partial writes never become a replay,
            # reconnect, redirect or timeout retry.
            _require_native_rpc(method, self)
            try:
                deadline = self._write_payload(payload, method=method, timeout=timeout)
            except (OSError, AppServerError) as exc:
                raise AppServerError(
                    f"app-server-guarded-request-dispatch-ambiguous:{method}"
                ) from exc
            message = AppServer._await_rpc_response(self, method, request_id, deadline, guarded=True)
        result, latency_ms = AppServer._rpc_response_result(self, method, request_id, message, started)
        return result, latency_ms, guarded, request_id, payload_sha256

    def _await_rpc_response(
        self, method: str, request_id: int, deadline: float, *, guarded: bool,
    ) -> Mapping[str, Any]:
        """Wait and consume the response under the original caller's condition."""
        while request_id not in self._responses:
            remaining = deadline - time.monotonic()
            if guarded:
                if remaining <= 0 or self.process.poll() is not None:
                    raise AppServerError(f"app-server-guarded-request-response-ambiguous:{method}")
                if self._reader_error:
                    raise AppServerError(self._reader_error)
            else:
                if remaining <= 0:
                    raise AppServerError(f"app-server-request-timeout:{method}")
                self._raise_reader_fault()
                if self.process.poll() is not None:
                    raise AppServerError(f"app-server-exited:{method}:{self.process.returncode}")
            self._condition.wait(timeout=remaining)
        self._raise_reader_fault()
        return self._pop_response(request_id)

    def _rpc_response_result(
        self, method: str, request_id: int, message: Mapping[str, Any], started: int, *,
        qualification_payload: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], float]:
        latency_ms = (time.monotonic_ns() - started) / 1_000_000
        self.rpc_latencies.setdefault(method, []).append(latency_ms)
        if type(message.get("id")) is not int or message.get("id") != request_id:
            raise AppServerError(f"app-server-response-id-invalid:{method}")
        if "error" in message:
            if "result" in message or not isinstance(message.get("error"), Mapping):
                raise AppServerError(f"app-server-error-response-invalid:{method}")
            error = message["error"]
            code = error.get("code")
            if type(code) is not int or not isinstance(error.get("message"), str):
                raise AppServerError(f"app-server-error-response-invalid:{method}")
            raise AppServerRpcError(
                method=method,
                code=code,
                request_id=request_id,
                latency_ms=latency_ms,
                qualification_thread_unmaterialized=(
                    qualification_payload is not None
                    and _qualification_thread_unmaterialized(self, qualification_payload, error)
                ),
            )
        result = message.get("result")
        if not isinstance(result, dict):
            raise AppServerError(f"app-server-result-invalid:{method}")
        return result, latency_ms

    def model_discovery(self) -> dict[str, Any]:
        result, latency = self.request("model/list", {"includeHidden": True})
        models = result.get("data")
        if not isinstance(models, list):
            raise AppServerError("model-list-data-invalid")
        requested_model = getattr(self, "requested_model", EXACT_MODEL)
        matches = [item for item in models if isinstance(item, Mapping) and item.get("id") == requested_model]
        if len(matches) != 1 or matches[0].get("model") != requested_model:
            raise AppServerError("requested-model-unavailable")
        return {
            "id": matches[0]["id"],
            "model": matches[0]["model"],
            "display_name": matches[0].get("displayName"),
            "latency_ms": round(latency, 3),
        }

    def tool_surface_capability(
        self, *, permitted_tools: list[str]
    ) -> dict[str, Any]:
        proof = getattr(self, "_tool_surface_proof", None)
        requested_model = getattr(self, "requested_model", EXACT_MODEL)
        if proof is not None:
            try:
                verified = require_surface_proof(
                    proof,
                    requested_model=requested_model,
                    permitted_tools=permitted_tools,
                )
            except CodexToolSurfaceError as exc:
                raise AppServerError(str(exc)) from exc
            return {
                "source": (
                    "codex-app-server-v2-thread-config-proof:"
                    + verified["proof_sha256"]
                ),
                "server_allowlist_supported": True,
                "allowlist_parameter": CONFIG_TOOL_ALLOWLIST_PARAMETER,
                "effective_allowlist": list(verified["observed_tools"]),
            }
        return {
            "source": "codex-app-server-v2-thread-start-schema",
            "server_allowlist_supported": False,
            "allowlist_parameter": None,
            "effective_allowlist": None,
        }

    def capability_adapter_version(self) -> str:
        """Return the app-server version bound by the exact surface proof."""

        proof = getattr(self, "_tool_surface_proof", None)
        if proof is None:
            return "codex-app-server-0.144.5"
        try:
            verified = require_surface_proof(
                proof,
                requested_model=getattr(self, "requested_model", EXACT_MODEL),
                permitted_tools=proof.get("requested_tools") if isinstance(proof, Mapping) else None,
            )
        except CodexToolSurfaceError as exc:
            raise AppServerError(str(exc)) from exc
        version = verified.get("codex_version")
        if not isinstance(version, str) or not version.strip():
            raise AppServerError("codex-tool-surface-version-invalid")
        return f"codex-app-server-{version.strip()}"

    def operative_tool_transport(self) -> str:
        """Return the proof-bound call transport used by this model."""

        proof = getattr(self, "_tool_surface_proof", None)
        if proof is None:
            return DIRECT_TOOL_TRANSPORT
        try:
            verified = require_surface_proof(
                proof,
                requested_model=getattr(self, "requested_model", EXACT_MODEL),
                permitted_tools=proof.get("requested_tools") if isinstance(proof, Mapping) else None,
            )
        except CodexToolSurfaceError as exc:
            raise AppServerError(str(exc)) from exc
        transport = verified.get("tool_transport")
        if not isinstance(transport, str) or transport not in {
            DIRECT_TOOL_TRANSPORT,
            NAMESPACED_EXEC_TOOL_TRANSPORT,
        }:
            raise AppServerError("codex-tool-surface-transport-invalid")
        return str(transport)

    def _thread_tool_allowlist_params(
        self,
        *,
        permitted_tools: list[str] | None,
        allowlist_parameter: str | None,
    ) -> dict[str, Any]:
        """Return only a capability-backed, exact server allowlist parameter."""

        if permitted_tools is None:
            if allowlist_parameter is not None:
                raise AppServerError("thread-start-tool-allowlist-without-tools")
            return {}
        if (
            not isinstance(allowlist_parameter, str)
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", allowlist_parameter)
            is None
        ):
            raise AppServerError("thread-start-tool-allowlist-parameter-missing")
        if (
            not isinstance(permitted_tools, list)
            or not permitted_tools
            or any(
                not isinstance(tool, str)
                or re.fullmatch(r"[a-z][a-z0-9_.:-]{0,127}", tool) is None
                for tool in permitted_tools
            )
            or permitted_tools != sorted(permitted_tools)
            or len(permitted_tools) != len(set(permitted_tools))
        ):
            raise AppServerError("thread-start-tool-allowlist-invalid")
        # This method is part of the trusted in-process controller. Worker
        # input cannot replace the capability reader or its result.
        capability = self.tool_surface_capability(
            permitted_tools=list(permitted_tools)
        )
        expected_fields = {
            "source",
            "server_allowlist_supported",
            "allowlist_parameter",
            "effective_allowlist",
        }
        if not isinstance(capability, Mapping) or set(capability) != expected_fields:
            raise AppServerError("thread-start-tool-surface-capability-invalid")
        if (
            not isinstance(capability.get("source"), str)
            or not capability["source"].strip()
            or type(capability.get("server_allowlist_supported")) is not bool
        ):
            raise AppServerError("thread-start-tool-surface-capability-invalid")
        if capability["server_allowlist_supported"] is not True:
            raise AppServerError("thread-start-tool-restriction-unsupported")
        if capability.get("allowlist_parameter") != allowlist_parameter:
            raise AppServerError("thread-start-tool-allowlist-parameter-mismatch")
        effective_allowlist = capability.get("effective_allowlist")
        if (
            not isinstance(effective_allowlist, list)
            or any(
                not isinstance(tool, str)
                or re.fullmatch(r"[a-z][a-z0-9_.:-]{0,127}", tool) is None
                for tool in effective_allowlist
            )
            or effective_allowlist != sorted(effective_allowlist)
            or len(effective_allowlist) != len(set(effective_allowlist))
        ):
            raise AppServerError("thread-start-tool-surface-capability-invalid")
        if effective_allowlist != permitted_tools:
            raise AppServerError("thread-start-tool-allowlist-effective-mismatch")
        if allowlist_parameter == CONFIG_TOOL_ALLOWLIST_PARAMETER:
            try:
                return thread_start_enforcement_params(
                    getattr(self, "_tool_surface_proof", None),
                    requested_model=getattr(self, "requested_model", EXACT_MODEL),
                    permitted_tools=permitted_tools,
                )
            except CodexToolSurfaceError as exc:
                raise AppServerError(str(exc)) from exc
        return {allowlist_parameter: list(permitted_tools)}

    def _clear_thread_proofs(self, thread_id: str, *, include_acceptance: bool = False) -> None:
        getattr(self, "_fresh_never_turned_thread_proofs", {}).pop(thread_id, None)
        if include_acceptance:
            getattr(self, "_archive_acceptance_proofs", {}).pop(thread_id, None)
            getattr(self, "_delete_acceptance_proofs", {}).pop(thread_id, None)
        getattr(self, "_same_process_containment_proofs", {}).pop(thread_id, None)

    def start_thread(
        self,
        cwd: Path,
        *,
        mutable: bool,
        role: str | None = None,
        thread_phase: str = THREAD_PHASE_LIVE_CANARY,
        permitted_tools: list[str] | None = None,
        allowlist_parameter: str | None = None,
    ) -> tuple[dict[str, Any], float]:
        if self.allocation_ledger is not None:
            if role not in EXPECTED_ROLES:
                raise AppServerError("allocation-ledger-role-required")
        if thread_phase not in THREAD_START_PHASES:
            raise AppServerError("thread-start-phase-invalid")
        sealed_cwd = _canonical_controller_workdir(cwd)
        transport = self.operative_tool_transport()
        tool_allowlist_params = self._thread_tool_allowlist_params(
            permitted_tools=permitted_tools,
            allowlist_parameter=allowlist_parameter,
        )
        if mutable and isinstance(getattr(self, "_tool_surface_proof", None), Mapping) and not tool_profile_is_mutable(self._tool_surface_proof.get("tool_profile")):
            raise AppServerError("read-only-tool-profile-mutable-thread-forbidden")
        if thread_phase == THREAD_PHASE_PRECOMMIT_FIT:
            developer_instructions = (
                "This is a trusted CWO no-tools precommit fit estimate, not the later "
                "implementation task. Do not inspect or modify the repository. Do not use "
                "tools, spawn subagents, or use network access. The primary outcome and "
                "acceptance checks describe work that a later operative worker may perform; "
                "your only task in this turn is to estimate that later worker's required tool "
                "calls and runtime. Return exactly one JSON object containing only these five "
                "fields: decision, tool_calls_p50, tool_calls_p90, runtime_seconds_p50, and "
                "runtime_seconds_p90. decision must be accept, pm-realignment, or architect-realignment. "
                "Do not add status, reason, primary_outcome, or commentary."
            )
        else:
            developer_instructions = (
                "This is a bounded CWO live canary. Do not spawn subagents, use network access, "
                "or access paths outside the supplied workspace. Follow the user task exactly."
            )
            try:
                developer_instructions += tool_transport_instructions(permitted_tools, transport)
            except CodexToolSurfaceError as exc:
                raise AppServerError(str(exc)) from exc
        params: dict[str, Any] = {
            "model": getattr(self, "requested_model", EXACT_MODEL),
            "allowProviderModelFallback": False,
            "cwd": str(sealed_cwd),
            "runtimeWorkspaceRoots": [str(sealed_cwd)],
            "approvalPolicy": "never",
            "sandbox": "workspace-write" if mutable else "read-only",
            "ephemeral": False,
            "historyMode": "legacy",
            "developerInstructions": developer_instructions,
        }
        if set(tool_allowlist_params).intersection(params):
            raise AppServerError("thread-start-tool-allowlist-parameter-collision")
        params.update(tool_allowlist_params)
        allocation_intent_id: str | None = None
        if self.allocation_ledger is not None:
            allocation_intent_id = self.allocation_ledger.allocation_intent(str(role))
        result, latency = self.request(
            "thread/start",
            params,
            timeout=30,
        )
        thread = result.get("thread")
        if not isinstance(thread, Mapping) or not thread.get("id"):
            raise AppServerError("thread-start-response-invalid")
        thread_id = str(thread["id"])
        self.started_threads[thread_id] = None
        AppServer._clear_thread_proofs(self, thread_id, include_acceptance=True)
        turns = thread.get("turns")
        if not hasattr(self, "_known_thread_turn_ids"):
            self._known_thread_turn_ids = {}
        self._known_thread_turn_ids[thread_id] = (
            {
                str(item["id"])
                for item in turns
                if isinstance(item, Mapping)
                and isinstance(item.get("id"), str)
                and item.get("id")
            }
            if isinstance(turns, list)
            else set()
        )
        if self.allocation_ledger is not None and allocation_intent_id is not None:
            self.allocation_ledger.bind_thread(allocation_intent_id, thread_id)
        if result.get("model") != getattr(self, "requested_model", EXACT_MODEL):
            raise AppServerError("thread-start-model-mismatch")
        if type(turns) is list and not turns:
            fresh_proofs = getattr(
                self,
                "_fresh_never_turned_thread_proofs",
                None,
            )
            if fresh_proofs is None:
                fresh_proofs = {}
                self._fresh_never_turned_thread_proofs = fresh_proofs
            fresh_proofs[thread_id] = _seal_same_process_proof(
                {
                    "proof_type": "app-server-connection-local-thread-proof",
                    "version": 1,
                    "kind": "fresh-never-turned",
                    "thread_id_sha256": sha256_text(thread_id),
                    "connection_epoch_sha256": self.connection_epoch_sha256,
                    "known_turn_ids_sha256": domain_sha256(
                        [],
                        domain="app-server-known-thread-turn-ids",
                    ),
                    "thread_start_response_sha256": domain_sha256(
                        dict(result),
                        domain="app-server-fresh-thread-start-response",
                    ),
                },
                domain="app-server-connection-local-thread-proof",
            )
        response = copy.deepcopy(dict(result))
        evidence = getattr(self, "_effective_thread_start_evidence", None)
        if evidence is None:
            evidence = {}
            self._effective_thread_start_evidence = evidence
        evidence[thread_id] = {
            "request": copy.deepcopy(params),
            "response": copy.deepcopy(response),
        }
        if getattr(self, "_mcp_guard_required", False):
            self.require_zero_mcp_endpoints(thread_id)
        return response, latency

    def read_thread(
        self,
        thread_id: str,
        *,
        timeout: float = THREAD_READ_TIMEOUT_SECONDS,
    ) -> tuple[dict[str, Any], float]:
        result, latency = self.request(
            "thread/read",
            {"threadId": thread_id, "includeTurns": True},
            timeout=timeout,
        )
        return AppServer._observed_thread(self, thread_id, result), latency

    def _observed_thread(self, thread_id: str, result: Mapping[str, Any]) -> dict[str, Any]:
        thread = result.get("thread")
        if not isinstance(thread, Mapping) or thread.get("id") != thread_id:
            raise AppServerError("thread-read-response-invalid")
        self._guard_thread_observation(thread_id, thread)
        return dict(thread)

    def read_thread_once_with_guard(
        self,
        thread_id: str,
        *,
        timeout: float,
        pre_dispatch_guard: Callable[[], Mapping[str, Any]],
    ) -> tuple[dict[str, Any], float, dict[str, Any], int, str]:
        result, latency, guarded, request_id, payload_sha256 = (
            self.request_once_with_guard(
                "thread/read",
                {"threadId": thread_id, "includeTurns": True},
                timeout=timeout,
                pre_dispatch_guard=pre_dispatch_guard,
            )
        )
        thread = AppServer._observed_thread(self, thread_id, result)
        return thread, latency, guarded, request_id, payload_sha256

    def _turn_dispatch_path(self, turn_intent_id: str) -> Path | None:
        ledger = self.allocation_ledger
        if ledger is None:
            return None
        return ledger.directory / "turn-dispatch" / f"{turn_intent_id}.json"

    def _consume_negative_turn_response_capability(
        self,
        capability: object,
        record: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Consume the exact object identity bound to this dispatch action."""

        capabilities = getattr(self, "_negative_turn_response_capabilities", {})
        try:
            witness = capabilities.pop(capability)
        except (KeyError, TypeError) as exc:
            raise AppServerError(
                "turn-negative-response-capability-invalid"
            ) from exc
        if (
            witness.get("request_id") != record.get("request_id")
            or witness.get("connection_epoch_sha256")
            != record.get("connection_epoch_sha256")
            or witness.get("wire_request_sha256")
            != record.get("wire_request_sha256")
        ):
            raise AppServerError("turn-negative-response-capability-mismatch")
        return dict(witness)

    def _discard_negative_turn_response_capability(
        self,
        capability: object,
    ) -> None:
        """Revoke an observed capability without creating replacement authority."""

        try:
            getattr(self, "_negative_turn_response_capabilities", {}).pop(
                capability, None
            )
        except TypeError:
            return
        by_request = getattr(
            self,
            "_observed_negative_turn_response_capabilities_by_request",
            {},
        )
        for request_id, candidate in tuple(by_request.items()):
            if candidate is capability:
                by_request.pop(request_id, None)
        ledger = self.allocation_ledger
        if ledger is not None:
            ledger._discard_turn_negative_response_observer_capability(capability)

    def _persist_turn_dispatch_record(
        self, record: Mapping[str, Any]
    ) -> dict[str, Any]:
        with self._condition:
            descriptor = self._open_turn_dispatch_lock(
                str(record["turn_intent_id"])
            )
            try:
                if descriptor is not None:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                return self._persist_turn_dispatch_record_locked(record)
            finally:
                if descriptor is not None:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                    os.close(descriptor)

    def _persist_turn_dispatch_record_locked(
        self, record: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Persist while the caller holds this turn's condition and file lock."""

        errors = validate_turn_dispatch_record(record)
        if errors:
            raise AppServerError("turn-dispatch-record-invalid:" + ";".join(errors))
        persisted = dict(record)
        records = getattr(self, "_turn_dispatch_records", None)
        if records is None:
            records = {}
            self._turn_dispatch_records = records
        records[str(record["thread_id"])] = persisted
        path = self._turn_dispatch_path(str(record["turn_intent_id"]))
        if path is not None:
            write_private_artifact(path, persisted)
        return persisted

    def _open_turn_dispatch_lock(self, turn_intent_id: str) -> int | None:
        """Open the cross-AppServer lock for one exact durable turn intent."""

        ledger = self.allocation_ledger
        if ledger is None:
            return None
        lock_directory = _private_control_directory(
            ledger.directory / "turn-dispatch-locks",
            "turn-dispatch",
        )
        return _open_private_control_lock(
            lock_directory / f"{turn_intent_id}.lock",
            "turn-dispatch",
        )

    def turn_dispatch_record(self, thread_id: str) -> dict[str, Any] | None:
        with self._condition:
            record = getattr(self, "_turn_dispatch_records", {}).get(thread_id)
            return dict(record) if isinstance(record, Mapping) else None

    def _turn_intent_ledger_link(
        self, turn_intent_id: str
    ) -> tuple[str | None, str | None, str | None]:
        ledger = self.allocation_ledger
        if ledger is None:
            return None, None, None
        state = ledger.load()
        entries = state.get("entries")
        if not isinstance(entries, list):
            raise AppServerError("turn-dispatch-ledger-intent-link-invalid")
        matches = [
            entry
            for entry in entries
            if isinstance(entry, Mapping)
            and entry.get("event") == "turn-intent"
            and entry.get("turn_intent_id") == turn_intent_id
        ]
        if len(matches) != 1:
            raise AppServerError("turn-dispatch-ledger-intent-link-invalid")
        return (
            str(state["ledger_id"]),
            str(state["head_entry_sha256"]),
            str(matches[0]["entry_sha256"]),
        )

    @staticmethod
    def _projected_turns(thread: Mapping[str, Any]) -> dict[str, str | None]:
        turns = thread.get("turns")
        if not isinstance(turns, list):
            raise AppServerError("ambiguous-turn-thread-projection-invalid")
        projected: dict[str, str | None] = {}
        for item in turns:
            if not isinstance(item, Mapping):
                raise AppServerError("ambiguous-turn-thread-projection-invalid")
            turn_id = item.get("id")
            if not isinstance(turn_id, str) or not turn_id or turn_id in projected:
                raise AppServerError("ambiguous-turn-thread-projection-invalid")
            raw_status = item.get("status")
            projected[turn_id] = str(raw_status) if raw_status else None
        return projected

    @staticmethod
    def _normalized_terminal_status(status: str | None) -> str | None:
        normalized = {
            "completed": "completed",
            "failed": "failed",
            "interrupted": "interrupted",
        }
        return normalized.get(status or "")

    def _late_turn_start_response(
        self,
        record: Mapping[str, Any],
    ) -> tuple[str | None, object | None]:
        """Consume only stdout-observed late evidence for the reserved request."""

        request_id = int(record["request_id"])
        with self._condition:
            message = self._pop_response(request_id)
            if message is None:
                return None, None
            observed = getattr(
                self,
                "_observed_negative_turn_response_capabilities_by_request",
                {},
            ).pop(request_id, None)
        if not isinstance(message, Mapping):
            if observed is not None:
                self._discard_negative_turn_response_capability(observed)
            return None, None
        error = message.get("error")
        if "error" in message:
            witness = getattr(
                self, "_negative_turn_response_capabilities", {}
            ).get(observed)
            if (
                "result" not in message
                and isinstance(error, Mapping)
                and type(error.get("code")) is int
                and isinstance(error.get("message"), str)
                and observed is not None
                and isinstance(witness, Mapping)
                and message.get("id") == request_id
                and witness.get("request_id") == request_id
                and witness.get("connection_epoch_sha256")
                == record.get("connection_epoch_sha256")
                and witness.get("wire_request_sha256")
                == record.get("wire_request_sha256")
                and witness.get("code") == error.get("code")
                and witness.get("response_sha256")
                == domain_sha256(
                    dict(message),
                    domain="app-server-turn-start-negative-response",
                )
            ):
                return None, observed
            if observed is not None:
                self._discard_negative_turn_response_capability(observed)
            return None, None
        if observed is not None:
            self._discard_negative_turn_response_capability(observed)
        result = message.get("result")
        turn = result.get("turn") if isinstance(result, Mapping) else None
        turn_id = turn.get("id") if isinstance(turn, Mapping) else None
        return (
            str(turn_id) if isinstance(turn_id, str) and turn_id else None,
            None,
        )

    def _post_cursor_turn_starts(
        self,
        *,
        thread_id: str,
        after_sequence: int,
        preexisting_turn_ids: set[str],
    ) -> tuple[set[str], set[int], int]:
        turn_ids: set[str] = set()
        sequences: set[int] = set()
        with self._condition:
            notifications = list(self._notifications)
            observed_cursor = len(notifications)
        for sequence, (_received_ns, message) in enumerate(notifications, 1):
            if sequence <= after_sequence or message.get("method") != "turn/started":
                continue
            params = (
                message.get("params")
                if isinstance(message.get("params"), Mapping)
                else {}
            )
            if params.get("threadId") != thread_id:
                continue
            turn = params.get("turn") if isinstance(params.get("turn"), Mapping) else {}
            turn_id = turn.get("id") or params.get("turnId")
            if (
                isinstance(turn_id, str)
                and turn_id
                and turn_id not in preexisting_turn_ids
            ):
                turn_ids.add(turn_id)
                sequences.add(sequence)
        return turn_ids, sequences, observed_cursor

    def _bind_ambiguous_turn_candidate(
        self,
        record: Mapping[str, Any],
        candidate_turn_ids: set[str],
        *,
        exact_response_turn_id: str | None,
    ) -> str:
        canonical = (
            exact_response_turn_id
            if exact_response_turn_id in candidate_turn_ids
            else sorted(candidate_turn_ids)[0]
        )
        if record.get("ledger_resolution") == "pending":
            if self.allocation_ledger is not None:
                self.allocation_ledger.bind_turn(
                    str(record["thread_id"]),
                    str(record["turn_intent_id"]),
                    canonical,
                )
            self.started_threads[str(record["thread_id"])] = canonical
        return canonical

    def contain_ambiguous_turn_dispatch(
        self,
        thread_id: str,
        *,
        timeout: float = AMBIGUOUS_TURN_DISCOVERY_TIMEOUT_SECONDS,
        negative_response_capability: object | None = None,
    ) -> dict[str, Any]:
        """Discover and contain one uncertain ``turn/start`` without replaying it."""

        current = self.turn_dispatch_record(thread_id)
        if current is None:
            raise AppServerError("ambiguous-turn-dispatch-record-missing")
        ledger = self.allocation_ledger

        def exactly_verified_failed_contained(record: Mapping[str, Any]) -> bool:
            """Accept a final record only through the exact durable verifier."""

            if (
                ledger is None
                or record.get("status") != "failed-contained"
                or record.get("thread_id") != thread_id
            ):
                return False
            try:
                witness = ledger.verify_contained_turn_dispatch(
                    thread_id,
                    str(record["turn_intent_id"]),
                )
                verified = ledger.consume_verified_contained_turn_dispatch(
                    witness,
                    expected_thread_id=thread_id,
                    expected_turn_intent_id=str(record["turn_intent_id"]),
                )
                return bool(
                    verified.get("verification_grade") == "ledger-chain-only"
                    and verified.get("dispatch_authorized") is False
                    and verified.get("dispatch_record_sha256")
                    == record.get("record_sha256")
                )
            except Exception:
                return False

        def retain_concurrent_dispatch(durable: Mapping[str, Any], precursor: Mapping[str, Any]) -> dict[str, Any] | None:
            errors = validate_turn_dispatch_record(durable)
            if errors:
                raise AppServerError("turn-dispatch-cas-record-invalid:" + ";".join(errors))
            if durable == dict(precursor):
                return None
            conflict = dict(durable)
            if conflict["status"] == "failed-contained" and not exactly_verified_failed_contained(conflict):
                conflict = evolve_turn_dispatch_record(conflict, status="failed-ambiguous")
                return self._persist_turn_dispatch_record_locked(conflict)
            self._turn_dispatch_records[thread_id] = conflict
            return conflict

        def persist_exact_audited_success(
            precursor: Mapping[str, Any],
            *,
            allow_audit_create: bool,
        ) -> dict[str, Any]:
            """Audit an exact successor while the durable status stays ambiguous."""

            with self._condition:
                descriptor = self._open_turn_dispatch_lock(
                    str(precursor["turn_intent_id"])
                )
                try:
                    if descriptor is not None:
                        fcntl.flock(descriptor, fcntl.LOCK_EX)
                    path = self._turn_dispatch_path(
                        str(precursor["turn_intent_id"])
                    )
                    durable = (
                        load_private_json(path, "turn-dispatch-cas")
                        if path is not None
                        else self.turn_dispatch_record(thread_id)
                    )
                    if durable is None:
                        raise AppServerError("turn-dispatch-cas-record-missing")
                    if (conflict := retain_concurrent_dispatch(durable, precursor)) is not None:
                        return conflict
                    if ledger is None:
                        return dict(precursor)
                    candidate = evolve_turn_dispatch_record(
                        precursor,
                        status="failed-contained",
                    )
                    try:
                        if allow_audit_create:
                            ledger.record_containment_audit(
                                thread_id,
                                outcome="contained",
                                evidence={
                                    "dispatch_record_sha256": candidate[
                                        "record_sha256"
                                    ],
                                    "absence_proof_sha256": candidate[
                                        "absence_proof_sha256"
                                    ],
                                    "discovered_turn_ids": candidate[
                                        "discovered_turn_ids"
                                    ],
                                    "terminal_status_by_turn": candidate[
                                        "terminal_status_by_turn"
                                    ],
                                    "absence_verified": True,
                                    "archive_request_accepted": True,
                                },
                            )
                        elif not ledger.has_exact_containment_audit_for_dispatch(
                            candidate
                        ):
                            return dict(precursor)
                    except Exception:
                        return dict(precursor)
                    durable_after_audit = load_private_json(
                        path, "turn-dispatch-cas"
                    )
                    if (conflict := retain_concurrent_dispatch(durable_after_audit, precursor)) is not None:
                        return conflict
                    return self._persist_turn_dispatch_record_locked(candidate)
                finally:
                    if descriptor is not None:
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                        os.close(descriptor)

        if current["status"] == "failed-contained":
            if not exactly_verified_failed_contained(current):
                current = self._persist_turn_dispatch_record(
                    evolve_turn_dispatch_record(
                        current,
                        status="failed-ambiguous",
                    )
                )
            else:
                return current
        if current["status"] not in {"dispatching", "failed-ambiguous"}:
            raise AppServerError("ambiguous-turn-dispatch-state-invalid")
        ambiguity_reason = (
            str(current["ambiguity_reason"])
            if current["ambiguity_reason"] is not None
            else "dispatch-interrupted-before-response"
        )

        deadline = time.monotonic() + max(0.0, float(timeout))
        same_connection_epoch = (
            current["connection_epoch_sha256"] == self.connection_epoch_sha256
        )
        discovery_cursor = (
            int(current["notification_cursor"]) if same_connection_epoch else 0
        )
        preexisting = set(current["preexisting_turn_ids"])
        discovered = set(current["discovered_turn_ids"])
        attempted = set(current["interrupt_attempted_turn_ids"])
        interrupt_failed = set(current["interrupt_failed_turn_ids"])
        terminal_statuses = dict(current["terminal_status_by_turn"])
        notification_epoch = self.connection_epoch_sha256
        notification_sequences = (
            set(current["notification_sequences"])
            if current.get("notification_connection_epoch_sha256")
            == notification_epoch
            else set()
        )
        exact_response_turn_id = current.get("exact_response_turn_id")
        query_count = int(current["query_count"])
        final_active: set[str] = set(current["active_turn_ids_at_final_check"])
        absence_verified = False
        ledger_resolution = str(current["ledger_resolution"])
        durable_absence_authorized = False
        if ledger is not None:
            durable = ledger.turn_intent_resolution(str(current["turn_intent_id"]))
            durable_resolution = str(durable["resolution"])
            if ledger_resolution != "pending" and ledger_resolution != durable_resolution:
                raise AppServerError("ambiguous-turn-ledger-resolution-mismatch")
            if durable_resolution == "turn-bound":
                durable_turn_id = durable.get("turn_id")
                if not isinstance(durable_turn_id, str) or not durable_turn_id:
                    raise AppServerError("ambiguous-turn-ledger-binding-invalid")
                discovered.add(durable_turn_id)
                self.started_threads[thread_id] = durable_turn_id
                ledger_resolution = "turn-bound"
            elif durable_resolution == "verified-absent":
                evidence_sha256 = durable.get("evidence_sha256")
                if not isinstance(evidence_sha256, str):
                    raise AppServerError("ambiguous-turn-ledger-absence-invalid")
                if current.get("absence_proof_sha256") not in {
                    None,
                    evidence_sha256,
                }:
                    raise AppServerError("ambiguous-turn-ledger-absence-mismatch")
                ledger_resolution = "verified-absent"
                durable_absence_authorized = True
        audit_pending = bool(
            current.get("status") == "failed-ambiguous"
            and current.get("archived") is True
            and current.get("absence_verified") is True
            and not current.get("active_turn_ids_at_final_check")
            and not current.get("interrupt_failed_turn_ids")
            and set(current.get("discovered_turn_ids", []))
            == set(current.get("terminal_status_by_turn", {}))
            and current.get("ledger_resolution") in {"turn-bound", "verified-absent"}
            and current.get("ledger_resolution") == ledger_resolution
        )
        if audit_pending:
            return persist_exact_audited_success(
                current,
                allow_audit_create=False,
            )
        first_pass = True

        while first_pass or time.monotonic() < deadline:
            first_pass = False
            late_turn, late_negative = (
                self._late_turn_start_response(current)
                if same_connection_epoch
                else (None, None)
            )
            if late_turn is not None:
                exact_response_turn_id = late_turn
                if late_turn not in preexisting:
                    discovered.add(late_turn)
            if late_negative is not None:
                if negative_response_capability is None:
                    negative_response_capability = late_negative
                    ambiguity_reason = "rpc-error-response"
                elif late_negative is not negative_response_capability:
                    self._discard_negative_turn_response_capability(late_negative)
            notified, sequences, observed_cursor = self._post_cursor_turn_starts(
                thread_id=thread_id,
                after_sequence=discovery_cursor,
                preexisting_turn_ids=preexisting,
            )
            discovered.update(notified)
            notification_sequences.update(sequences)

            remaining = max(0.001, deadline - time.monotonic())
            query_succeeded = False
            try:
                thread, _latency = self.read_thread(
                    thread_id,
                    timeout=min(THREAD_READ_TIMEOUT_SECONDS, remaining),
                )
                query_count += 1
                query_succeeded = True
                projected = self._projected_turns(thread)
            except Exception:
                projected = {}
            # A turn/start notification can be delivered after the thread/read
            # snapshot but before the proof decision. Recheck the receive queue
            # after every successful or failed query and fold it into discovery.
            post_notified, post_sequences, observed_cursor = (
                self._post_cursor_turn_starts(
                    thread_id=thread_id,
                    after_sequence=discovery_cursor,
                    preexisting_turn_ids=preexisting,
                )
            )
            discovered.update(post_notified)
            notification_sequences.update(post_sequences)
            discovered.update(set(projected) - preexisting)

            final_active = {
                turn_id
                for turn_id, status in projected.items()
                if self._normalized_terminal_status(status) is None
            }
            for turn_id in discovered:
                terminal = self._normalized_terminal_status(projected.get(turn_id))
                if terminal is not None:
                    terminal_statuses[turn_id] = terminal
            interrupt_failed.difference_update(terminal_statuses)
            # Exact responses and post-cursor start notifications prove that a
            # candidate existed even when thread/read is unavailable. Treat
            # every discovered candidate as active until a trusted terminal
            # projection proves otherwise, so query failure cannot leave it
            # running merely because its current status is unknown.
            active_candidates = sorted(discovered - set(terminal_statuses))
            for turn_id in active_candidates:
                attempted.add(turn_id)
                try:
                    self.interrupt_turn(
                        thread_id,
                        turn_id,
                        timeout=min(
                            15.0,
                            max(0.001, deadline - time.monotonic()),
                        ),
                    )
                except Exception:
                    interrupt_failed.add(turn_id)
                else:
                    # The failure set describes the latest attempt, not a sticky
                    # historical veto. A later accepted interrupt is retryable.
                    interrupt_failed.discard(turn_id)

            all_discovered_terminal = set(terminal_statuses) == discovered
            terminal_snapshot = bool(
                query_succeeded
                and not final_active
                and all_discovered_terminal
                and not interrupt_failed
                and not active_candidates
            )
            if terminal_snapshot and (
                discovered
                or negative_response_capability is not None
                or durable_absence_authorized
            ):
                # A terminal projection proves discovered turns inactive. An
                # empty projection is never authoritative by itself: only the
                # exact negative-response capability or an already-bound
                # durable proof may authorize the no-turn branch.
                absence_verified = bool(discovered or durable_absence_authorized)
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(
                min(
                    AMBIGUOUS_TURN_DISCOVERY_POLL_SECONDS,
                    max(0.0, deadline - time.monotonic()),
                )
            )

        containment_state_complete = bool(
            set(terminal_statuses) == discovered
            and not interrupt_failed
            and not final_active
        )
        contained = bool(
            containment_state_complete
            and (
                discovered
                or negative_response_capability is not None
                or durable_absence_authorized
            )
        )
        absence_proof_sha256 = current.get("absence_proof_sha256")
        archived = False
        if contained:
            try:
                if discovered and ledger_resolution == "verified-absent":
                    raise AppServerError("ambiguous-turn-after-absence-resolution")
                if discovered and ledger_resolution == "pending":
                    self._bind_ambiguous_turn_candidate(
                        current,
                        discovered,
                        exact_response_turn_id=exact_response_turn_id,
                    )
                    ledger_resolution = "turn-bound"
                elif not discovered and ledger_resolution == "pending":
                    if ledger is None:
                        raise AppServerError("turn-absence-proof-ledger-missing")
                    if negative_response_capability is None:
                        raise AppServerError(
                            "turn-absence-negative-response-capability-missing"
                        )
                    negative_response = (
                        self._consume_negative_turn_response_capability(
                            negative_response_capability,
                            current,
                        )
                    )
                    proof_dispatch = evolve_turn_dispatch_record(
                        current,
                        wire_write_attempt_count=1,
                        status="failed-ambiguous",
                        ambiguity_reason=ambiguity_reason,
                        exact_response_turn_id=None,
                        notification_connection_epoch_sha256=notification_epoch,
                        notification_sequences=sorted(notification_sequences),
                        discovered_turn_ids=[],
                        interrupt_attempted_turn_ids=[],
                        interrupt_failed_turn_ids=[],
                        terminal_status_by_turn={},
                        active_turn_ids_at_final_check=[],
                        query_count=query_count,
                        absence_verified=False,
                        absence_proof_sha256=None,
                        archived=False,
                        ledger_resolution="pending",
                    )
                    current = self._persist_turn_dispatch_record(proof_dispatch)
                    proof = seal_turn_absence_proof(
                        {
                            "artifact_type": TURN_ABSENCE_PROOF_ARTIFACT_TYPE,
                            "version": 1,
                            "thread_id": thread_id,
                            "turn_intent_id": current["turn_intent_id"],
                            "ledger_id": current["ledger_id"],
                            "turn_intent_entry_sha256": current[
                                "turn_intent_entry_sha256"
                            ],
                            "dispatch_record": current,
                            "negative_response": negative_response,
                            "proof_sha256": "",
                        }
                    )
                    verifier_capability = (
                        ledger._mint_turn_absence_verifier_capability(
                            proof,
                            negative_response_capability=(
                                negative_response_capability
                            ),
                        )
                    )
                    ledger.resolve_turn_intent_absent(
                        thread_id,
                        str(current["turn_intent_id"]),
                        proof=proof,
                        verifier_capability=verifier_capability,
                    )
                    absence_proof_sha256 = str(proof["proof_sha256"])
                    ledger_resolution = "verified-absent"
                    absence_verified = True
                elif not discovered and ledger_resolution == "verified-absent":
                    if ledger is None:
                        raise AppServerError("turn-absence-proof-ledger-missing")
                    durable = ledger.turn_intent_resolution(
                        str(current["turn_intent_id"])
                    )
                    absence_proof_sha256 = str(durable["evidence_sha256"])
                    absence_verified = True
            except Exception:
                contained = False
        if contained and discovered:
            absence_verified = True
        if negative_response_capability is not None:
            self._discard_negative_turn_response_capability(
                negative_response_capability
            )
        if contained:
            try:
                self.archive_thread(thread_id)
                archived = True
            except Exception:
                archived = False
                contained = False
        precursor = evolve_turn_dispatch_record(
            current,
            wire_write_attempt_count=1,
            status="failed-ambiguous",
            ambiguity_reason=ambiguity_reason,
            exact_response_turn_id=exact_response_turn_id,
            notification_connection_epoch_sha256=notification_epoch,
            notification_sequences=sorted(notification_sequences),
            discovered_turn_ids=sorted(discovered),
            interrupt_attempted_turn_ids=sorted(attempted),
            interrupt_failed_turn_ids=sorted(interrupt_failed),
            terminal_status_by_turn={
                key: terminal_statuses[key] for key in sorted(terminal_statuses)
            },
            active_turn_ids_at_final_check=sorted(final_active),
            query_count=query_count,
            absence_verified=absence_verified,
            absence_proof_sha256=absence_proof_sha256,
            archived=archived,
            ledger_resolution=ledger_resolution,
        )
        precursor = self._persist_turn_dispatch_record(precursor)
        if contained:
            return persist_exact_audited_success(
                precursor,
                allow_audit_create=True,
            )
        return precursor

    def _raise_failed_turn_start(self, record, thread_id, ambiguity_reason, ambiguity_timeout, primary):
        try:
            record = self._persist_turn_dispatch_record(
                evolve_turn_dispatch_record(record, status="failed-ambiguous", ambiguity_reason=ambiguity_reason)
            )
            contained = self.contain_ambiguous_turn_dispatch(
                thread_id, timeout=0 if self._reader_error else ambiguity_timeout
            )
        except BaseException as cleanup:
            if primary is not None:
                _note_native_cleanup(primary, "turn containment", cleanup)
                raise primary from None
            raise
        raise AmbiguousTurnStartError(contained) from primary

    def start_turn(
        self,
        thread_id: str,
        prompt: str,
        *,
        timeout: float = 30,
        ambiguity_timeout: float = AMBIGUOUS_TURN_DISCOVERY_TIMEOUT_SECONDS,
    ) -> tuple[dict[str, Any], float]:
        """Write ``turn/start`` exactly once and contain uncertain outcomes."""

        _require_native_rpc("turn/start", self)
        if getattr(self, "_mcp_guard_required", False):
            self.require_zero_mcp_endpoints(thread_id)
            self._mcp_finalized_threads.discard(thread_id)

        AppServer._clear_thread_proofs(self, thread_id)
        with self._condition:
            if self.process.poll() is not None:
                raise AppServerError(
                    f"app-server-exited-before-turn-intent:{self.process.returncode}"
                )
            if self._reader_error:
                raise AppServerError(self._reader_error)
        turn_intent_id = (
            self.allocation_ledger.turn_intent(thread_id)
            if self.allocation_ledger is not None
            else str(uuid.uuid4())
        )
        params = {
            "threadId": thread_id,
            "input": [{"type": "text", "text": prompt, "text_elements": []}],
            "model": getattr(self, "requested_model", EXACT_MODEL),
            "effort": getattr(self, "reasoning_effort", "low"),
            "clientUserMessageId": turn_intent_id,
            "responsesapiClientMetadata": dict(getattr(self, "operation_metadata", None) or {
                "cwo_bead": "complex-work-orchestration-18w.6",
                "cwo_control_turn": CONTROL_TURN_ID,
            }),
        }
        params.update(_qualification_turn_options(self))
        ledger_id, ledger_head, intent_entry = self._turn_intent_ledger_link(
            turn_intent_id
        )
        unobserved_response_observer: Mapping[str, Any] | None = None
        with self._condition:
            if self.process.poll() is not None:
                raise AppServerError(
                    f"app-server-exited-before-turn-start:{self.process.returncode}"
                )
            if self._reader_error:
                raise AppServerError(self._reader_error)
            self._request_id += 1
            request_id = self._request_id
            notification_cursor = len(self._notifications)
            payload = {
                "id": request_id,
                "method": "turn/start",
                "params": params,
            }
            wire_request_sha256 = domain_sha256(
                payload, domain="app-server-single-wire-request"
            )
            known = getattr(self, "_known_thread_turn_ids", {}).get(thread_id, set())
            reservation = TurnDispatchReservation(
                thread_id=thread_id,
                turn_intent_id=turn_intent_id,
                request_id=request_id,
                connection_epoch_sha256=self.connection_epoch_sha256,
                notification_cursor=notification_cursor,
                preexisting_turn_ids=tuple(sorted(known)),
                ledger_id=ledger_id,
                ledger_head_entry_sha256=ledger_head,
                turn_intent_entry_sha256=intent_entry,
                wire_request_sha256=wire_request_sha256,
            )
            record = self._persist_turn_dispatch_record(reservation.prepared_record())
            record = self._persist_turn_dispatch_record(
                evolve_turn_dispatch_record(
                    record,
                    status="dispatching",
                    wire_write_attempt_count=1,
                )
            )
            observer_capability = object()
            pending_observers = getattr(
                self, "_pending_turn_start_response_observers", None
            )
            if pending_observers is None:
                pending_observers = {}
                self._pending_turn_start_response_observers = pending_observers
            if request_id in pending_observers:
                raise AppServerError(
                    "turn-start-response-observer-request-duplicate"
                )
            pending_observers[request_id] = {
                "capability": observer_capability,
                "thread_id": thread_id,
                "turn_intent_id": turn_intent_id,
                "request_id": request_id,
                "connection_epoch_sha256": self.connection_epoch_sha256,
                "wire_request_sha256": wire_request_sha256,
                "dispatch_record_sha256": record["record_sha256"],
            }
            if self.allocation_ledger is not None:
                try:
                    self.allocation_ledger._register_pending_turn_negative_response_observer_capability(
                        observer_capability,
                        record,
                    )
                except BaseException:
                    pending_observers.pop(request_id, None)
                    raise
            self._require_mcp_guard(thread_id)
            started = time.monotonic_ns()
            _require_native_rpc("turn/start", self)
            write_error = None
            try:
                assert self.process.stdin is not None
                deadline = self._write_payload(payload, method="turn/start", timeout=timeout)
            except (OSError, AppServerError, OutboundRefused) as exc:
                write_error = exc
                ambiguity_reason = "wire-write-error"
            else:
                ambiguity_reason = None
                while request_id not in self._responses:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        ambiguity_reason = "response-timeout"
                        break
                    if self.process.poll() is not None:
                        ambiguity_reason = "app-server-exited"
                        break
                    if self._reader_error:
                        ambiguity_reason = "reader-error"
                        break
                    self._condition.wait(timeout=remaining)
                ambiguity_reason, message = self._turn_start_response(request_id, ambiguity_reason)
                if ambiguity_reason is None:
                    candidate = pending_observers.pop(request_id, None)
                    if isinstance(candidate, Mapping):
                        unobserved_response_observer = candidate

        if unobserved_response_observer is not None:
            unobserved_capability = unobserved_response_observer.get("capability")
            if unobserved_capability is not None:
                self._discard_negative_turn_response_capability(
                    unobserved_capability
                )

        if ambiguity_reason is not None:
            self._raise_failed_turn_start(record, thread_id, ambiguity_reason, ambiguity_timeout, write_error)

        latency_ms = (time.monotonic_ns() - started) / 1_000_000
        self.rpc_latencies.setdefault("turn/start", []).append(latency_ms)
        rpc_error: AppServerRpcError | None = None
        negative_response_capability: object | None = None
        if not isinstance(message, Mapping) or message.get("id") != request_id:
            ambiguity_reason = "response-id-invalid"
        elif "error" in message:
            error = message.get("error")
            if (
                "result" in message
                or not isinstance(error, Mapping)
                or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)
            ):
                ambiguity_reason = "error-response-invalid"
            else:
                rpc_error = AppServerRpcError(
                    method="turn/start",
                    code=int(error["code"]),
                    request_id=request_id,
                    latency_ms=latency_ms,
                )
                observed_by_request = getattr(
                    self,
                    "_observed_negative_turn_response_capabilities_by_request",
                    {},
                )
                observed = observed_by_request.pop(request_id, None)
                witness = getattr(
                    self, "_negative_turn_response_capabilities", {}
                ).get(observed)
                if (
                    observed is not None
                    and isinstance(witness, Mapping)
                    and witness.get("request_id") == request_id
                    and witness.get("connection_epoch_sha256")
                    == record.get("connection_epoch_sha256")
                    and witness.get("wire_request_sha256")
                    == record.get("wire_request_sha256")
                    and witness.get("code") == error.get("code")
                    and witness.get("response_sha256")
                    == domain_sha256(
                        dict(message),
                        domain="app-server-turn-start-negative-response",
                    )
                ):
                    negative_response_capability = observed
                    ambiguity_reason = "rpc-error-response"
                else:
                    if observed is not None:
                        self._discard_negative_turn_response_capability(observed)
                    ambiguity_reason = "rpc-error-response-unobserved"
        else:
            result = message.get("result")
            turn = result.get("turn") if isinstance(result, Mapping) else None
            turn_id = turn.get("id") if isinstance(turn, Mapping) else None
            if not isinstance(turn_id, str) or not turn_id:
                ambiguity_reason = "response-turn-invalid"

        if ambiguity_reason is not None:
            record = self._persist_turn_dispatch_record(
                evolve_turn_dispatch_record(
                    record,
                    status="failed-ambiguous",
                    ambiguity_reason=ambiguity_reason,
                )
            )
            contained = self.contain_ambiguous_turn_dispatch(
                thread_id,
                timeout=ambiguity_timeout,
                negative_response_capability=negative_response_capability,
            )
            if (
                rpc_error is not None
                and contained["status"] == "failed-contained"
                and contained["ledger_resolution"] == "verified-absent"
            ):
                raise rpc_error
            raise AmbiguousTurnStartError(contained)

        assert isinstance(turn, Mapping) and isinstance(turn_id, str)
        self.started_threads[thread_id] = turn_id
        if self.allocation_ledger is not None:
            try:
                self.allocation_ledger.bind_turn(thread_id, turn_intent_id, turn_id)
            except Exception:
                record = self._persist_turn_dispatch_record(
                    evolve_turn_dispatch_record(
                        record,
                        status="failed-ambiguous",
                        ambiguity_reason="ledger-turn-bind-failed",
                        exact_response_turn_id=turn_id,
                        discovered_turn_ids=[turn_id],
                    )
                )
                contained = self.contain_ambiguous_turn_dispatch(
                    thread_id, timeout=ambiguity_timeout
                )
                raise AmbiguousTurnStartError(contained)
        record = evolve_turn_dispatch_record(
            record,
            status="acknowledged",
            exact_response_turn_id=turn_id,
            discovered_turn_ids=[turn_id],
            wire_write_attempt_count=1,
            ledger_resolution="turn-bound",
        )
        self._persist_turn_dispatch_record(record)
        return dict(turn), latency_ms

    def interrupt_turn(
        self,
        thread_id: str,
        turn_id: str,
        *,
        timeout: float = 15,
    ) -> float:
        _result, latency = self.request(
            "turn/interrupt",
            {"threadId": thread_id, "turnId": turn_id},
            timeout=timeout,
        )
        if self.allocation_ledger is not None:
            self.allocation_ledger.record_lifecycle(
                thread_id, "interrupt-observed", "interrupt-request-accepted"
            )
        return latency

    def archive_thread(self, thread_id: str) -> float:
        result, latency = self.request(
            "thread/archive",
            {"threadId": thread_id},
            timeout=15,
        )
        archive_proofs = getattr(self, "_archive_acceptance_proofs", None)
        if archive_proofs is None:
            archive_proofs = {}
            self._archive_acceptance_proofs = archive_proofs
        archive_proofs[thread_id] = _thread_acceptance_response(
            thread_id, self.connection_epoch_sha256, result, delete=False,
        )
        if self.allocation_ledger is not None:
            self.allocation_ledger.record_lifecycle(
                thread_id, "archive-observed", "archive-request-accepted"
            )
        return latency

    def delete_thread(self, thread_id: str) -> float:
        result, latency = self.request(
            "thread/delete",
            {"threadId": thread_id},
            timeout=15,
        )
        delete_proofs = getattr(self, "_delete_acceptance_proofs", None)
        if delete_proofs is None:
            delete_proofs = {}
            self._delete_acceptance_proofs = delete_proofs
        delete_proofs[thread_id] = _thread_acceptance_response(
            thread_id, self.connection_epoch_sha256, result, delete=True,
        )
        return latency

    def fresh_never_turned_thread_proof(
        self,
        thread_id: str,
    ) -> dict[str, Any] | None:
        proof = _validated_same_process_proof(
            getattr(
                self,
                "_fresh_never_turned_thread_proofs",
                {},
            ).get(thread_id),
            domain="app-server-connection-local-thread-proof",
            expected_fields={
                "proof_type",
                "version",
                "kind",
                "thread_id_sha256",
                "connection_epoch_sha256",
                "known_turn_ids_sha256",
                "thread_start_response_sha256",
            },
        )
        if (
            proof is None
            or proof.get("proof_type")
            != "app-server-connection-local-thread-proof"
            or proof.get("version") != 1
            or proof.get("kind") != "fresh-never-turned"
            or proof.get("thread_id_sha256") != sha256_text(thread_id)
            or proof.get("connection_epoch_sha256")
            != self.connection_epoch_sha256
            or proof.get("known_turn_ids_sha256")
            != domain_sha256(
                [],
                domain="app-server-known-thread-turn-ids",
            )
            or self.started_threads.get(thread_id) is not None
            or getattr(self, "_known_thread_turn_ids", {}).get(thread_id)
            != set()
            or getattr(self, "_turn_dispatch_records", {}).get(thread_id)
            is not None
        ):
            return None
        return proof

    def archive_acceptance_proof(self, thread_id: str) -> dict[str, Any] | None:
        return AppServer._acceptance_proof(self, thread_id, delete=False)

    def _acceptance_proof(self, thread_id: str, *, delete: bool) -> dict[str, Any] | None:
        proof = _validated_same_process_proof(
            (
                getattr(self, "_delete_acceptance_proofs", {})
                if delete else getattr(self, "_archive_acceptance_proofs", {})
            ).get(thread_id),
            domain="app-server-connection-local-thread-proof",
            expected_fields={
                "proof_type",
                "version",
                "kind",
                "thread_id_sha256",
                "connection_epoch_sha256",
                "delete_response_sha256" if delete else "archive_response_sha256",
            },
        )
        if (
            proof is None
            or proof.get("proof_type") != "app-server-connection-local-thread-proof"
            or proof.get("version") != 1
            or proof.get("kind") != ("delete-accepted" if delete else "archive-accepted")
            or proof.get("thread_id_sha256") != sha256_text(thread_id)
            or proof.get("connection_epoch_sha256") != self.connection_epoch_sha256
        ):
            return None
        return proof

    def register_staged_archive(self, thread_id: str, staged_archive: Any) -> None:
        """Bind one in-flight archive so containment never replays its RPC."""

        with self._condition:
            existing = getattr(self, "_staged_archives", {}).get(thread_id)
            if existing is not None and existing is not staged_archive:
                raise AppServerError("staged-archive-registration-conflict")
            if not hasattr(self, "_staged_archives"):
                self._staged_archives = {}
            self._staged_archives[thread_id] = staged_archive

    def staged_archive(self, thread_id: str) -> Any | None:
        with self._condition:
            return getattr(self, "_staged_archives", {}).get(thread_id)

    def delete_acceptance_proof(self, thread_id: str) -> dict[str, Any] | None:
        return AppServer._acceptance_proof(self, thread_id, delete=True)

    def record_terminal_archive_containment(
        self,
        thread_id: str,
        turn_id: str,
        *,
        terminal_evidence_sha256: str,
    ) -> dict[str, Any]:
        """Bind trusted terminal evidence to this connection's accepted archive."""

        archive_proof = self.archive_acceptance_proof(thread_id)
        if (
            self.started_threads.get(thread_id) != turn_id
            or archive_proof is None
            or re.fullmatch(r"[0-9a-f]{64}", terminal_evidence_sha256)
            is None
        ):
            raise AppServerError("terminal-archive-containment-proof-invalid")
        return AppServer._store_containment_proof(
            self, thread_id, "terminal-turn-archived", archive_proof["proof_sha256"],
            turn_sha256=sha256_text(turn_id), terminal_evidence_sha256=terminal_evidence_sha256,
        )

    def record_never_turned_archive_containment(self, thread_id: str) -> dict[str, Any]:
        """Bind a fresh no-turn allocation to this connection's accepted archive."""
        return AppServer._record_never_turned_containment(self, thread_id, delete=False)

    def record_never_turned_delete_containment(self, thread_id: str) -> dict[str, Any]:
        """Bind a fresh no-turn allocation to this connection's accepted delete."""
        return AppServer._record_never_turned_containment(self, thread_id, delete=True)

    def _record_never_turned_containment(self, thread_id: str, *, delete: bool) -> dict[str, Any]:
        fresh_proof = self.fresh_never_turned_thread_proof(thread_id)
        if delete:
            acceptance_proof = self.delete_acceptance_proof(thread_id)
            kind = "never-turned-deleted"
            error = "never-turned-delete-containment-proof-invalid"
        else:
            acceptance_proof = self.archive_acceptance_proof(thread_id)
            kind = "never-turned-archived"
            error = "never-turned-archive-containment-proof-invalid"
        dispatch_record = getattr(self, "_turn_dispatch_records", {}).get(thread_id)
        if (
            self.started_threads.get(thread_id) is not None
            or dispatch_record is not None
            or fresh_proof is None
            or acceptance_proof is None
        ):
            raise AppServerError(error)
        proof = AppServer._store_containment_proof(
            self, thread_id, kind, acceptance_proof["proof_sha256"],
            fresh_thread_sha256=fresh_proof["proof_sha256"],
        )
        getattr(self, "_fresh_never_turned_thread_proofs", {}).pop(thread_id, None)
        return proof

    def _store_containment_proof(
        self, thread_id: str, kind: str, acceptance_sha256: str, *,
        turn_sha256: str | None = None, fresh_thread_sha256: str | None = None,
        terminal_evidence_sha256: str | None = None,
    ) -> dict[str, Any]:
        deleted = kind == "never-turned-deleted"
        acceptance_field = "delete_acceptance_sha256" if deleted else "archive_acceptance_sha256"
        proof = _seal_same_process_proof({
            "proof_type": _CONTAINMENT_PROOF_DOMAIN,
            "version": 2 if deleted else 1,
            "kind": kind,
            "thread_id_sha256": sha256_text(thread_id),
            "turn_id_sha256": turn_sha256,
            "connection_epoch_sha256": self.connection_epoch_sha256,
            "fresh_thread_proof_sha256": fresh_thread_sha256,
            acceptance_field: acceptance_sha256,
            "terminal_evidence_sha256": terminal_evidence_sha256,
        }, domain=_CONTAINMENT_PROOF_DOMAIN)
        proofs = getattr(self, "_same_process_containment_proofs", None)
        if proofs is None:
            proofs = {}
            self._same_process_containment_proofs = proofs
        proofs[thread_id] = proof
        return dict(proof)

    def same_process_containment_proof(
        self,
        thread_id: str,
    ) -> dict[str, Any] | None:
        raw_proof = getattr(
            self,
            "_same_process_containment_proofs",
            {},
        ).get(thread_id)
        deleted = isinstance(raw_proof, Mapping) and raw_proof.get("kind") == "never-turned-deleted"
        acceptance_field = "delete_acceptance_sha256" if deleted else "archive_acceptance_sha256"
        acceptance = self.delete_acceptance_proof(thread_id) if deleted else self.archive_acceptance_proof(thread_id)
        proof = _validated_same_process_proof(
            raw_proof, domain=_CONTAINMENT_PROOF_DOMAIN,
            expected_fields=_CONTAINMENT_PROOF_FIELDS | {acceptance_field},
        )
        if (
            proof is None
            or proof["proof_type"] != _CONTAINMENT_PROOF_DOMAIN
            or proof["version"] != (2 if deleted else 1)
            or proof["thread_id_sha256"] != sha256_text(thread_id)
            or proof["connection_epoch_sha256"] != self.connection_epoch_sha256
            or acceptance is None
            or proof[acceptance_field] != acceptance.get("proof_sha256")
            or (not deleted and re.fullmatch(r"[0-9a-f]{64}", str(proof[acceptance_field])) is None)
        ):
            return None
        turn_id = self.started_threads.get(thread_id)
        if proof["kind"] == "terminal-turn-archived":
            if (
                not isinstance(turn_id, str)
                or proof["turn_id_sha256"] != sha256_text(turn_id)
                or proof["fresh_thread_proof_sha256"] is not None
                or re.fullmatch(r"[0-9a-f]{64}", str(proof["terminal_evidence_sha256"])) is None
            ):
                return None
        elif proof["kind"] in ("never-turned-archived", "never-turned-deleted"):
            if (
                turn_id is not None
                or proof["turn_id_sha256"] is not None
                or proof["terminal_evidence_sha256"] is not None
                or re.fullmatch(r"[0-9a-f]{64}", str(proof["fresh_thread_proof_sha256"])) is None
            ):
                return None
        else:
            return None
        return proof

    def same_process_containment_proofs(self) -> list[dict[str, Any]]:
        proofs = [
            proof
            for thread_id in getattr(
                self,
                "_same_process_containment_proofs",
                {},
            )
            if (
                proof := self.same_process_containment_proof(
                    thread_id
                )
            )
            is not None
        ]
        return sorted(proofs, key=lambda proof: proof["proof_sha256"])

    def notifications(self, thread_id: str, method: str | None = None) -> list[dict[str, Any]]:
        with self._condition:
            values = []
            for _timestamp, message in self._notifications:
                params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
                if params.get("threadId") != thread_id:
                    continue
                if method is not None and message.get("method") != method:
                    continue
                values.append(message)
            return values

    def notification_cursor(self) -> int:
        """Return the current connection-local receive sequence."""

        with self._condition:
            return len(self._notifications)

    def notification_events(
        self,
        thread_id: str,
        turn_id: str,
        *,
        after_sequence: int,
    ) -> list[dict[str, Any]]:
        """Snapshot trusted stdio notifications with connection-local provenance."""

        with self._condition:
            values: list[dict[str, Any]] = []
            for sequence, (received_ns, message) in enumerate(self._notifications, 1):
                if sequence <= after_sequence:
                    continue
                params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
                if params.get("threadId") != thread_id or params.get("turnId") != turn_id:
                    continue
                values.append(
                    {
                        "connection_epoch_sha256": self.connection_epoch_sha256,
                        "sequence": sequence,
                        "received_monotonic_ns": received_ns,
                        "method": message.get("method"),
                        "params": dict(params),
                    }
                )
            return values

    def close(self) -> dict[str, Any]:
        """Reap only our child; failures are durable and never imply containment."""

        with self._close_lock:
            if self._closing:
                error = AppServerError("app-server-cleanup-reentrant")
                error.app_server_cleanup = {"all_contained": False, "resources_closed": False,
                                            "errors": ["cleanup-in-progress"]}
                raise error
            if self._cleanup_result is not None:
                result = copy.deepcopy(self._cleanup_result)
            else:
                self._closing = True
                result = {"all_contained": self.process is None, "resources_closed": False, "errors": []}
                errors = result["errors"]
                def attempt(label, function):
                    try:
                        return function()
                    except BaseException as exc:
                        errors.append(f"{label}:{type(exc).__name__}:{exc}")
                        return None
                try:
                    process = self.process
                    if process is not None:
                        if attempt("poll", process.poll) is None:
                            attempt("terminate", process.terminate)
                            attempt("wait", lambda: process.wait(timeout=5))
                        if attempt("poll-after-terminate", process.poll) is None:
                            attempt("kill", process.kill)
                            attempt("wait-after-kill", lambda: process.wait(timeout=5))
                        exited = attempt("final-poll", process.poll) is not None
                        reaped = attempt("reap", lambda: process.wait(timeout=0)) if exited else None
                        result["all_contained"] = exited and type(reaped) is int
                        result["pid"] = process.pid
                    # Do not close buffered pipes under a reader still blocked in I/O.
                    readers_closed = True
                    for reader in self._reader_threads:
                        if reader.ident is not None and reader is not threading.current_thread():
                            attempt("reader-join", lambda r=reader: r.join(timeout=1))
                        if reader.is_alive():
                            readers_closed = False
                            errors.append("reader-still-running")
                    if result["all_contained"] and readers_closed:
                        if process is not None:
                            for name in ("stdin", "stdout", "stderr"):
                                stream = getattr(process, name, None)
                                if stream is not None:
                                    attempt("close-" + name, stream.close)
                        result["resources_closed"] = not any(e.startswith("close-") for e in errors)
                    if not result["all_contained"]:
                        errors.append("owned-process-containment-unproved")
                finally:
                    self._cleanup_result = copy.deepcopy(result)
                    self._closing = False
            if result["errors"] or not result["all_contained"] or not result["resources_closed"]:
                error = AppServerError("app-server-cleanup-failed")
                error.app_server_cleanup = result
                raise error
            return result


def _canonical_controller_workdir(value: Path | str) -> Path:
    """Return one lexical, existing, nonsymlink controller workdir."""

    try:
        supplied = Path(value)
    except (TypeError, ValueError) as exc:
        raise AppServerError("controller-workdir-invalid") from exc
    if not supplied.is_absolute() or "\x00" in str(supplied):
        raise AppServerError("controller-workdir-invalid")
    try:
        resolved = supplied.resolve(strict=True)
        metadata = supplied.lstat()
    except OSError as exc:
        raise AppServerError("controller-workdir-invalid") from exc
    if (
        supplied != resolved
        or stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
    ):
        raise AppServerError("controller-workdir-invalid")
    return resolved


# Keep the original hooks and expose shared transport operations by name.
_codex_binary = discover_codex_binary
IdentityCapabilityRegistry = _IdentityCapabilityRegistry
TurnNegativeResponseObserverBinding = _TurnNegativeResponseObserverBinding
prepare_native_request_frame = _prepare_native_frame
check_native_request_frame = _checked_native_frame
canonical_controller_workdir = _canonical_controller_workdir
_seal_same_process_proof, _validated_same_process_proof = seal_same_process_proof, validated_same_process_proof


class RegisteredAppServer(AppServer):
    """Approved registered hooks over the original recorded transport."""

    def __init__(
        self,
        *,
        requested_model: str = EXACT_MODEL,
        reasoning_effort: str = "low",
        tool_surface_proof: Mapping[str, Any] | None = None,
        tool_surface_probe_catalog: Path | None = None,
        tool_surface_probe_binding: Mapping[str, Any] | None = None,
        operation_metadata: Mapping[str, str] | None = None,
    ) -> None:
        AppServer._init_construction_state(self)
        try:
            if type(self) is RegisteredAppServer:
                raise AppServerError("registered-app-server-launcher-required")
            self._validate_settings(requested_model, reasoning_effort, operation_metadata,
                                    tool_surface_proof)
            home, binding, startup_config = self._prepare_tool_binding(
                tool_surface_proof, tool_surface_probe_catalog, tool_surface_probe_binding
            )
            self._launch_registered_transport(home, binding, startup_config)
            self._prepare_rpc_state()
            self._start_readers()
            self._initialize_protocol(home, binding)
        except BaseException as exc:
            cleanup = self._construction_cleanup(exc)
            if isinstance(exc, CodexToolSurfaceError):
                wrapped = AppServerError(str(exc))
                wrapped.app_server_cleanup = cleanup
                raise wrapped from exc
            raise

    def _prepare_tool_binding(self, tool_surface_proof, tool_surface_probe_catalog,
                              tool_surface_probe_binding):
        home = self._requested_home()
        startup_config: dict[str, Any] = {}
        binding = AppServer._verify_tool_binding(
            self, tool_surface_proof, tool_surface_probe_catalog, tool_surface_probe_binding)
        if tool_surface_proof is None and tool_surface_probe_binding is None and tool_surface_probe_catalog is not None:
            binding = prepare_capture_binding(home, requested_model=self.requested_model,
                permitted_tools=["exec_command", "write_stdin"], catalog_projection=tool_surface_probe_catalog)
        if binding is not None:
            home = Path(binding["codex_home"])
            startup_config = binding["startup_config"]
        return home, binding, startup_config

    def _launch_registered_transport(self, home, binding, startup_config):
        AppServer._initialize_mcp_state(self, binding)
        self.launched_executable = binding["codex_binary"] if binding else self._default_executable()
        command = AppServer._startup_command(self, startup_config)
        # The requested home is process-local, never a global config mutation.
        environment = dict(os.environ, CODEX_HOME=str(home))
        self.process = self._launch_process(command, environment)
        if self.process.stdin is None or self.process.stdout is None or self.process.stderr is None:
            raise AppServerError("app-server-pipes-unavailable")

    def _initialize_protocol(self, home, binding):
        result, _ = self.request("initialize", _initialize_parameters(), timeout=10)
        AppServer._adopt_initialized_home(self, result, home)
        self._ensure_startup_open()
        if binding is not None:
            require_capture_binding(binding)
        self.notify("initialized", {})
        self._ensure_startup_open()

    def _default_executable(self) -> str:
        """A PATH executable is not an admitted registered launcher."""
        raise AppServerError("registered-app-server-launcher-required")

    def _requested_home(self) -> Path:
        return Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")).resolve()

    def _launch_process(self, command, environment):
        """Only a registered host may supply the admitted launch boundary."""
        raise AppServerError(
            "registered-app-server-launcher-required: "
            "a registered subclass must provide the launch boundary"
        )

    def _receive_method(self, message):
        self._observe_mcp_notification(message)
        self._notifications.append((time.monotonic_ns(), dict(message)))

    def _protocol_lines(self):
        return self.process.stdout

    def _read_stdout(self) -> None:
        assert self.process.stdout is not None
        try:
            for raw in self._protocol_lines():
                self._consume_raw_stdout_line(raw)
        finally:
            with self._condition:
                if self._reader_error is None and self.process.poll() is None:
                    self._reader_error = "app-server-output-closed"
                self._condition.notify_all()

    def _reader_fault(self, reason):
        with self._condition:
            self._reader_error = reason
            self._condition.notify_all()



def _registered_protocol() -> ModuleType:
    import cwo_core.protocol_frames as protocol
    return protocol


_POOL_CONTROL_RPCS = frozenset({"turn/interrupt", "thread/archive"})
_REQUEST_ADMISSION_SEAL = "turn/requestAdmission/seal"
_CALLBACK_REPLY_BYTES = 4096
_FINDINGS_CALLBACK_REFUSAL = "Read-only command or poll refused."
# A settled refusal has the exact expected debit and launch state.
_FINDINGS_NON_EVIDENCE = {"command-budget": (False, False), "settled-output-limit": (True, True)}
POOL_CALIBRATION_REFUSAL = b"The registered writer is closed during callback calibration."
_ORDINARY_STOP_WRITER_REFUSAL = b"Writer refused after ordinary stop."
_TRANSPORT_FAILURE_TYPES = {kind: kind.__name__ for kind in (
    AppServerError, DeferredAttestationError, NativePoolTransactionError, NativeSessionBoundaryError,
    PoolContainmentError, PoolPatchRefused, PoolQualificationAdapterError, TimeoutError,
)} | {NativeSessionPartialRecordError: NativeSessionBoundaryError.__name__}
_TRANSPORT_FAILURE_SOURCES = frozenset(("effect-write", "protocol-read", "registered-reply",
                                        "request-ingress", "writer-callback", "findings-callback"))
_PATCH_REFUSAL_REASONS = {
    "hunk counts differ from its body": "hunk-count",
    "hunk counts or changes differ from its body": "hunk-count",
    "hunk context or removed bytes differ from the preimage": "hunk-context",
    "whole-file output failed screening": "output-screening",
}


def record_pool_containment(containment, stage, *, readonly, network, login) -> None:
    observations = [row["observation"] for row in containment.receipt()["observations"] if row["stage"] == stage]
    expected = {"filesystem_ready": True, "worktree_readonly": readonly, "network": network,
                "managed_login_projection": login}
    _require_pool_qualification(len(observations) == 1 and all(observations[0].get(key) == value for key, value in expected.items()),
             "original-containment-receipt-required")


@dataclass(frozen=True, slots=True)
class PoolWriterRequest:
    request_id: int | str
    params_json: str
    request_sha256: str

    @property
    def params(self) -> dict[str, Any]:
        """Read a copy of the parameters validated from the original frame."""
        return json.loads(self.params_json)


@dataclass(frozen=True, slots=True)
class PoolWriterRefusal:
    """The original worker's writer stopped before effect release."""

    request: PoolWriterRequest
    decision: object


@dataclass(frozen=True, slots=True)
class _OrdinaryWriterRefusal:
    request: PoolWriterRequest
    cutoff: float
    original_pending: bool


@dataclass(slots=True)
class _OriginalAdmissionSeal:
    request_scope: dict[str, int | str]
    ingress: original_receipts.OriginalReceiptIngress
    cutoff: float | None = None
    request_id: int | None = None
    outbound: tuple[bytes, tuple[Any, ...]] | None = None
    acknowledged: bool = False


class _ObservedInput(DeadlineProtocolInput):
    def fileno(self):
        return self.descriptor


class _WorkerWire(RegisteredAppServer):
    """One original app-server connection with registered callbacks."""

    _wire_writing = False
    _ordinary_stop: object | None = None
    _ordinary_refusal: _OrdinaryWriterRefusal | None = None
    _ordinary_refusal_thread: threading.Thread | None = None
    terminal_observed_at: float | None = None
    ordinary_stop_wire_counter: dict[str, int] | None = None
    _original_admission_epoch: str | None = None
    _original_admission: _OriginalAdmissionSeal | None = None
    _original_admission_census: RegisteredRequestCensus | None = None
    _original_admission_owner: object | None = None

    def __init__(self, worker):
        from .. import registered_pool, registered_pool_containment

        _require_pool_qualification(type(self) is _WorkerWire and type(worker) is registered_pool._PoolWorker and type(worker.parent) is registered_pool._PoolParent
                 and type(worker.containment) is registered_pool_containment.PoolWorkerContainment, "original-wire-owner-required")
        self.factory = worker
        self.transport_failure = self._transport_failure_observation = None
        self._transport_failure_lock = threading.Lock()
        self.thread_id = self._wire_turn = self._pending = None
        self._items, self._sent, self._replies = {}, {}, {}
        self._request_ids, self._response_ids = set(), set()
        self.marker = self.terminal = self._callback_thread = None
        self._findings_cap = worker.containment.findings_command_cap if worker.findings_mode else None
        self._findings_threads = []
        self._retiring = threading.Event()
        self.requests = registered_pool.RegisteredServerRequests(self)
        self.qualified_tool_evidence = registered_pool.QualifiedToolEvidence(self)
        model, effort, _tier = worker.selection
        super().__init__(requested_model=model, reasoning_effort=effort)

    def _default_executable(self):
        return self.factory.containment.spec["executable"]

    def _requested_home(self):
        from ..registered_n1_qualification import LOGIN_MOUNT
        return LOGIN_MOUNT

    def _launch_process(self, command, environment):
        _require_pool_qualification(command == [self._default_executable(), "app-server", "--stdio"], "launch-command")
        process = self.factory.containment.launch_appserver()
        self.lifetime = self.factory.containment._appserver
        _require_pool_qualification(self.lifetime.process is process, "original-process-custody")
        record_pool_containment(self.factory.containment, "appserver-contained", readonly=True,
                                 network="registered-provider-tunnel", login=True)
        process.stdin = _ObservedInput(process.stdin, self._fail_transport)
        return process

    def _prepare_rpc_state(self):
        super()._prepare_rpc_state()
        if (epoch := getattr(self.lifetime, "request_owner_epoch", None)) is not None:
            self.connection_epoch_sha256 = epoch
        _QUALIFICATION_RPC.register(self, (self.factory.require_effect, self._check_effect_rpc, self.factory.selection[2]))

    def _initialize_protocol(self, home: Path, binding: Mapping[str, Any] | None) -> None:
        super()._initialize_protocol(home, binding)
        if (epoch := getattr(self.lifetime, "request_owner_epoch", None)) is not None:
            self._bind_launched_request_owner(epoch)

    def _bind_launched_request_owner(self, epoch: str) -> None:
        from ..registered_request_census import RegisteredRequestCensus

        self.factory.require_effect()
        broker = self.lifetime.require_launched_request_owner(self.process)
        census = RegisteredRequestCensus(hard_deadline=self.factory.limits.deadline)

        def begin_seal(cutoff: float) -> None:
            _require_pool_qualification(self._retains_original_census(census, broker)
                                        and census.seal(cutoff) == cutoff, "original-admission-census-binding")
            self.begin_request_admission_seal(cutoff)

        self._bind_original_admission_epoch(epoch)
        broker.census = census
        broker.begin_seal = begin_seal
        broker.poll_seal = self.poll_request_admission_seal

    def _check_effect_rpc(self, method, frame):
        self.factory.require_effect()
        self.require_callback_effects()
        _require_pool_qualification(type(frame.get("id")) is int and method not in self._sent, "effect-rpc-replay")
        if method == "thread/start":
            self.factory.containment.require_thread_start(frame["params"])
        else:
            _require_pool_qualification(set(self._sent) == {"thread/start"} and self.thread_id is not None, "turn-before-thread")
            self.factory.containment.require_turn_selectors(frame["params"], thread_id=self.thread_id)
            _require_pool_qualification(frame["params"] == self.factory.turn_parameters(), "turn-input-drift")

    def verify_profile_guard(self):
        """Check the bound pre-write guard with a widened selector kept on the host."""
        method, params = "turn/start", self.factory.turn_parameters()
        frame = {"id": self._request_id + 1, "method": method, "params": params}
        AppServer._qualification_wire_guard(self, method, frame)
        widened = {**frame, "params": {**params, "permissions": ":workspace-write"}}
        try:
            AppServer._qualification_wire_guard(self, method, widened)
        except PoolContainmentError as failure:
            _require_pool_qualification(str(failure) == "Unexpected qualification turn selectors.", "wrong-profile-guard-refusal")
            return True
        return False

    def request(self, method, params, *, timeout=30):
        _require_pool_qualification(method in _REGISTERED_EFFECT_RPCS | _POOL_CONTROL_RPCS | {"initialize"}, "rpc-unavailable")
        settlement = method in _POOL_CONTROL_RPCS
        self.factory.require_effect(settlement=settlement)
        if settlement:
            expected = {"threadId": self.thread_id}
            if method == "turn/interrupt":
                expected["turnId"] = self.factory.turn_id
            _require_pool_qualification(params == expected and all(expected.values()), "control-rpc-binding")
        return super().request(method, params, timeout=min(timeout, self.factory.remaining(settlement=settlement)))

    def _write_payload(self, payload, *, method, timeout):
        _require_pool_qualification(method not in self._sent, "one-shot-rpc-replayed")
        remaining = self.factory.remaining(settlement=method in _POOL_CONTROL_RPCS)
        return super()._write_payload(payload, method=method, timeout=min(timeout, remaining))

    def notify(self, method, params):
        _require_pool_qualification(method == "initialized" and params == {}, "notification-unavailable")
        return super().notify(method, params)

    def _write_wire_bytes(self, fd, frame, deadline, method, binding):
        writer = self.process.stdin
        while not writer._lock.acquire(blocking=False):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._write_fault("pool-qualification-protocol-writer-busy")
            self._condition.wait(min(.01, remaining))
        try:
            writer.flush()
            super()._write_wire_bytes(fd, frame, deadline, method, binding)
        finally:
            writer._lock.release()
        if method in _REGISTERED_EFFECT_RPCS | _POOL_CONTROL_RPCS:
            message = _registered_protocol().decode_protocol_frame(frame)
            _require_pool_qualification(method not in self._sent, "observed-effect-rpc-repeated")
            self._sent[method] = (message["id"], sha256_bytes(frame))

    def _checked_write_frame(self, binding, frame, deadline, method):
        try:
            if method == "turn/start" and self.factory.patch_mode:
                require_patch_preimage(self.factory.parent._ordinary.children[self.factory.child_id], deadline=deadline)
            return _checked_native_frame(binding, frame, deadline, method)
        except Exception as failure:
            self._fail_transport(failure, source="effect-write")
            raise

    def _write_fault(self, reason):
        failure = AppServerError(reason)
        self._fail_transport(failure, source="effect-write")
        raise failure

    def exchange(self, method):
        with self._condition:
            request_id, request_digest = self._sent[method]
            result, response_digest = self._replies[request_id]
            return copy.deepcopy(result), {"request_id": request_id, "request_sha256": request_digest,
                                      "response_sha256": response_digest}

    def _bind_original_admission_epoch(self, epoch: str) -> None:
        """Retain the trusted launcher's opt-in before the original thread/start."""
        with self._condition:
            _require_pool_qualification(self._original_admission_epoch is None and "thread/start" not in self._sent
                                        and _registered_protocol().is_protocol_text(epoch)
                                        and epoch == self.connection_epoch_sha256
                                        and not self._findings_mode and not self.factory.parent.calibration_only,
                                        "original-admission-launch-binding")
            self._original_admission_epoch = epoch

    def _has_original_admission_epoch(self) -> bool:
        return self._original_admission_epoch is not None and self._original_admission_epoch == self.connection_epoch_sha256

    def _bind_original_admission_root(self) -> None:
        from .. import original_wire_receipts as original_receipts
        thread_id, turn_id, turn_request_id = self._wire_turn
        thread_request_id = self._sent["thread/start"][0]
        thread = self._replies[thread_request_id][0].get("thread")
        _require_pool_qualification(self._original_admission is None and self._original_admission_epoch == self.connection_epoch_sha256
                                    and type(thread) is dict and thread.get("id") == thread_id,
                                    "original-admission-root-binding")
        scope = {"workerId": self.factory.child_id, "wireEpoch": self.connection_epoch_sha256,
                 "threadId": thread_id, "rootTurnId": turn_id,
                 "threadStartRequestId": thread_request_id, "turnStartRequestId": turn_request_id}
        ingress = original_receipts.OriginalReceiptIngress(scope)
        if (census := self._original_admission_census) is not None:
            self._bind_original_admission_census(census, ingress)
        self._original_admission = _OriginalAdmissionSeal(scope, ingress)

    @property
    def original_receipt_ingress(self) -> original_receipts.OriginalReceiptIngress | None:
        admission = self._original_admission
        return None if admission is None else admission.ingress

    def _retains_original_census(self, census: RegisteredRequestCensus, owner: object) -> bool:
        admission = self._original_admission
        return (self._has_original_admission_epoch() and admission is not None
                and owner is self._original_admission_owner is self.lifetime.provider_network
                and self._original_admission_census is census and census._original_wire is admission.ingress
                and self._wire_turn == (*admission.ingress.scope, admission.request_scope["turnStartRequestId"])
                and self._sent.get("thread/start", (None,))[0] == admission.request_scope["threadStartRequestId"])

    def _reserve_original_admission_census(self, census: RegisteredRequestCensus, owner: object) -> bool:
        with self._condition:
            if not self._has_original_admission_epoch():
                return False
            bound = self._original_admission_census
            _require_pool_qualification(bound is None or (bound is census and owner is self._original_admission_owner),
                                        "original-admission-census-binding")
            ingress = self.original_receipt_ingress
            _require_pool_qualification(census._original_wire is None or census._original_wire is ingress,
                                        "original-admission-census-binding")
            if ingress is not None:
                self._bind_original_admission_census(census, ingress)
            self._original_admission_census, self._original_admission_owner = census, owner
            return True

    @staticmethod
    def _bind_original_admission_census(census: RegisteredRequestCensus, ingress: original_receipts.OriginalReceiptIngress) -> None:
        census.bind_original_wire(ingress)
        census.bind_original(*ingress.scope)

    def _import_original_admission_receipts(self, admission: _OriginalAdmissionSeal) -> None:
        if admission.acknowledged and (census := self._original_admission_census) is not None:
            census.import_closed_roster()

    def _has_original_admission_ack(self, cutoff: float) -> bool:
        admission = self._original_admission
        return admission is not None and admission.cutoff == cutoff and admission.acknowledged

    def _original_seal_authorized(self, cutoff: float, *, recording: bool = False) -> bool:
        stop = self.factory._ordinary_stop
        return (self.transport_failure is None and not self._retiring.is_set() and stop is not None
                and self._retains_original_census(stop.census, stop.owner)
                and stop.wire is self and (stop.can_record_seal_cutoff if recording else stop.accepts_refusal)
                and stop.decision.cutoff == cutoff <= self.factory.limits.deadline and (recording or time.monotonic() < cutoff))

    def begin_request_admission_seal(self, cutoff: float) -> None:
        """Retain the latched cutoff. Seal transmission requires unexpired grace."""
        admission = self._original_admission
        _require_pool_qualification(admission is not None and admission.cutoff is None
                                    and self._original_seal_authorized(cutoff, recording=True), "original-admission-seal-binding")
        admission.cutoff = cutoff

    def poll_request_admission_seal(self) -> float | None:
        """Attempt at most one nonblocking write or return the exact retained ACK."""
        admission = self._original_admission
        if admission is None or (cutoff := admission.cutoff) is None or not self._condition.acquire(blocking=False):
            return None
        try:
            if self._original_seal_authorized(cutoff):
                if admission.acknowledged:
                    return cutoff
                self._try_original_admission_write(admission, cutoff)
        finally:
            self._condition.release()
        return None

    def _try_original_admission_write(self, admission: _OriginalAdmissionSeal, cutoff: float) -> None:
        if _REQUEST_ADMISSION_SEAL in self._sent or self._wire_writing:
            return
        writer = self.process.stdin
        if not writer._lock.acquire(blocking=False):
            return
        try:
            if admission.request_id is None:
                self._request_id += 1
                admission.ingress.expect_seal(self._request_id, deadline=cutoff)
                admission.request_id = self._request_id
                payload = {"id": self._request_id, "method": _REQUEST_ADMISSION_SEAL, "params": admission.request_scope}
                admission.outbound = _prepare_native_frame(payload, _REQUEST_ADMISSION_SEAL)
            assert admission.outbound is not None
            frame, frame_proof = admission.outbound
            fd = writer.descriptor
            _require_pool_qualification(not os.get_blocking(fd) and len(frame) <= os.fpathconf(fd, "PC_PIPE_BUF"),
                                        "original-admission-atomic-write")
            writer.flush()
            frame = self._checked_write_frame(frame_proof, frame, None, _REQUEST_ADMISSION_SEAL)
            if not self._original_seal_authorized(cutoff):
                return
            # The operation only closes admission. Broker revocation never takes these locks.
            try:
                count = os.write(fd, frame)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                self._write_fault("original-admission-write-failed")
            if count != len(frame):
                self._write_fault("original-admission-partial-write")
            self._sent[_REQUEST_ADMISSION_SEAL] = admission.request_id, sha256_bytes(frame)
            admission.ingress.seal_written(admission.request_id)
        finally:
            writer._lock.release()

    def _classify_ingress(self, message: object) -> object:
        """Apply generic limits with narrow projections for approved large values."""
        from .registered_tool_observations import finite_tool_json_bytes

        protocol = _registered_protocol()
        projected = self._project_findings_message(message) if self._findings_mode else self._project_writer_message(message)
        frame = protocol.classify_message(projected)
        if projected is message:
            return frame
        if type(frame) is protocol.ServerRequest:
            return protocol.ServerRequest(frame.request_id, frame.method, finite_tool_json_bytes(message["params"]).decode())
        return protocol.Notification(frame.method, finite_tool_json_bytes(message).decode())

    def _project_writer_message(self, message: object) -> object:
        from .registered_tool_observations import FINITE_TOOL_NAMESPACE

        section_names = getattr(self.factory, "section_names", ())
        whole_file = self.factory.whole_file
        if not (whole_file or section_names):
            return message
        match message:
            case {"method": "item/tool/call", "params": dict() as params}:
                item = params
            case {"method": "item/started" | "item/completed",
                  "params": {"item": {"type": "dynamicToolCall"} as item} as params}:
                pass
            case _:
                return message
        arguments = item.get("arguments")
        field = "sections" if section_names else "content"
        if ((item.get("namespace"), item.get("tool")) != (FINITE_TOOL_NAMESPACE, WRITER_TOOL)
                or type(arguments) is not dict or arguments.keys() != {field}):
            return message
        _require_pool_qualification(writer_arguments_match(arguments, patch_mode=True, whole_file=whole_file,
                                                           section_names=section_names), "writer-policy")
        projected = dict(item, arguments={field: {} if section_names else ""})
        projected_params = projected if item is params else dict(params, item=projected)
        return dict(message, params=projected_params)

    @property
    def _findings_mode(self) -> bool:
        return self.factory.findings_mode

    def _project_findings_message(self, message: object) -> object:
        # A completed findings answer can exceed the generic scalar ceiling.
        # Validate the unchanged envelope with only that string projected out.
        match message:
            case {"method": "item/completed", "params": {"item": item} as params}:
                projected = self._project_findings_answer(item)
                if projected is not item:
                    return dict(message, params=dict(params, item=projected))
            case {"method": "turn/completed", "params": {"turn": {"items": list() as items} as turn} as params}:
                projected_items = [self._project_findings_answer(item) for item in items]
                if projected_items != items:
                    return dict(message, params=dict(params, turn=dict(turn, items=projected_items)))
        return message

    @staticmethod
    def _project_findings_answer(item: object) -> object:
        from cwo_core.worker_findings import MAX_REPORT_BYTES

        match item:
            case {"type": "agentMessage", "phase": "final_answer", "text": str() as report}:
                _require_pool_qualification(len(report.encode("utf-8")) <= MAX_REPORT_BYTES, "findings-report-byte-limit")
                if len(report) > 8192:
                    return dict(item, text="")
        return item

    def _protocol_lines(self):
        protocol = _registered_protocol()
        total = 0
        try:
            for line in self._bounded_protocol_lines():
                raw = line.encode("utf-8")
                total += len(raw)
                _require_pool_qualification(total <= 8_388_608, "protocol-byte-limit")
                message = protocol.decode_protocol_frame(raw)
                self._ingress = self._classify_ingress(message), sha256_bytes(raw)
                if type(self._ingress[0]) is protocol.Response:
                    with self._condition:
                        if self._observe_response(message, self._ingress[1]):
                            continue
                yield line
                if self.transport_failure is not None:
                    return
            _require_pool_qualification(self._retiring.is_set(), "process-ended-before-cleanup")
        except Exception as failure:
            self._fail_transport(failure, source="protocol-read")

    def _observe_response(self, message: Mapping[str, Any], digest: str) -> bool:
        request_id = message["id"]
        _require_pool_qualification(type(request_id) is int and 0 < request_id <= self._request_id
                 and request_id not in self._response_ids, "response-binding")
        self._response_ids.add(request_id)
        observed = dict(self._sent.values())
        _require_pool_qualification(request_id in {1, *observed}, "response-before-physical-write")
        if request_id == self._sent.get(_REQUEST_ADMISSION_SEAL, (None,))[0]:
            admission = self._original_admission
            _require_pool_qualification(admission is not None and request_id == admission.request_id,
                                        "original-admission-response-binding")
            admission.ingress.observe_ack(self._ingress[0])
            admission.acknowledged = True
            self._import_original_admission_receipts(admission)
            self._condition.notify_all()
            return True
        result = message.get("result")
        if request_id in observed and type(result) is dict:
            self._replies[request_id] = copy.deepcopy(result), digest
        if request_id == self._sent.get("turn/start", (None,))[0] and "error" not in message:
            turn = result.get("turn") if type(result) is dict else None
            _require_pool_qualification(type(turn) is dict and _registered_protocol().is_protocol_text(turn.get("id"))
                     and turn.get("status") == "inProgress" and turn.get("items") == [] and self._wire_turn is None,
                     "turn-acknowledgement")
            self._wire_turn = self.thread_id, turn["id"], request_id
            if self._original_admission_epoch is not None:
                self._bind_original_admission_root()
        return False

    def _receive_method(self, message):
        try:
            if "id" in message:
                self._receive_request(message)
            elif self._original_admission_epoch is not None and message["method"] == "turn/requestAdmission/terminalReceipts":
                _require_pool_qualification(self._original_admission is not None, "original-admission-receipt-before-root")
                self._original_admission.ingress.observe_notification(self._ingress[0])
            else:
                self._observe_notification(message)
                if message["method"] == "turn/completed" and (admission := self._original_admission) is not None:
                    admission.ingress.observe_notification(self._ingress[0])
                    self._import_original_admission_receipts(admission)
        except Exception as failure:
            self._fail_transport(failure, source="request-ingress")

    def _receive_request(self, message):
        key = _registered_protocol().request_id_key(message["id"])
        _require_pool_qualification(key not in self._request_ids and len(self._request_ids) < 64, "server-request-replay")
        self._request_ids.add(key)
        if message["method"] != "item/tool/call":
            self.requests.receive(message)
            return
        pending = self._take_writer(message)
        refusal = self._ordinary_refusal
        if refusal is not None and refusal.request is not pending:
            refusal = None
        name = "cwo-pool-findings-callback" if self._findings_mode else "cwo-pool-writer-callback"
        thread = threading.Thread(target=self._run_callback, args=(pending,),
                                  kwargs={"refusal": refusal}, daemon=True,
                                  name=name if refusal is None else "cwo-pool-writer-stop-refusal")
        if self._findings_mode:
            self._findings_threads.append(thread)
        thread.start()
        if refusal is None:
            self._callback_thread = thread
        else:
            self._ordinary_refusal_thread = thread

    def _take_writer(self, message):
        from .registered_tool_observations import FINITE_TOOL_NAMESPACE, parse_finite_tool_request
        request, params = parse_finite_tool_request(
            message, namespace=FINITE_TOOL_NAMESPACE, permitted_tools=findings.TOOLS if self._findings_mode else (WRITER_TOOL,),
            classify=self._classify_ingress)
        if not self._findings_mode:
            _require_pool_qualification(writer_arguments_match(params["arguments"], patch_mode=self.factory.patch_mode,
                                                               whole_file=self.factory.whole_file,
                                                               section_names=getattr(self.factory, "section_names", ())),
                                        "writer-policy")
        classified, digest = self._ingress
        _require_pool_qualification(request == classified, "callback-without-original-frame")
        identity = self._identity(params)
        pending = PoolWriterRequest(request.request_id, request.params_json, digest)
        with self.requests.lock:
            item = self._items.get(identity, {})
            _require_pool_qualification(self._pending is None and self._turn_is_open(identity[:2])
                                        and self._matches_writer_item(identity, item, params), "callback-without-original-item")
            if self._ordinary_stop is None:
                self._pending = pending
            else:
                cutoff = self._ordinary_stop_cutoff(identity[:2])
                _require_pool_qualification(time.monotonic() < cutoff, "ordinary-stop-writer-refusal-expired")
                self._bind_ordinary_writer_refusal(pending, cutoff)
            self.qualified_tool_evidence.admit(request, params, request_sha256=digest)
            return pending

    def _matches_writer_item(self, identity: tuple[str, str, str], item: Mapping[str, Any], params: Mapping[str, Any]) -> bool:
        return (identity == self._identity(params) and item.get("type") == "dynamicToolCall"
                and item.get("status") == "inProgress"
                and all(item.get(field) == params[field] for field in ("namespace", "tool", "arguments")))

    def _bind_ordinary_writer_refusal(self, pending: PoolWriterRequest, cutoff: float, *,
                                      original_pending: bool = False) -> _OrdinaryWriterRefusal:
        expected = pending if original_pending else None
        _require_pool_qualification(self._ordinary_refusal is None and not self._findings_mode and self._pending is expected,
                                    "ordinary-stop-writer-refusal-already-bound")
        self._ordinary_refusal = _OrdinaryWriterRefusal(pending, cutoff, original_pending)
        return self._ordinary_refusal

    def _record_retired_writer_refusal(self, pending: PoolWriterRequest,
                                       result: PoolWriterRefusal) -> _OrdinaryWriterRefusal | None:
        turn = self._identity(pending.params)[:2]
        with self.requests.lock:
            _require_pool_qualification(result.decision is not None and result.decision is self._ordinary_stop
                                        and result.request is pending and self._pending is pending,
                                        "ordinary-stop-retired-writer-binding")
            cutoff = self._ordinary_stop_cutoff(turn)
            if (not self.factory._ordinary_stop.accepts_refusal
                    or time.monotonic() >= cutoff or not self._turn_is_open(turn)):
                return None
            self._require_writer_only_retirement(pending)
            return self._bind_ordinary_writer_refusal(pending, cutoff, original_pending=True)

    def _require_writer_only_retirement(self, pending: PoolWriterRequest) -> None:
        worker = self.factory
        containment, limits = worker.containment, worker.limits
        writer, call = containment._writer, containment._call
        key = worker.child_id, pending.request_id
        provisional = (limits._provisional_withdrawal == (key, True) and not limits._tools_released
                       and writer is None and call is None
                       and (limits._tools.get(key) is False if limits._overlap_debits.get(key[0]) else key not in limits._tools))
        retired = (writer is not None and writer.factory is containment
                   and all((writer.gate_released is False, writer.contained is True, writer.termination_recorded is True))
                   and call is not None and call.authorize.pending is pending and limits._tools.get(key) is False)
        _require_pool_qualification(not worker._writer_done and worker._writer_authorization is None
                                    and key not in limits._writer_releases and (provisional or retired),
                                    "ordinary-stop-retired-writer-unverified")

    def _ordinary_stop_cutoff(self, turn: tuple[str, str]) -> float:
        controller = self.factory._ordinary_stop
        _require_pool_qualification(controller is not None and controller.wire is self,
                                    "ordinary-stop-writer-refusal-unavailable")
        decision = controller.decision
        _require_pool_qualification(decision is not None and self._ordinary_stop is decision
                                    and decision.binding.wire_epoch == self.connection_epoch_sha256
                                    and turn == decision.binding.turn,
                                    "ordinary-stop-writer-refusal-binding")
        return decision.cutoff

    @staticmethod
    def _identity(params):
        return params["threadId"], params["turnId"], params["callId"]

    def _turn_is_open(self, turn):
        return (self._wire_turn is not None and self._wire_turn[:2] == turn and not self._retiring.is_set()
                and not self.requests.refusal_only and self.qualified_tool_evidence._completion_turn_open(turn))

    def _require_pending(self, pending):
        self.require_callback_effects()
        identity = self._identity(pending.params)
        _require_pool_qualification(self._pending is pending and self._turn_is_open(identity[:2])
                 and identity not in self.requests.completed_items and self.process.poll() is None,
                 "callback-no-longer-pending")

    def require_callback_effects(self) -> None:
        _require_pool_qualification(self._ordinary_stop is None, "ordinary-stop-effects-closed")

    def _calibration_reply_revoked(self, pending):
        identity = self._identity(pending.params)
        wire = self._wire_turn
        call = self.qualified_tool_evidence.calls.get(identity)
        return (self.factory.parent.calibration_only and self._pending is pending
                and wire is not None and wire[:2] == identity[:2] == self.requests.cancelled_turn
                and call is not None and call.epoch == self.connection_epoch_sha256
                and call.request_key == _registered_protocol().request_id_key(pending.request_id)
                and not self.requests.closed and not self.requests.refusal_only and not self._retiring.is_set()
                and self.transport_failure is None and self.process.poll() is None)

    def _observe_notification(self, message):
        method, params = message["method"], message["params"]
        item = params.get("item", {})
        if self._findings_mode and method == "item/started":
            self._require_findings_item(item)
        if method == "item/completed":
            self._observe_completion(params, item)
        elif method == "turn/completed":
            self._observe_terminal(params)
        elif method == "thread/tokenUsage/updated":
            self.factory.observe_token_usage(params)
        self.requests.observe(message)

    def _observe_completion(self, params, item):
        if item.get("type") == "dynamicToolCall":
            with self.requests.lock:
                if not self._revoked_calibration_completion(params, item):
                    self.qualified_tool_evidence.complete(params, item)
            if self._findings_mode and not self.factory.parent.calibration_only:
                self._settle_findings_callback(params, item)
        elif item.get("type") == "agentMessage" and item.get("phase") == "final_answer":
            turn = params.get("threadId"), params.get("turnId")
            with self.requests.lock:
                _require_pool_qualification(self._turn_is_open(turn) and self.marker is None and type(item.get("text")) is str,
                         "final-marker-binding")
                self.marker = item["text"]

    def _require_findings_item(self, item: Mapping[str, Any]) -> None:
        from .registered_tool_observations import FINITE_TOOL_NAMESPACE

        kind = item.get("type")
        _require_pool_qualification(kind not in {"commandExecution", "fileChange", "mcpToolCall", "webSearch",
                                                 "collabAgentToolCall", "imageView", "imageGeneration", "sleep"},
                                    "unregistered-findings-tool")
        if kind == "dynamicToolCall":
            expected = item.get("namespace") == FINITE_TOOL_NAMESPACE and item.get("tool") in findings.TOOLS
            _require_pool_qualification(expected and item.get("status") == "inProgress",
                                        "unregistered-findings-callback")

    def _settle_findings_callback(self, params: Mapping[str, Any], item: Mapping[str, Any]) -> None:
        identity = params.get("threadId"), params.get("turnId"), item.get("id")
        with self.requests.lock:
            pending = self._pending
            _require_pool_qualification(pending is not None and identity == self._identity(pending.params),
                                        "findings-completion-custody")
            call = self.qualified_tool_evidence.calls[identity]
        if call.findings_charged:
            self.factory.ack_findings_tool(pending)
        with self.requests.lock:
            notification, digest = self._ingress
            _require_pool_qualification(type(notification) is _registered_protocol().Notification
                                        and notification.method == "item/completed"
                                        and json.loads(notification.frame_json)["params"] == params
                                        and call.reply_sha256 is not None, "findings-completion-frame-custody")
            call.completion_sha256 = digest
            self._pending = None

    def _findings_call(self, pending: PoolWriterRequest) -> QualifiedCall:
        return self.qualified_tool_evidence.calls[self._identity(pending.params)]

    def _require_findings_ack(self, pending: PoolWriterRequest) -> None:
        identity = self._identity(pending.params)
        _require_pool_qualification(self._findings_mode and self._pending is pending
                                    and self._findings_call(pending).findings_charged and self._turn_is_open(identity[:2])
                                    and self.qualified_tool_evidence.completion(identity) == "committed",
                                    "findings-ack-custody")

    @property
    def findings_command_count(self) -> int:
        return sum(call.findings_charged and call.tool == findings.EXEC_COMMAND
                   for call in self.qualified_tool_evidence.calls.values())

    @property
    def findings_tool_count(self) -> int:
        return sum(call.findings_charged for call in self.qualified_tool_evidence.calls.values())

    def findings_transcript(self) -> list[dict[str, str | int]]:
        """Project the screened full output of commands acknowledged in the original turn."""
        with self.requests.lock:
            self._require_complete_findings()
            return [call.findings_result.observation() for call in self.qualified_tool_evidence.calls.values()
                    if call.findings_result is not None]

    def findings_wire_proofs(self) -> list[dict[str, str | int]]:
        """Project the original frame proofs for commands and polls used as evidence."""
        with self.requests.lock:
            self._require_complete_findings()
            return [{"call_id": findings.canonical_call_id(identity[2]), "tool": call.tool,
                     "request_id": call.request_key[1], "request_sha256": call.request_sha256,
                     "reply_sha256": call.reply_sha256, "completion_sha256": call.completion_sha256}
                    for identity, call in self.qualified_tool_evidence.calls.items() if call.findings_refusal is None]

    def _require_complete_findings(self) -> None:
        _require_pool_qualification(self._findings_mode and self._wire_turn is not None
                                    and self.marker is not None and self._pending is None
                                    and self.transport_failure is None,
                                    "findings-transcript-unavailable")
        turn = self._wire_turn[:2]
        started = {identity for identity, item in self._items.items()
                   if identity[:2] == turn and item.get("type") == "dynamicToolCall"}
        evidence = self.qualified_tool_evidence
        proof_ids = {findings.canonical_call_id(identity[2]) for identity in evidence.calls}
        _require_pool_qualification(evidence.completed_turn == turn and started == evidence.calls.keys()
                                    and len(proof_ids) == len(started),
                                    "findings-transcript-incomplete")
        for call in evidence.calls.values():
            self._require_complete_findings_call(call)

    @staticmethod
    def _require_complete_findings_call(call: QualifiedCall) -> None:
        _require_pool_qualification(call.request_sha256 is not None and call.reply_sha256 is not None
                                    and call.completion_sha256 is not None and call.completed
                                    and call.reply_sent and not call.reply_failed and call.reply is not None,
                                    "findings-transcript-incomplete")
        if call.findings_refusal is not None:
            _require_pool_qualification(call.reply == (False, _FINDINGS_CALLBACK_REFUSAL),
                                        "findings-transcript-incomplete")
            _require_pool_qualification(call.findings_refusal in _FINDINGS_NON_EVIDENCE, call.findings_refusal)
            _require_pool_qualification(
                (call.findings_charged, call.findings_launched) == _FINDINGS_NON_EVIDENCE[call.findings_refusal]
                and call.findings_result is None, "findings-transcript-incomplete")
            return
        command = call.tool == findings.EXEC_COMMAND
        _require_pool_qualification(call.findings_charged and call.reply[0] and call.findings_launched == command
                                    and (call.findings_result is not None) == command,
                                    "findings-transcript-incomplete")
        if call.findings_result is not None:
            _require_pool_qualification(call.reply == (True, call.findings_result.reply().decode("utf-8")),
                                        "findings-transcript-incomplete")

    def _revoked_calibration_completion(self, params, item):
        identity = params.get("threadId"), params.get("turnId"), item.get("id")
        pending = self._pending
        if (self.terminal is not None or pending is None or identity != self._identity(pending.params)
                or not self._calibration_reply_revoked(pending)):
            return False
        call = self.qualified_tool_evidence.calls[identity]
        text = POOL_CALIBRATION_REFUSAL.decode("utf-8")
        _require_pool_qualification(call.reply_sent and not call.reply_failed and call.reply == (False, text)
                 and not call.completed and identity not in self.requests.completed_items
                 and item.get("status") == "failed" and item.get("success") is False
                 and item.get("contentItems") == [{"type": "inputText", "text": text}]
                 and all(item.get(key) == pending.params[key] for key in ("namespace", "tool", "arguments")),
                 "revoked-calibration-completion-drift")
        # An exact acknowledgment can race the local interrupt. It has no positive
        # completion authority once the turn was revoked.
        return True

    def _observe_terminal(self, params):
        turn = params.get("turn", {})
        with self.requests.lock:
            identity = params.get("threadId"), turn.get("id")
            _require_pool_qualification(self._wire_turn is not None and identity == self._wire_turn[:2] and self.terminal is None,
                     "terminal-binding")
            self.qualified_tool_evidence.observe_turn_terminal(params)
            self.terminal = turn.get("status")
            _require_pool_qualification(self.terminal in {"completed", "interrupted", "failed"}, "terminal-status")
            self.terminal_observed_at = time.monotonic()
            if self._ordinary_stop is not None:
                self.ordinary_stop_wire_counter = self.factory._latest_wire_tokens

    def _decision(self, method, params):
        return "decline"

    def _run_callback(self, pending, *, refusal: _OrdinaryWriterRefusal | None = None):
        try:
            if refusal is None:
                calibrating = self.factory.parent.calibration_only
                if self._findings_mode and not calibrating:
                    self._run_findings_callback(pending)
                    return
                result = self.factory.refuse_calibration_write() if calibrating else self.factory.write(pending)
                if type(result) is not PoolWriterRefusal:
                    self._commit_callback_reply(pending, result, success=not calibrating)
                    return
                refusal = self._record_retired_writer_refusal(pending, result)
            if refusal is not None:
                self._commit_callback_reply(pending, _ORDINARY_STOP_WRITER_REFUSAL, success=False, refusal=refusal)
        except Exception as failure:
            if (refusal is not None and self.factory.parent._protected_stop_started
                    and type(failure) in (NativePoolTransactionError, PoolQualificationAdapterError)
                    and str(failure) in ("pool-qualification-run-effects-closed", "pool-qualification-adapter-run-effects-closed")):
                return
            self._fail_transport(failure, source="findings-callback" if self._findings_mode else "writer-callback")

    def _run_findings_callback(self, pending: PoolWriterRequest) -> None:
        try:
            output = self._findings_callback_output(pending)
            success = True
        except (findings.FindingsCommandRefused, OutboundRefused, UnicodeError, TimeoutError) as failure:
            self._record_findings_refusal(pending, failure)
            output, success = _FINDINGS_CALLBACK_REFUSAL.encode("utf-8"), False
        self._commit_callback_reply(pending, output, success=success)

    def _record_findings_refusal(self, pending: PoolWriterRequest, failure: BaseException) -> None:
        with self.requests.lock:
            call = self._findings_call(pending)
            if call.findings_refusal is not None:
                return
            if not call.findings_charged:
                call.findings_refusal = "findings-command-admission-refused"
            elif isinstance(failure, findings.FindingsSettledOutputLimitRefused):
                call.findings_refusal = "settled-output-limit"
            elif isinstance(failure, findings.FindingsOutputLimitRefused):
                call.findings_refusal = "findings-command-output-limit"
            elif isinstance(failure, OutboundRefused):
                call.findings_refusal = "findings-command-output-screening"
            else:
                call.findings_refusal = "findings-command-result-refused"

    def _prepare_findings_callback(self, pending: PoolWriterRequest) -> findings.FindingsCommandResult | None:
        params = pending.params
        command = params["tool"] == findings.EXEC_COMMAND
        if command:
            self.factory.containment.findings_command(params["arguments"])
            call_id = findings.canonical_call_id(params["callId"])
        else:
            call_id = findings.poll_call_id(params["arguments"])
        with self.requests.lock:
            self._require_pending(pending)
            try:
                return self._findings_target(command, call_id)
            except findings.FindingsCommandBudgetRefused:
                if self.factory.containment.pinned_tool is None:
                    self._findings_call(pending).findings_refusal = "command-budget"
                raise

    def _findings_callback_output(self, pending: PoolWriterRequest) -> bytes:
        original = self._prepare_findings_callback(pending)
        self.factory.begin_findings_tool(pending)
        with self.requests.lock:
            self._require_pending(pending)
            call = self._findings_call(pending)
            call.findings_charged = True
            if original is not None:
                return original.reply()
        result = self.factory.containment.run_findings_command(pending)
        output = result.reply()
        response = self._callback_response(pending, output, True)
        if len(self._callback_reply_frame(response)) > _CALLBACK_REPLY_BYTES:
            raise findings.FindingsCommandRefused("Read-only command result exceeds the original reply frame.")
        with self.requests.lock:
            self._require_pending(pending)
            call.findings_result = result
        return output

    def _findings_target(self, command: bool, call_id: str) -> findings.FindingsCommandResult | None:
        calls = self.qualified_tool_evidence.calls.values()
        original = next((call.findings_result for call in calls
                         if call.findings_result is not None and call.findings_result.call_id == call_id), None)
        if command:
            if original is not None:
                raise findings.FindingsCommandRefused("Findings command identity refused.")
            if self.findings_command_count >= self._findings_cap:
                raise findings.FindingsCommandBudgetRefused("Findings command budget refused.")
            return None
        if original is None or any(call.findings_charged and call.tool == findings.WRITE_STDIN
                                   and json.loads(call.arguments)["call_id"] == call_id for call in calls):
            raise findings.FindingsCommandRefused("Findings poll is missing an original unpolled command.")
        return original

    def require_current_findings(self, pending: PoolWriterRequest) -> None:
        self.factory.require_effect()
        with self.requests.lock:
            self._require_current_findings_locked(pending)

    def _require_current_findings_locked(self, pending: PoolWriterRequest) -> QualifiedCall:
        self._require_pending(pending)
        call = self._findings_call(pending)
        _require_pool_qualification(self._findings_mode and not self.factory.parent.calibration_only
                                    and self.terminal is None and call.tool == findings.EXEC_COMMAND
                                    and call.findings_charged,
                                    "findings-command-launch-custody")
        return call

    def claim_findings_launch(self, pending: PoolWriterRequest) -> None:
        self.factory.require_effect()
        with self.requests.lock:
            call = self._require_current_findings_locked(pending)
            _require_pool_qualification(not call.findings_launched, "findings-command-launch-replay")
            call.findings_launched = True

    def release_findings_gate(self, pending: PoolWriterRequest, deadline: float,
                              open_gate: Callable[[], None]) -> None:
        """Release only while original wire custody and the signed debit are current."""
        limits = self.factory.limits
        with self.requests.lock, limits._condition, self._transport_failure_lock:
            call = self._require_current_findings_locked(pending)
            self.factory.require_effect()
            params = pending.params
            key = limits._findings_tool_key(self.factory.child_id, params["threadId"],
                                            params["turnId"], pending.request_id)
            _require_pool_qualification(call.findings_launched and time.monotonic() < deadline <= limits.deadline
                                        and limits._tools.get(key) is False,
                                        "findings-command-release-authority")
            open_gate()

    def _callback_reply_frame(self, response: Mapping[str, Any]) -> bytes:
        return (json.dumps(response, ensure_ascii=not self._findings_mode, separators=(",", ":")) + "\n").encode()

    @staticmethod
    def _callback_response(pending: PoolWriterRequest, output: bytes, success: bool) -> dict[str, Any]:
        return {"id": pending.request_id, "result": {
            "contentItems": [{"type": "inputText", "text": output.decode("utf-8")}], "success": success}}

    def _commit_callback_reply(self, pending, output, *, success, refusal: _OrdinaryWriterRefusal | None = None):
        response = self._callback_response(pending, output, success)
        frame = self._callback_reply_frame(response)
        _require_pool_qualification(len(frame) <= _CALLBACK_REPLY_BYTES, "callback-reply-byte-limit")
        request = {"id": pending.request_id, "params": pending.params}
        writer = self.process.stdin
        while ((refusal is None or self.factory._ordinary_stop.accepts_refusal and time.monotonic() < refusal.cutoff)
               and self.factory.remaining() > 0):
            self.factory.require_effect()
            with self._condition:
                if not getattr(self, "_wire_writing", False) and writer._lock.acquire(blocking=False):
                    try:
                        if self._try_reply(writer, frame, request, response, pending, refusal=refusal):
                            return
                    finally:
                        writer._lock.release()
                delay = min(.01, self.factory.remaining())
                if refusal is not None:
                    delay = min(delay, max(0, refusal.cutoff - time.monotonic()))
                self._condition.wait(delay)

    def _try_reply(self, writer, frame, request, response, pending, *, refusal: _OrdinaryWriterRefusal | None = None):
        with self.requests.lock:
            if refusal is None:
                # The exact writer-held calibration callback loses the right to reply when interrupted.
                if self._calibration_reply_revoked(pending):
                    return True
                self._require_pending(pending)
            elif not self._ordinary_refusal_current(refusal, pending, response):
                return True
            writer.flush()
            evidence = self.qualified_tool_evidence
            deadline = self.factory.limits.deadline if refusal is None else refusal.cutoff
            call = evidence.begin_reply(request, response, deadline)
            try:
                # Admit one refusal attempt without holding the stop fence across pipe I/O.
                with nullcontext() if refusal is None else self._transport_failure_lock:
                    if refusal is not None and (self._retiring.is_set() or not self.factory._ordinary_stop.accepts_refusal
                                                or self.transport_failure is not None or time.monotonic() >= deadline):
                        evidence.cancel_reply(call)
                        return True
                _require_pool_qualification(os.write(writer.descriptor, frame) == len(frame), "non-atomic-callback-reply")
            except (BlockingIOError, InterruptedError):
                evidence.cancel_reply(call)
                return False
            except BaseException:
                evidence.finish_reply(call, False)
                raise
            evidence.finish_reply(call, True)
            if self._findings_mode:
                call.reply_sha256 = sha256_bytes(frame)
            return True

    def _ordinary_refusal_current(self, refusal: _OrdinaryWriterRefusal, pending: PoolWriterRequest,
                                  response: Mapping[str, Any]) -> bool:
        identity = self._identity(pending.params)
        cutoff = self._ordinary_stop_cutoff(identity[:2])
        expected = pending if refusal.original_pending else None
        _require_pool_qualification(refusal is self._ordinary_refusal and refusal.request is pending
                                    and self._pending is expected and cutoff == refusal.cutoff
                                    and response == self._callback_response(pending, _ORDINARY_STOP_WRITER_REFUSAL, False),
                                    "ordinary-stop-writer-refusal-binding")
        if time.monotonic() >= cutoff or not self._turn_is_open(identity[:2]) or self.lifetime._ending:
            return False
        call = self.qualified_tool_evidence.calls.get(identity)
        _require_pool_qualification(call is not None and call.request_sha256 == pending.request_sha256
                                    and identity not in self.requests.completed_items and self.process.poll() is None,
                                    "ordinary-stop-writer-refusal-not-pending")
        return True

    def _fail_transport(self, failure, *, source="registered-reply"):
        with self._condition:
            self._publish_transport_failure(failure, source=source)
            self._condition.notify_all()

    def _publish_transport_failure(self, failure, *, source="registered-reply"):
        # The wire condition and reply registry can publish independently.
        with self._transport_failure_lock:
            if self.transport_failure is None:
                self.transport_failure = failure
                if not self._retiring.is_set():
                    self._transport_failure_observation = (source, type(failure), datetime.now(timezone.utc))
        self._reader_error = "pool-qualification-original-wire-failed"

    def take_transport_failure_observation(self):
        """Consume the diagnostic once, after the original containment attempted close."""
        with self._transport_failure_lock:
            observation = self._transport_failure_observation
            self._transport_failure_observation = None
        if observation is None:
            return None
        from .registered_tool_observations import FiniteToolError
        source, kind, observed_at = observation
        protocol_errors = (FiniteToolError, _registered_protocol().PreparationError)
        receipt = {"source": source if source in _TRANSPORT_FAILURE_SOURCES else "unknown",
                   "error_type": kind.__name__ if kind in protocol_errors else _TRANSPORT_FAILURE_TYPES.get(kind, "unknown"),
                   "observed_at": observed_at.isoformat(timespec="milliseconds")}
        if kind is PoolPatchRefused:
            receipt["reason"] = _PATCH_REFUSAL_REASONS.get(str(self.transport_failure), "invalid-patch")
        return receipt

    def close(self, cutoff=None):
        """Close the original containment and check every local reader has stopped."""
        from ..registered_pool_containment import measure_calibration_close_phase
        if cutoff is None:
            cutoff = time.monotonic() + 1
        with self._close_lock:
            self._closing = True
            with self._transport_failure_lock:
                self._retiring.set()
            _QUALIFICATION_RPC.pop(self, None)
            try:
                with measure_calibration_close_phase("protocol_close_us"):
                    self.requests.close()
            finally:
                try:
                    receipt = self.factory.containment.close()
                finally:
                    with measure_calibration_close_phase("protocol_close_us"):
                        closed = self._join_protocol_threads(cutoff)
            return {"all_contained": receipt.get("cleanup_confirmed") is True,
                    "resources_closed": closed, "errors": [] if closed else ["protocol-reader-still-running"]}

    def _join_protocol_threads(self, cutoff):
        for reader in self._reader_threads:
            if reader is not threading.current_thread() and reader.ident is not None:
                reader.join(max(0, cutoff - time.monotonic()))
        threads = list(self.requests.threads)
        if self._findings_mode:
            threads.extend(self._findings_threads)
        elif self._callback_thread is not None:
            threads.append(self._callback_thread)
        if self._ordinary_refusal_thread is not None:
            threads.append(self._ordinary_refusal_thread)
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(max(0, cutoff - time.monotonic()))
        return not any(thread.is_alive() for thread in (*self._reader_threads, *threads))


def _require_registered_n1(condition: object, message: str) -> None:
    from .. import registered_containment
    registered_containment._need(condition, message)


class _RegisteredServer(RegisteredAppServer):
    """Original process/RPC client behind the registered namespace boundary."""

    def __init__(self, factory):
        from .. import registered_finite_tool_calls as finite_calls, registered_n1 as n1
        from ..registered_finite_input import RegisteredFiniteInput
        from .registered_requests import CoherentServerRequests

        self.factory = factory
        self.lifetime = n1._Containment(factory)
        self.archived = False
        self._approval_ids, self._request_ids, self._items = set(), set(), {}
        self._profile_response = None
        self.thread_id = None
        self.transport_failure = None
        self._response_ids = set()
        self._command_reply_committed = None
        self._wire_turn = None
        self.requests = CoherentServerRequests(self)
        self.finite_input = RegisteredFiniteInput(factory, self)
        self.finite_tools = None
        self.qualified_tool_evidence = (finite_calls.QualifiedToolEvidence(self)
                                        if n1._registered_live_profile(factory.spec) else None)
        self._tool_queue = None
        self._tool_cleanup_lock = threading.Lock()
        self._tool_cleanup_scheduled = False
        self._worker_lock = threading.Lock()
        self._workers = []
        self._workers_closed = False
        if factory.spec.get('finite_tool_mode') in finite_calls.CAPTURE_MODES:
            self.finite_tools = finite_calls.RegisteredFiniteToolCalls(self)
            self._tool_queue = queue.Queue(maxsize=8)
        super().__init__(requested_model=factory.spec['model'], reasoning_effort=factory.spec['effort'],
                         operation_metadata=n1._qualification_operation_metadata(factory))
        self._register_qualification_rpc()
        self._register_production_rpc()

    def _register_qualification_rpc(self):
        from ..registered_n1 import RegisteredN1Factory
        from ..registered_n1_qualification import TIER

        factory = self.factory
        if type(self) is _RegisteredServer and type(factory) is RegisteredN1Factory and factory.qualification is not None:
            self._qualification_rpcs = set()
            _QUALIFICATION_RPC.register(self, (
                lambda: RegisteredN1Factory.require_qualification_rpc(factory),
                lambda method, request: _RegisteredServer._check_qualification_wire(self, method, request),
                TIER,
            ))

    def _register_production_rpc(self):
        from ..registered_n1 import RegisteredN1Factory
        from ..registered_n1_qualification import TIER

        factory = self.factory
        if type(self) is _RegisteredServer and type(factory) is RegisteredN1Factory and factory.production_live:
            self._qualification_rpcs = set()
            _PRODUCTION_RPC.register(self, (
                lambda: RegisteredN1Factory.require_production_rpc(factory, self),
                lambda method, request: _RegisteredServer._check_qualification_wire(self, method, request),
                TIER,
            ))

    def _check_qualification_wire(self, method, request):
        _require_registered_n1(type(request.get('id')) is int and method not in self._qualification_rpcs,
              "Only one registered live thread and turn may start.")
        params = request['params']
        if method == 'thread/start':
            _require_registered_n1(params == self.factory._thread_start_parameters(), "Registered live thread selectors differ.")
        else:
            self._check_qualification_turn(request, params)
        self._qualification_rpcs.add(method)

    def _check_qualification_turn(self, request, params):
        from ..registered_n1_qualification import TIER

        record = self._turn_dispatch_records.get(self.thread_id, {})
        pins = {'threadId': self.thread_id, 'model': self.factory.spec['model'],
                'effort': self.factory.spec['effort'], 'serviceTier': TIER,
                'input': [{'type': 'text', 'text': self.factory.model_task_bytes().decode(), 'text_elements': []}]}
        _require_registered_n1(self._qualification_rpcs == {'thread/start'}
              and record.get('wire_request_sha256') == domain_sha256(request, domain='app-server-single-wire-request')
              and set(params) == set(pins) | {'clientUserMessageId', 'responsesapiClientMetadata'}
              and all(params.get(key) == value for key, value in pins.items()),
              "Registered live turn differs from the model, effort, tier or original task.")

    def _default_executable(self):
        return self.factory.spec['executable']

    def _requested_home(self):
        return self.factory.appserver_home()

    def _initialize_protocol(self, home, binding):
        super()._initialize_protocol(home, binding)
        # The wire readback verifies the child path. The controller uses the
        # original operation's physical spool for its own observations.
        self.codex_home = self.factory.home

    def _guard_thread_observation(self, thread_id, thread):
        super()._guard_thread_observation(thread_id, thread)
        self._observe_managed_rollout(thread)

    def _observe_managed_rollout(self, thread):
        if self.factory._managed_login is not None:
            self.factory._managed_login.observe_rollout(self.factory.home, thread)

    def _confirm_managed_archive(self, thread_id):
        if self.factory._managed_login is not None:
            self.factory._managed_login.confirm_archived(self.factory.home, thread_id)

    def _protocol_lines(self):
        protocol = _registered_protocol()
        try:
            for line in self._bounded_lines():
                message = protocol.decode_protocol_frame(line.encode('utf-8'))
                classified = protocol.classify_message(message)
                if type(classified) is protocol.Response:
                    self._observe_response(message)
                elif type(classified) is protocol.Notification:
                    self._check_finite_notification(message)
                    self.requests.observe(message)
                yield line
                if self.transport_failure is not None:
                    return
        except BaseException as failure:
            self._fail_transport(failure)

    def _check_finite_notification(self, message):
        if self.finite_tools is None:
            return
        method = message.get('method')
        params = message.get('params', {})
        item = params.get('item', {})
        if self.qualified_tool_evidence is not None:
            self._observe_qualified_tool_item(method, params, item)
            return
        if method == 'item/started':
            _require_registered_n1(item.get('type') not in {'commandExecution', 'fileChange'},
                  "Selected finite tools refuse uncontrolled builtin execution or writes.")
        if method == 'item/completed' and item.get('id') == self.finite_tools.command_call_id:
            identity = params.get('threadId'), params.get('turnId'), item.get('id')
            with self.requests.lock:
                _require_registered_n1(item.get('status') == 'completed'
                      and (self._command_reply_committed == identity
                           or self.finite_input.lifecycle.command_reply_dispatched(identity)),
                      "The original finite command completion must follow its dispatched reply.")

    def _observe_qualified_tool_item(self, method, params, item):
        from .registered_tool_observations import FINITE_TOOL_NAMESPACE

        if method == 'turn/completed':
            with self.requests.lock:
                self.qualified_tool_evidence.observe_turn_terminal(params)
            return
        if method == 'item/started':
            _require_registered_n1(item.get('type') not in {'commandExecution', 'fileChange'},
                  'Selected finite tools refuse uncontrolled builtin execution or writes.')
            if item.get('type') == 'dynamicToolCall':
                _require_registered_n1(item.get('namespace') == FINITE_TOOL_NAMESPACE
                      and item.get('tool') in ('finite_command', 'finite_poll')
                      and item.get('status') == 'inProgress'
                      and item.get('contentItems') is None and item.get('success') is None,
                      'Qualification requires an original direct finite tool item.')
        if method == 'item/completed':
            with self.requests.lock:
                identity = params.get('threadId'), params.get('turnId'), item.get('id')
                started = self._items.get(identity, {})
                if started.get('type') == 'dynamicToolCall' or item.get('type') == 'dynamicToolCall':
                    _require_registered_n1(item.get('type') == 'dynamicToolCall', 'Qualification completion must be typed.')
                    self.qualified_tool_evidence.complete(params, item)

    def _sync_finite_progress_locked(self):
        """Reconcile selected original facts under requests -> reducer.

        Called by every server request mutation route while the common request lock is
        held, including the registry's own refusal and close paths.
        """
        if self.finite_tools is None:
            return
        if self.qualified_tool_evidence is not None:
            self.qualified_tool_evidence.settlement.notify_all()
        lifecycle = self.finite_input.lifecycle
        with lifecycle.condition:
            if self.transport_failure is not None:
                lifecycle.finish('fault')
                return
            if self.requests.closed:
                lifecycle.finish('closed')
                return
            if self._wire_turn is not None:
                turn = self._wire_turn[:2]
                if (turn in self.requests.terminals
                        or turn in self.requests.trusted_terminals
                        or turn == self.requests.cancelled_turn):
                    lifecycle.finish('terminal', turn=turn)
                    return
                if self._sync_command_completion_locked(lifecycle, turn):
                    return
                if self._completed_unreplied_item_locked(lifecycle, turn):
                    lifecycle.finish('refused')
                    return
            if self.requests.refusal_only:
                lifecycle.finish('refused')

    def _sync_command_completion_locked(self, lifecycle, turn):
        command = self.finite_tools.command_call_id
        if command is None or (*turn, command) not in self.requests.completed_items:
            return False
        evidence = self.qualified_tool_evidence
        if evidence is not None and evidence.completion((*turn, command)) != 'committed':
            return False
        if lifecycle.phase == 'command-replied':
            lifecycle.complete(turn, command)
        elif lifecycle.phase == 'command-effect' and lifecycle.command_reply_dispatched(
                (*turn, command)):
            # Actual item intake may precede publication of a full physical
            # reply. A failed writer still faults; no completion is invented.
            return False
        elif lifecycle.phase in {'await-command', 'command-queued',
                'command-deciding', 'command-intent', 'pending-birth',
                'gate-closed', 'command-effect'}:
            lifecycle.finish('refused')
            return True
        return False

    def _completed_unreplied_item_locked(self, lifecycle, turn):
        command = self.finite_tools.command_call_id
        evidence = self.qualified_tool_evidence
        if evidence is not None:
            return any((*turn, entry[1]) in self.requests.completed_items
                       and evidence.completion((*turn, entry[1])) != 'pending'
                       for entry in lifecycle.pending.values())
        return any((*turn, entry[1]) in self.requests.completed_items
                   and not (entry[1] == command and lifecycle.phase == 'command-effect'
                            and lifecycle.command_reply_dispatched((*turn, command)))
                   for entry in lifecycle.pending.values())

    def await_finite_progress(self, *, host_deadline=None):
        """Wait for a bounded edge, then adjudicate expiry against the request registry."""
        if self.finite_tools is None:
            return
        lifecycle = self.finite_input.lifecycle
        while lifecycle.wait(host_deadline):
            with self.requests.lock:
                self._sync_finite_progress_locked()
                with lifecycle.condition:
                    deadline = lifecycle.progress_deadline()
                    expired = deadline is not None and deadline <= lifecycle.clock()
            if expired:
                raise AppServerError('registered-finite-progress-deadline')
        self._require_healthy()

    def _bounded_lines(self):
        total = 0
        for _index in range(512):
            line = self.process.stdout.readline(65537)
            if not line:
                _require_registered_n1(self.lifetime._ending, "The registered protocol ended before controlled termination.")
                return
            total += len(line.encode('utf-8'))
            _require_registered_n1(line.endswith('\n') and len(line.encode('utf-8')) <= 65536 and total <= 8388608,
                  "Transport frame/queue bound exceeded.")
            yield line
        raise OfflineHostError('Transport frame/queue bound exceeded.')

    def _drain_stderr(self):
        total = 0
        try:
            while True:
                chunk = self.process.stderr.buffer.read(4096)
                if not chunk:
                    return
                total += len(chunk)
                _require_registered_n1(total <= 65536, "The registered diagnostic byte budget was exceeded.")
                self._stderr_line_count += chunk.count(b'\n')
        except BaseException as failure:
            self._fail_transport(failure)
            with self._condition:
                self._condition.notify_all()

    def _read_stdout(self):
        try:
            super()._read_stdout()
        except BaseException as failure:
            self._fail_transport(failure)
        finally:
            if not self.lifetime._ending and self.transport_failure is None:
                self._fail_transport(AppServerError('registered-reader-ended-before-termination'))
            else:
                self.requests.close()
                if self.finite_tools is None:
                    self.finite_input.close(self.transport_failure)
                else:
                    self._schedule_tool_cleanup(self.transport_failure)

    def _latch_transport_failure(self, failure):
        with self.requests.lock:
            self._publish_transport_failure(failure)
            self._sync_finite_progress_locked()

    def _publish_transport_failure(self, failure):
        # A committed writer may already be paused outside the request lock.
        self.requests._abort_inflight_reply(failure)
        self.finite_input.lifecycle.authority_revoke('fault')
        if self.transport_failure is None:
            self.transport_failure = failure
            self.request_failure = failure
        self.finite_input.lifecycle.original_transport_event('fault')
        self._reader_error = 'registered-transport-fault'

    def _fail_transport(self, failure):
        # Publish the fault under the request fence, then release it before
        # close and containment. A delayed close must not stall revocation or
        # the decision monitor's bounded reply.
        with self.requests.lock:
            self._publish_transport_failure(failure)
            self._sync_finite_progress_locked()
            primary = self.transport_failure
        self.requests.wake.set()
        self.requests.close()
        if self.finite_tools is None:
            self.finite_input.close(primary)
        else:
            self._schedule_tool_cleanup(primary)
        condition = getattr(self, '_condition', None)
        if condition is not None:
            with condition:
                condition.notify_all()

    def _schedule_tool_cleanup(self, failure):
        self.finite_input.revoke()
        with self._tool_cleanup_lock:
            if self._tool_cleanup_scheduled:
                return
            self._tool_cleanup_scheduled = True
        def cleanup():
            try:
                self.finite_input.close(failure)
            except BaseException as secondary:
                self._latch_transport_failure(secondary)
        self._start_worker(cleanup, 'cwo-registered-tool-cleanup', cleanup=True)

    def _start_worker(self, target, name, *, cleanup=False):
        worker = threading.Thread(target=target, name=name, daemon=True)
        started = threading.Event()
        with self._worker_lock:
            _require_registered_n1(cleanup or not self._workers_closed, 'Registered worker startup after close is refused.')
            self._workers.append((worker, started))
        try:
            worker.start()
        finally:
            started.set()

    def _begin_worker_shutdown(self):
        _QUALIFICATION_RPC.pop(self, None)
        _PRODUCTION_RPC.pop(self, None)
        with self._worker_lock:
            self._workers_closed = True

    def _worker_snapshot(self):
        with self._worker_lock:
            workers = list(self._workers)
        with self.requests.lock:
            workers.extend((worker, None) for worker in self.requests.threads)
        workers.extend((worker, None) for worker in self._reader_threads)
        return workers

    def _require_healthy(self):
        if self.transport_failure is not None:
            raise AppServerError('registered-transport-failed') from self.transport_failure
        transport_observation = self.lifetime.observation_snapshot()
        if transport_observation[2] or transport_observation[3]:
            raise AppServerError('registered-transport-cleanup-unresolved')
        if self.finite_tools is not None:
            gate = self.finite_input
            phase = gate.cleanup_phase()
            if phase == 'unknown' or (phase == 'cleanup-pending' and gate.state == 'revoked'):
                raise AppServerError('registered-tool-cleanup-unresolved')

    def request(self, *args, **kwargs):
        self._require_healthy()
        result = super().request(*args, **kwargs)
        self._require_healthy()
        return result

    def _observe_response(self, message):
        identity = message['id']
        _require_registered_n1(type(identity) is int and 0 < identity <= self._request_id and identity not in self._response_ids,
              "An unsolicited or repeated response identity was observed.")
        self._response_ids.add(identity)
        self.requests.observe_response(message)
        record = self._turn_dispatch_records.get(getattr(self, 'thread_id', None))
        if record is None or record['request_id'] != identity or 'error' in message:
            return
        result = message.get('result')
        turn = result.get('turn') if type(result) is dict else None
        turn_id = turn.get('id') if type(turn) is dict else None
        _require_registered_n1(record['status'] == 'dispatching' and record['connection_epoch_sha256'] == self.connection_epoch_sha256
              and type(turn_id) is str and 0 < len(turn_id) <= 256 and self._wire_turn is None,
              "The actual turn response is not bound to the original pending dispatch.")
        _require_registered_n1(turn.get('status') not in {'completed', 'failed', 'interrupted'},
              "The actual dispatched turn response is already terminal.")
        with self.requests.lock:
            self.requests.observe_turn_response(record['thread_id'], turn)
            self._wire_turn = (record['thread_id'], turn_id, identity)
            if self.finite_tools is not None:
                self.finite_input.lifecycle.select(
                    self.connection_epoch_sha256, self._wire_turn[:2], time.monotonic() + 15)

    def _launch_process(self, command, environment):
        _require_registered_n1(command == [self.factory.spec['executable'], 'app-server', '--stdio'], "Unexpected transport command.")
        process = self.lifetime.launch(command, self.factory.home)
        process.stdin = DeadlineProtocolInput(process.stdin, self._fail_transport)
        # AppServer checks the initialize readback against this requested home.
        return process

    def _receive_method(self, message):
        try:
            self._route_method(message)
        except Exception as failure:
            self._fail_transport(failure)

    def _route_method(self, message):
        if 'id' in message:
            self._reply(message)
            return
        super()._receive_method(message)

    def _reply(self, message):
        key = _registered_protocol().request_id_key(message['id'])
        _require_registered_n1(key not in self._request_ids and len(self._request_ids) < 64,
              "A repeated or unbounded inbound server request ID is refused across methods.")
        self._request_ids.add(key)
        if self.finite_tools is not None and message.get('method') == 'item/tool/call':
            from ..registered_finite_tool_calls import request_window_seconds

            try:
                params = message.get('params', {})
                tool = params.get('tool')
                deadline = time.monotonic() + request_window_seconds(self.factory.production_live, tool)
                with self.finite_input.lifecycle.condition:
                    self._tool_queue.put_nowait((copy.deepcopy(message), deadline))
                    self.finite_input.lifecycle.queue(
                        key, tool, (params.get('threadId'), params.get('turnId')),
                        params.get('callId'), deadline)
            except queue.Full as failure:
                raise AppServerError('registered-tool-queue-bound') from failure
            return
        self.requests.receive(message)

    def _decision(self, method, params):
        self.factory.require_effect()
        if self.finite_tools is not None:
            return 'decline'
        approval = params.get('approvalId')
        if approval is not None:
            _require_registered_n1(approval not in self._approval_ids, "Repeated approval identity is refused.")
            self._approval_ids.add(approval)
        if method != _registered_protocol().COMMAND:
            return 'decline'
        blocked = ('additionalPermissions', 'environmentId', 'networkApprovalContext',
                   'proposedExecpolicyAmendment', 'proposedNetworkPolicyAmendments')
        if any(params.get(key) is not None for key in blocked):
            return 'decline'
        correlation = params.get('threadId'), params.get('turnId'), params.get('itemId')
        item = self._items.get(correlation)
        if item is None or self._wire_turn is None or correlation[:2] != self._wire_turn[:2]:
            return 'decline'
        if not self._command_item_matches(item, params):
            return 'decline'
        if type(params.get('startedAtMs')) is not int or not approval:
            return 'decline'
        return 'accept' if params.get('availableDecisions') == ['accept', 'decline'] else 'decline'

    def _command_item_matches(self, item, params):
        expected = {'kind': 'command', 'cwd': str(self.factory.host.worker), 'command': self.factory.spec['command']}
        return (all(params.get(key) == value for key, value in expected.items())
                and item.get('type') == 'commandExecution' and item.get('status') == 'inProgress'
                and item.get('command') == expected['command'] and item.get('cwd') == expected['cwd'])

    def start_registered_thread(self):
        from .. import registered_n1 as n1

        self.factory.require_effect()
        params = self.factory._thread_start_parameters()
        response, _latency = self.request('thread/start', params, timeout=10)
        n1._check_response(self.factory, params, response)
        self._observe_managed_rollout(response['thread'])
        self.thread_id = response['thread']['id']
        if self.factory.qualification is None:
            self.factory.record_dispatch(self.thread_id)
        else:
            self.factory._record_qualification_dispatch(self.thread_id, response)
        self.started_threads[self.thread_id] = None
        self._known_thread_turn_ids[self.thread_id] = set()
        self._profile_response = copy.deepcopy(response)
        self._effective_thread_start_evidence = {self.thread_id: {'request': params, 'response': copy.deepcopy(response)}}
        if self.finite_tools is not None:
            self.finite_tools.register(params, response)
            self._start_worker(self._tool_loop, 'cwo-registered-tools')
        return response

    def _tool_loop(self):
        while self.transport_failure is None and not self.requests.closed:
            try:
                message, deadline = self._tool_queue.get(timeout=.05)
            except queue.Empty:
                continue
            try:
                response = self.finite_tools.receive(message, deadline=deadline)
                self._commit_tool_reply(message, response, deadline)
            except BaseException as failure:
                try:
                    self._commit_tool_reply(message, {'id': message['id'], 'error': {
                        'code': -32602, 'message': 'Registered finite tool refused.'}}, deadline, refusal=True)
                except BaseException as secondary:
                    invocation_ledger.add_failure_note(failure, 'Tool reply failed: ' + type(secondary).__name__)
                self._fail_transport(failure)
                return

    def _capture_before_reply(self, refusal):
        if not refusal:
            self.finite_tools._require_capture_current()

    def _mark_command_reply(self, message, response, item):
        success = response.get('result', {}).get('success') is True
        tool = message.get('params', {}).get('tool')
        if success and tool == 'finite_command':
            self._command_reply_committed = item
        return self.finite_input.lifecycle.reply(
            _registered_protocol().request_id_key(message['id']), tool,
            message.get('params', {}).get('callId'), success)

    def _tool_reply_frame(self, message, response, deadline):
        if response.get('result', {}).get('success') is True:
            self.finite_tools.refresh_terminal_reply(message, response, deadline)
        frame = (json.dumps(response, separators=(',', ':')) + '\n').encode()
        _require_registered_n1(len(frame) <= 4096, "The finite tool reply exceeds the atomic pipe bound.")
        return frame

    def _commit_tool_reply(self, message, response, deadline, *, refusal=False):
        writer = self.process.stdin
        while time.monotonic() < deadline:
            frame = self._tool_reply_frame(message, response, deadline)
            observed = self.finite_input.issue_reply_observation(
                self.finite_tools, message, response, deadline, frame, refusal)
            if observed is None:
                continue
            if not writer._lock.acquire(timeout=.01):
                continue
            try:
                self._capture_before_reply(refusal)
                if self.finite_input.commit_reply_observation(
                        observed, self.finite_tools, message, response, deadline,
                        frame, writer, refusal):
                    return
            finally:
                writer._lock.release()
        raise TimeoutError('registered-finite-tool-reply-deadline')

    def interrupt_turn(self, thread_id, turn_id, *, timeout=15):
        if self.finite_tools is None:
            self.requests.cancel_turn(thread_id, turn_id)
        else:
            with self.finite_tools.lock:
                self.requests.cancel_turn(thread_id, turn_id)
        if self.finite_tools is None:
            self.finite_input.close()
        else:
            self.finite_tools.close()
        return super().interrupt_turn(thread_id, turn_id, timeout=timeout)

    def archive_thread(self, thread_id):
        self._begin_worker_shutdown()
        if self.finite_tools is None:
            if self._wire_turn is not None:
                self.requests.cancel_turn(*self._wire_turn[:2])
        else:
            with self.finite_tools.lock:
                if self._wire_turn is not None:
                    self.requests.cancel_turn(*self._wire_turn[:2])
                else:
                    self.requests.close()
        if self.finite_tools is None:
            self.finite_input.close()
        else:
            self.finite_tools.close()
        latency = super().archive_thread(thread_id)
        self._confirm_managed_archive(thread_id)
        self.requests.close()
        self.lifetime.settle_termination()
        self._join_readers()
        self._require_healthy()
        self.archived = True
        return latency

    def _join_readers(self, timeout=1):
        _require_registered_n1(type(timeout) in (int, float) and 0 <= timeout <= 12,
              'A bounded worker-drain timeout is required.')
        self._begin_worker_shutdown()
        deadline = time.monotonic() + timeout
        current = threading.current_thread()
        while True:
            for worker, started in self._worker_snapshot():
                self._join_worker(worker, started, current, deadline)
            pending, unchanged = self._pending_workers()
            if not pending and unchanged:
                return
            _require_registered_n1(time.monotonic() < deadline and current not in pending,
                  'Registered transport workers did not stop.')

    def _pending_workers(self):
        with self._worker_lock:
            registered = len(self._workers)
        pending = [worker for worker, started in self._worker_snapshot()
                   if self._worker_pending(worker, started)]
        # A creator may register cleanup after the snapshot and exit before
        # is_alive is read. Its dead status alone cannot retire that new owner.
        with self._worker_lock:
            unchanged = registered == len(self._workers)
        return pending, unchanged

    @staticmethod
    def _join_worker(worker, started, current, deadline):
        if worker is current:
            return
        if started is not None and not started.wait(max(0, deadline - time.monotonic())):
            return
        if worker.ident is not None:
            worker.join(max(0, deadline - time.monotonic()))

    @staticmethod
    def _worker_pending(worker, started):
        return worker.is_alive() or (started is not None and not started.is_set())

    def close(self):
        self._begin_worker_shutdown()
        primary = None
        try:
            self._close_transport()
        except BaseException as failure:
            primary = failure
            raise
        finally:
            try:
                self._join_readers()
            except BaseException as failure:
                target = failure if primary is None else primary
                self._record_worker_shutdown_failure(target, failure)
                if primary is None:
                    raise
                invocation_ledger.add_failure_note(primary, 'Transport workers remain unresolved: '
                                                       + type(failure).__name__)
        if self.process is not None:
            for name in ('stdin', 'stdout', 'stderr'):
                getattr(self.process, name).close()
        self._require_healthy()
        return {'all_contained': True, 'resources_closed': True, 'errors': []}

    def _record_worker_shutdown_failure(self, target, failure):
        previous = target.__dict__.get('app_server_cleanup')
        report = (previous.copy() if type(previous) is dict else
                  {'all_contained': self.lifetime.contained, 'errors': []})
        report['resources_closed'] = False
        report['errors'] = [*report.get('errors', []), type(failure).__name__]
        target.app_server_cleanup = report

    def _close_transport(self):
        if self.finite_tools is None:
            self.requests.close()
        else:
            with self.finite_tools.lock:
                self.requests.close()
        if self.finite_tools is None or self.transport_failure is not None:
            self.finite_input.close(self.transport_failure)
        else:
            self.finite_tools.close()
        # Never use AppServer's PID-based Popen signals or a second reap.
        try:
            if self.lifetime.receipt is not None or self.lifetime._ending:
                self.lifetime.settle_termination()
            _require_registered_n1(self.lifetime.contained and self.lifetime.termination_recorded,
                  "The registered transport containment or record remains unresolved.")
        except BaseException as failure:
            failure.app_server_cleanup = {'all_contained': self.lifetime.contained,
                'resources_closed': False, 'errors': [type(failure).__name__]}
            raise
