"""Project the protected ordinary cohort into the original contained runtime."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING
from uuid import NAMESPACE_URL, uuid4, uuid5

from cwo_core import native_live_availability as availability
from cwo_core import native_pool_qualification_stage as stage
from cwo_core.invocation_ledger import MAX_UNITS
from cwo_core.native_pool_admission import BeadsClaimAdapter, PoolAdmissionReservation, canonical_admission_sha256
from cwo_core.native_pool_config import ADMITTED_RENDER_REQUEST_SCHEMA, RENDER_REQUEST_TYPE
from cwo_core.native_pool_contracts import (
    POOL_POLL_INTERVAL_MS,
    canonical_sha256,
    default_completion_evidence_policy,
)
from cwo_core.native_pool_preflight import (
    ADMITTED_PREFLIGHT_REQUEST_SCHEMA,
    default_callback_certification,
    effective_child_packet_sha256,
)
from cwo_core.native_pool_qualification_patch import read_pool_patch_file, require_patch_preimage
from cwo_core.native_pool_qualification_tasks import (
    CALIBRATION_POOL_MODE as _CALIBRATION_MODE,
    ordinary_pool_spools as _spools,
    ordinary_pool_tasks as ordinary_pool_tasks,
    require_ordinary_pool_condition as _require,
)
from cwo_core.native_pool_transaction import (
    PLAN_SCHEMA,
    PLAN_TYPE,
    PLAN_VERSION,
    TRANSACTION_CALL_GRAPH_SHA256,
    AdmittedPoolLaunch,
    NativePoolTransactionError,
    TransactionJournal,
    build_readiness_record,
    execution_authoritative_bead_sha256,
    seal_transaction_plan,
)
from cwo_core.native_pool_workspace import PoolWorkspaceError, capture_workspace_snapshot
from cwo_core.native_stop_scope import build_stop_metadata, policy_scope_authority
from cwo_core.native_tool_isolation import (
    ContainedPoolChildBinding,
    scan_prompt_against_policy,
    contained_findings_tool_policy,
    contained_findings_tool_surface,
    contained_pool_tool_policy,
    contained_pool_tool_surface,
)
from cwo_core.outbound_screen import OutboundRefused
from cwo_core.worker_findings import FindingsReportError, verify_findings_receipt
from cwo_core.worker_patch import WHOLE_FILE_OUTPUT
from cwo_core.worker_sections import MAX_SECTION_FILE_BYTES
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision import registered_pool_approval as approval
from cwo_core.supervision.model_selection import capture_worker_selection
from cwo_core.supervision.registered_pool_approval import (
    calibration_limits as calibration_limits, ordinary_budget_id as ordinary_budget_id,
    ordinary_calibration_operation as ordinary_calibration_operation,
    require_ordinary_custody as require_ordinary_custody, require_ordinary_runtime_source as require_ordinary_runtime_source,
)
from cwo_core.supervision.registered_pool_rollout import worker_token_summary
from cwo_core.supervision.transport.app_server import prepare_native_request_frame as _prepare_native_frame
from cwo_core.workspace_capture import pin_private_directory, read_at
from registered_pool_configuration import PoolContainmentError, thread_start_selectors
from registered_pool_qualification import (
    CALLBACK_OPPORTUNITY_FIELD as _OPPORTUNITY_FIELD,
    ORDINARY_POOL_MODE as _ORDINARY_MODE,
    ORDINARY_POOL_SCOPE as _ORDINARY_SCOPE,
    build_pool_qualification_runtime,
    original_calibration_parent,
    require_original_pool_admission as _check_admission,
    retain_transport_failures,
)
from registered_pool_qualification_calibration import measure_original_controls
from registered_pool_qualification_capability import (
    ConnectedPoolCallbackCapability,
    begin_ordinary_connected_callback_calibration,
)

if TYPE_CHECKING:
    from registered_contained_pool_host import OrdinaryPoolChild

_STARTUP_BOUNDS = {
    "pre_allocation_ms": 4_000,
    "per_allocation_ms": 15_000,
    "runtime_binding_ms": 5_000,
    "admission_ms": 5_000,
    "dispatch_and_first_observation_ms": 10_000,
    "safety_margin_ms": 5_000,
}
_BINDING_FIELDS = (
    "bead_id", "work_unit_id", "candidate_sha256", "work_estimate_sha256",
    "worker_commitment_sha256", "lease_scope_sha256", "worktree_identity_sha256",
    "requested_model", "admitted_child_sha256",
)
_BUDGET_PREFIX = approval._BUDGET_PREFIX
_PATCH_DIGEST_FIELDS = ("patch_preimage_sha256", "request_sha256", "diff_sha256", "content_sha256")


def _packet_scope(child: OrdinaryPoolChild, estimate: dict) -> dict:
    findings = child.findings_report
    isolation = "read-only-shared" if findings else "mutable-isolated"
    return {"isolation_class": isolation, "completion_evidence_policy": default_completion_evidence_policy(isolation),
            "tool_policy": contained_findings_tool_policy() if findings else contained_pool_tool_policy(),
            "tool_surface": contained_findings_tool_surface() if findings else contained_pool_tool_surface(),
            "hard_budget": approval.ordinary_assignment_budget(estimate, command_count_cap=child.command_count_cap),
            "declared_write_paths": child.write_paths, "integration_target_paths": child.write_paths}


def build_registered_contained_pool_packet(child_id, child, work_estimate, selection: tuple[str, str, str]):
    """Bind the original ordinary task and effect scope before claiming the cohort."""
    prospective = f"{child_id}-prospective"
    scope = _packet_scope(child, work_estimate)
    prompt_preflight = scan_prompt_against_policy(child.prompt, scope["tool_policy"])
    _require(prompt_preflight["accepted"], "ordinary-prompt-refused")
    _screen_worker_start(child.worktree, selection, patch_mode=child.patch_preimage_sha256 is not None or getattr(child, 'new_output', False),
                         whole_file=child.output_mode == WHOLE_FILE_OUTPUT, findings_mode=child.findings_report,
                         section_names=getattr(child, 'section_names', ()))
    packet = {
        "child_id": child_id, "packet_id": str(uuid4()), "lease_id": str(uuid4()),
        "attempt_nonce": str(uuid4()), "session_id": prospective, "agent_id": prospective,
        "worktree": str(child.worktree), "prompt": child.prompt, "prompt_preflight": prompt_preflight,
        **scope,
    }
    return {**packet, "packet_sha256": effective_child_packet_sha256(packet)}


def _screen_worker_start(worktree, selection: tuple[str, str, str], *, patch_mode: bool = False, whole_file: bool = False,
                         findings_mode: bool = False, section_names: tuple[str, ...] = ()):
    try:
        params = thread_start_selectors(worktree, selection, patch_mode=patch_mode, whole_file=whole_file,
                                        findings_mode=findings_mode, section_names=section_names)
        _prepare_native_frame({"id": 1, "method": "thread/start", "params": params}, "thread/start")
    except OutboundRefused as error:
        raise NativePoolTransactionError("registered-contained-pool-worker-start-screening-refused") from error


def _iso(when):
    return datetime.fromtimestamp(when, timezone.utc).isoformat()


def _private_json(records, name, payload):
    raw = json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")
    with PrivateDirectory.open(records) as directory:
        path = directory.write(name, raw)
    return str(path), sha256(raw).hexdigest()


def _original_packets(approved, admission, packets):
    receipt = admission.receipt
    bindings = receipt["child_bindings"]
    _require(tuple(row["child_id"] for row in packets) == tuple(row["child_id"] for row in bindings),
             "ordinary-packet-order-drift")
    claims = {row["bead_id"]: row["claim_sha256"] for row in receipt["claims"]}
    return tuple(_original_packet(approved, packet, binding, claims) for packet, binding in zip(packets, bindings, strict=True))


def _original_packet(approved, packet, binding, claims):
    child = approved.children[binding["child_id"]]
    estimate = approved.work_estimates[child.bead_id]
    expected = (child.bead_id, child.worktree_identity_sha256, child.prompt, str(child.worktree))
    observed = (binding["bead_id"], binding["worktree_identity_sha256"], packet["prompt"], packet["worktree"])
    _require(observed == expected and all(packet[key] == value for key, value in _packet_scope(child, estimate).items())
             and binding["requested_model"] == approved.model
             and binding["packet_sha256"] == packet["packet_sha256"] == effective_child_packet_sha256(packet),
             "ordinary-admitted-packet-drift")
    return {**deepcopy(packet), **{key: binding[key] for key in _BINDING_FIELDS}, "claim_sha256": claims[child.bead_id]}


def _initial_state(packet):
    return {**{key: packet[key] for key in ("packet_id", "packet_sha256", "agent_id", "session_id")},
            "result_type": "cwo-native-supervision-state", "version": 1,
            "schema": "schemas/native-supervision-state.schema.json", "status": "created",
            "control_turn_id": None, "poll_interval_ms": POOL_POLL_INTERVAL_MS,
            "control_adapter": "native-multi-agent-v1", "required_capabilities": ["interrupt", "close", "wait"],
            **build_stop_metadata("child", authority=policy_scope_authority(
                "registered-contained-pool-worker", authorized_scope="child"))}


def _render_child(packet, controls):
    child_id = packet["child_id"]
    return {key: value for key, value in packet.items() if key not in {"prompt", "prompt_preflight", "tool_surface"}} | {
        "control_turn_id": f"{child_id}-control", "state_file": str(controls / f"{child_id}.state.json"),
        "control_contract_file": str(controls / f"{child_id}.control.json"),
    }


def _request_templates(approved, receipt, packets, controls, records):
    width = len(packets)
    budget = {key: sum(packet["hard_budget"][key] for packet in packets) for key in packets[0]["hard_budget"]}
    pool_id = str(uuid5(NAMESPACE_URL, _ORDINARY_SCOPE + ":" + approved.binding_sha256))
    common = {"pool_id": pool_id, "pool_epoch": str(uuid4()), "integration_root": str(approved.integration_root),
              "aggregate_hard_budget": budget, "admission_reservation": receipt}
    render = {**common, "request_type": RENDER_REQUEST_TYPE, "version": 2, "schema": ADMITTED_RENDER_REQUEST_SCHEMA,
              "control_turn_id": approved.control_turn_id, "created_at": _iso(approved.ledger.current_time()),
              "max_active_workers": width, "completion_policy": "all-or-nothing",
              "children": [_render_child(packet, controls) for packet in packets]}
    preflight = {**common, "preflight_type": "cwo-native-supervision-pool-preflight-request", "version": 2,
                 "schema": ADMITTED_PREFLIGHT_REQUEST_SCHEMA, "stage": "pre-dispatch",
                 "launch_id": str(uuid4()), "campaign_nonce": str(uuid4()), "artifact_directories": [str(records)],
                 "requested_workers": width, "released_capacity": width, "children": list(packets),
                 "fallback": {"main_thread": "main-thread", "recovery": "operator"},
                 "productive_dogfood_delivery_prerequisite": False, "callback_certification": default_callback_certification(),
                 "poll_interval_ms": POOL_POLL_INTERVAL_MS, "overrides": []}
    return render, preflight


def _child_release(approved, packet, bead, records, mode):
    child_id = packet["child_id"]
    child = {key: packet[key] for key in ("child_id", "bead_id", "work_unit_id", "requested_model",
                                          "worktree_identity_sha256")}
    child.update(segment_id=f"{child_id}-segment", packet_blueprint_sha256=packet["packet_sha256"],
                 bead_projection_sha256=execution_authoritative_bead_sha256(bead),
                 work_plan_sha256=packet["work_estimate_sha256"], write_paths=packet["declared_write_paths"])
    if approved.children[child_id].findings_report:
        child["read_only"] = True
    _, digest = _private_json(records, f"{child_id}.release.json", {
        "ordinary_approval_sha256": approved.binding_sha256, "phase": mode, "child": child,
        "claim_sha256": packet["claim_sha256"],
    })
    binding = {"child_id": child_id, "packet_sha256": packet["packet_sha256"],
               "precommit_receipt_sha256": digest, "work_plan_sha256": child["work_plan_sha256"]}
    dependency = {"child_id": child_id, "kind": "operative-release", "evidence_sha256": digest,
                  "issued_at": approved.issued_at, "expires_at": _iso(approved.expires_at)}
    return child, binding, dependency


def _beads(claim):
    return {"directory": str(claim.directory), "database": claim.database, "actor": claim.actor, "timeout": claim.timeout}


def _phase_authority(approved, admission, packets, beads, mode, controls, records, opportunity):
    receipt = admission.receipt
    render, preflight = _request_templates(approved, receipt, packets, controls, records)
    releases = (_child_release(approved, packet, beads[packet["bead_id"]], records, mode) for packet in packets)
    children, bindings, dependencies = map(list, zip(*releases))
    artifact_values = {"candidate_manifest": {"ordinary_approval_sha256": approved.binding_sha256,
                                              "admission": receipt["reservation_sha256"], "children": children},
                       "controller_overlay": {"render_request": render, "fixed_host": dict(approved.host_inputs)}}
    artifacts, hashes = {}, {}
    for key, value in artifact_values.items():
        artifacts[key], hashes[key + "_sha256"] = _private_json(records, key + ".json", value)
    authority = {"scope": _ORDINARY_SCOPE, "mode": mode, "fixture_root": str(approved.root / "workspaces"),
                 "journal_path": str(controls / "run.jsonl"), "control_root": str(controls),
                 "spools": _spools(approved, mode), "host": dict(approved.host_inputs), "artifacts": artifacts,
                 "reservation_sha256": receipt["reservation_sha256"], "render_request": render, "preflight_template": preflight,
                 "release_artifacts": {"packet_bindings": bindings, "release_dependencies": dependencies},
                 "readiness_evidence": dict(approved.readiness_evidence), "work_estimates": dict(approved.work_estimates),
                 "initial_states": {packet["child_id"]: _initial_state(packet) for packet in packets},
                 "beads": _beads(admission.claim_adapter)}
    if opportunity is not None:
        authority[_OPPORTUNITY_FIELD] = opportunity
    return authority, hashes, children


def _seal_phase(approved, admission, packets, mode, *, model_selection: dict[str, str], capability=None, opportunity=None):
    require_ordinary_custody(approved)
    beads = _current_beads(approved, admission)
    phase = approved.root / mode
    phase.mkdir(mode=0o700)
    controls, records = phase / "control", phase / "records"
    controls.mkdir(mode=0o700)
    records.mkdir(mode=0o700)
    authority, hashes, children = _phase_authority(approved, admission, packets, beads, mode, controls, records, opportunity)
    authority["model_selection"] = model_selection
    path, digest = _private_json(records, "authority.json", authority)
    factory = Path(build_pool_qualification_runtime.__code__.co_filename).resolve(strict=True)
    width = len(children)
    plan = seal_transaction_plan({
        "plan_type": PLAN_TYPE, "version": PLAN_VERSION, "schema": PLAN_SCHEMA,
        "transaction_id": "ordinary-" + canonical_sha256({"binding": approved.binding_sha256, "phase": mode}),
        "phase_id": mode, "created_at": _iso(approved.ledger.current_time()), **hashes, "authority_sha256": digest,
        "call_graph_sha256": TRANSACTION_CALL_GRAPH_SHA256, "runtime_adapter_path": str(factory),
        "runtime_adapter_sha256": approved.runtime_adapter_sha256, "selected_model": approved.model,
        "prelude_session_count": 0, "required_session_count": width,
        "budget": {"cumulative_before": 0, "cumulative_ceiling": width, "reserved_sessions": width,
                   "infrastructure_failures_before": 0, "maximum_infrastructure_failures": 3},
        "startup_bounds_ms": _STARTUP_BOUNDS, "children": children,
    })
    build_readiness_record(plan, beads, **authority["release_artifacts"], now=datetime.now(timezone.utc))
    selection = stage.select_contained_pool_runtime(plan, build_pool_qualification_runtime, authority_path=Path(path),
                                                   admission=admission, capability=capability, ordinary=approved)
    original = original_calibration_parent(selection.runtime)
    run = stage.make_pool_qualification_run(plan, selection, journal_path=original.journal.path, fixture_root=original.fixture_root)
    policy = {child_id: ContainedPoolChildBinding(
        str(child.worktree), child.worktree_identity_sha256, child.write_path, child.prompt, child.command_count_cap,
    ) for child_id, child in approved.children.items()}
    return replace(run, ordinary_policy_children=policy)


def _productive_limits(packets):
    return {"sessions": len(packets), **{key: sum(row["hard_budget"][key] for row in packets)
                                       for key in ("tool_calls", "runtime_seconds")}}


def _allowance(approved, run, productive):
    calibration = calibration_limits(approved)
    _require(all(type(approved.limits[key]) is int and 0 < calibration[key] + productive[key] <= approved.limits[key] <= MAX_UNITS
                 for key in calibration), "finite-ordinary-aggregate-limit-exceeded")
    accounting = stage.PoolQualificationAccounting(approved.ledger, approved.expires_at)
    root = stage._ledger_root(accounting)
    approved.require_current()
    root.mkdir(mode=0o700)
    allowance = stage._open_stage_allowance(accounting, root, approved.binding_sha256, approved.limits, (run,),
                                           frozenset({run.fixture_root}), availability.require_registered_contained_pool_live,
                                           budget_prefix=_BUDGET_PREFIX)
    return replace(allowance, ordinary=approved)


def _fresh_baselines(approved):
    snapshots = {}
    for child in approved.children.values():
        _require_original_output(child)
        snapshot = capture_workspace_snapshot(child.worktree, allowed_paths=child.write_paths)
        _require(canonical_sha256(snapshot["identity"]) == child.worktree_identity_sha256,
                 "ordinary-worktree-identity-drift")
        snapshots[child.worker_id] = snapshot
    return snapshots


def _require_original_output(child: OrdinaryPoolChild) -> None:
    if child.findings_report:
        return
    assert child.write_path is not None
    if child.patch_preimage_sha256 is None:
        _require(not os.path.lexists(child.worktree / child.write_path), "ordinary-writer-target-already-present")
        return
    try:
        require_patch_preimage(child)
    except (OSError, ValueError) as error:
        raise NativePoolTransactionError("registered-contained-pool-ordinary-patch-preimage-drift") from error


def _calibrate(approved, run, allowance, baseline):
    parent = original_calibration_parent(run.runtime)
    operation = ordinary_calibration_operation(approved, run.plan)

    def drive(plan, allocations, context, require_release_horizon):
        parent.bind_calibration_controls(plan, allocations, context)
        require_release_horizon()
        return measure_original_controls(parent, begin_ordinary_connected_callback_calibration(parent, operation))

    def verify_workspaces():
        _require(_fresh_baselines(approved) == baseline, "ordinary-calibration-workspace-changed")

    calibration = stage.QualificationCalibration(operation, drive, verify_workspaces)
    result = _run_phase(run, run.runtime, replace(allowance, calibration=calibration), calibration_limits(approved))
    _require(type(calibration.result) is ConnectedPoolCallbackCapability
             and result["qualification_accounting"]["state"] == "terminal", "original-calibration-settlement-refused")
    return calibration.result, operation, result["qualification_accounting"]


def _read_output(child):
    pinned = pin_private_directory(str(child.worktree))
    _require(pinned is not None, "ordinary-output-custody-lost")
    directory, _ = pinned
    expected = child.expected_utf8.encode("utf-8")
    try:
        kind, data, info = read_at(directory, child.write_path, len(expected))
        return kind == "file" and info is not None and info.st_uid == os.geteuid() and info.st_nlink == 1 and data == expected
    finally:
        os.close(directory)


def _original_patch_observation(child: OrdinaryPoolChild, worker: object) -> dict[str, str]:
    host = worker.get("host") if type(worker) is dict else None
    _require(type(host) is dict and (host.get("worker_id"), host.get("worktree"), host.get("spool"))
             == (child.worker_id, str(child.worktree), str(child.productive_spool)), "ordinary-patch-worker-custody-lost")
    observations = host.get("observations")
    _require(type(observations) is list and all(type(row) is dict for row in observations),
             "ordinary-patch-writer-observations-required")
    output = [row.get("observation") for row in observations if row.get("stage") == "writer-output"]
    _require(len(output) == 1 and type(output[0]) is dict,
             "ordinary-patch-writer-observation-required")
    receipt = output[0]
    _require_writer_observation_fields(child, receipt)
    _require(receipt["path"] == child.write_path and receipt.get("patch_preimage_sha256") == child.patch_preimage_sha256
             and type(receipt["call_id"]) is str and bool(receipt["call_id"]),
             "ordinary-patch-writer-observation-drift")
    return receipt


def _require_writer_observation_fields(child: OrdinaryPoolChild, receipt: dict) -> None:
    digest_fields = ("request_sha256", "content_sha256") if getattr(child, 'new_output', False) else _PATCH_DIGEST_FIELDS
    _require(receipt.keys() == {*digest_fields, "path", "call_id"}, "ordinary-patch-writer-observation-required")
    _require(all(type(receipt[key]) is str and re.fullmatch(r"[0-9a-f]{64}", receipt[key]) for key in digest_fields),
             "ordinary-patch-writer-observation-drift")


def retain_tool_build(approved: approval.ApprovedOrdinaryPool, child: OrdinaryPoolChild, result: dict) -> str:
    from cwo_core.accepted_tool_library import retain_build

    journal = TransactionJournal(approved.root / _ORDINARY_MODE / 'control' / 'run.jsonl', result['transaction_id'])
    events = journal.read()
    _require(bool(events), 'The checked writer transaction journal is missing.')
    terminal = events[-1]
    validation = result['validation']
    _require(result['state'] == 'ACCEPTED' and terminal['state'] == 'ACCEPTED'
             and terminal['event_sha256'] == result['journal_last_event_sha256']
             and terminal['details']['validation_sha256'] == canonical_sha256(validation),
             'The checked writer transaction must be durably settled.')
    observation = _original_patch_observation(child, validation['worker_observations'][child.worker_id])
    return retain_build(approved, child, observation, terminal['event_sha256'])


def _read_productive_output(child: OrdinaryPoolChild, workers: object) -> bool:
    if child.findings_report:
        return _verify_productive_findings(child, workers)
    if child.patch_preimage_sha256 is None and not getattr(child, 'new_output', False):
        return _read_output(child)
    _require(type(workers) is dict, "ordinary-patch-worker-custody-lost")
    receipt = _original_patch_observation(child, workers.get(child.worker_id, {}))
    _require(receipt["content_sha256"] != child.patch_preimage_sha256, "ordinary-patch-output-unchanged")
    assert child.write_path is not None
    if getattr(child, 'sections', ()):
        data = read_pool_patch_file(child.worktree, child.write_path, maximum_bytes=MAX_SECTION_FILE_BYTES)
    else:
        data = read_pool_patch_file(child.worktree, child.write_path)
    _require(sha256(data).hexdigest() == receipt["content_sha256"], "ordinary-patch-output-digest-drift")
    return True


def _verify_productive_findings(child: OrdinaryPoolChild, workers: object) -> bool:
    worker = workers.get(child.worker_id) if type(workers) is dict else None
    host = worker.get("host") if type(worker) is dict else None
    _require(type(host) is dict and (host.get("worker_id"), host.get("worktree"), host.get("spool"))
             == (child.worker_id, str(child.worktree), str(child.productive_spool))
             and worker.get("task_completed") is True and worker.get("wire_settled") is True,
             "ordinary-findings-worker-custody-lost")
    assert child.command_count_cap is not None
    verify_findings_receipt(worker.get("findings_receipt"), command_budget=child.command_count_cap)
    snapshot = capture_workspace_snapshot(child.worktree, allowed_paths=[])
    _require(canonical_sha256(snapshot["identity"]) == child.worktree_identity_sha256,
             "ordinary-findings-worktree-changed")
    return True


def _bound_productive_runtime(approved, run, limits):
    original = run.runtime
    settlement = None

    def bind(plan, allocations, context):
        nonlocal settlement
        launch = original.bind_admitted_launch(plan, allocations, context)
        _require(type(launch) is AdmittedPoolLaunch and launch.keyword_arguments.get("activation_capability") is None,
                 "ordinary-launch-not-original")
        budget = launch.contract["aggregate_hard_budget"]
        _require(all(budget[key] == limits[key] for key in ("tool_calls", "runtime_seconds"))
                 and launch.task_inputs == {key: child.prompt for key, child in approved.children.items()},
                 "ordinary-dispatch-binding-drift")
        settlement = stage._bind_settlement(launch, frozenset({run.fixture_root}), run.journal_path)
        _require(settlement.registry_path == approved.lease_registry_path, "ordinary-shared-lease-registry-drift")
        return launch

    def validate(launched, context, *, before_artifact_checks):
        validation = original.validate(deepcopy(dict(launched)), context)
        before_artifact_checks(validation)
        _settle_productive_validation(approved, settlement, launched, validation)
        return validation

    return replace(original, bind_admitted_launch=bind, validate=validate)


def _settle_productive_validation(approved, settlement, launched, validation):
    try:
        _require(settlement is not None, "ordinary-original-settlement-required")
        validation["qualification_settlement"] = stage._verify_settlement(settlement, launched)
        if validation.get("accepted") is True:
            workers = validation.get("worker_observations", {})
            validation["accepted"] = all(_read_productive_output(child, workers) for child in approved.children.values())
    except (OSError, FindingsReportError, NativePoolTransactionError, PoolContainmentError, PoolWorkspaceError) as error:
        validation.update(accepted=False, qualification_settlement={"outcome": "refused", "reason": str(error)})


def _run_phase(run, runtime, allowance, limits):
    require_ordinary_custody(allowance.ordinary)
    try:
        return stage._accounted_run(run, runtime, allowance, limits)
    finally:
        retain_transport_failures(run.runtime.start_worker_session)


def _current_beads(approved, admission):
    rows = {}
    for claim in admission.receipt["claims"]:
        approved.require_current()
        bead_id = claim["bead_id"]
        original = dict(admission.claim_adapter.show_exact(bead_id))
        _require(canonical_admission_sha256(original) == claim["post_show_sha256"], "ordinary-beads-claim-drift")
        rows[bead_id] = original
    return rows


def _require_ordinary_admission(approved, admission):
    _require(type(admission) is PoolAdmissionReservation and type(admission.claim_adapter) is BeadsClaimAdapter,
             "original-ordinary-admission-required")
    base, attempt = approved.claim_adapter, admission.claim_adapter
    _require(attempt._before_claim is base._before_claim and attempt.directory == base.directory
             and attempt.database == base.database and attempt.timeout == base.timeout
             and attempt.actor.startswith(base.actor + "-cwo-") and admission.receipt["claim_actor"] == attempt.actor
             and admission.receipt["admission_nonce"] == approved.binding_sha256,
             "original-ordinary-admission-actor-drift")
    _check_admission(admission, {"reservation_sha256": admission.receipt["reservation_sha256"], "beads": _beads(attempt)})


def _worker_usage(phases: list[tuple[str, stage.PoolQualificationRun]]) -> dict:
    workers = [row for phase, run in phases for row in original_calibration_parent(run.runtime).worker_accounting(phase)]
    return worker_token_summary(workers)


def _retain_failed_worker_usage(
    approved: approval.ApprovedOrdinaryPool, phases: list[tuple[str, stage.PoolQualificationRun]], failure: BaseException,
) -> None:
    try:
        usage = _worker_usage(phases)
        if not usage["workers"]:
            return
        with PrivateDirectory.open(approved.root) as directory:
            info = os.fstat(directory.descriptor)
            _require([info.st_dev, info.st_ino] == approved._scope["root_identity"], "worker-cost-report-custody-drift")
            report = approval.encode({"version": 1, "request_pool_id": approved.pool_id, "accepted": False,
                                      "approval_sha256": approved.binding_sha256,
                                      "ordinary_pool_accounting": {"worker_token_usage": usage}})
            _require(len(report) <= 16_384, "worker-cost-report-size-limit")
            path = directory.write("worker-token-usage.json", report)
        failure.add_note(f"Original worker token usage retained in {path}")
    except (OSError, RuntimeError, TypeError, ValueError) as error:
        failure.add_note(f"Worker token usage evidence could not be retained: {type(error).__name__}")


def run_registered_contained_pool(approved, admission, *, packets):
    """Run the signed assignment, with callback calibration for concurrent workers."""
    require_ordinary_custody(approved)
    _require_ordinary_admission(approved, admission)
    model_selection = capture_worker_selection(approved.model, approved.effort, escalation_reason=approved.escalation_reason)
    packets = _original_packets(approved, admission, packets)
    baseline = _fresh_baselines(approved)
    limits = _productive_limits(packets)
    mode = _ORDINARY_MODE if approved.single_worker else _CALIBRATION_MODE
    first = _seal_phase(approved, admission, packets, mode, model_selection=model_selection)
    allowance = _allowance(approved, first, limits)
    productive, calibration = first, None
    phases = [("productive" if approved.single_worker else "calibration", first)]
    reported = False
    try:
        if not approved.single_worker:
            capability, opportunity, calibration = _calibrate(approved, first, allowance, baseline)
            productive = _seal_phase(approved, admission, packets, _ORDINARY_MODE, model_selection=model_selection,
                                     capability=capability, opportunity=opportunity)
            phases.append(("productive", productive))
        runtime = _bound_productive_runtime(approved, productive, limits)
        result = _run_phase(productive, runtime, allowance, limits)
        result["request_pool_id"] = approved.pool_id
        result["worker_selection"] = dict(zip(("model", "effort", "service_tier"), approved.selection, strict=True))
        result["ordinary_pool_accounting"] = {"calibration": calibration, "productive": result["qualification_accounting"],
                                              "aggregate": approved.ledger.summary(allowance.budget_id),
                                              "worker_token_usage": _worker_usage(phases)}
        reported = True
    finally:
        if not reported and (failure := sys.exception()) is not None:
            _retain_failed_worker_usage(approved, phases, failure)
    return result
