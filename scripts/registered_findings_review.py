"""Retain, read and accept the exact findings report from a registered assignment."""

from __future__ import annotations

from argparse import ArgumentParser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from typing import Any

from cwo_core import host_records, manual_delivery, requirement_baseline
from cwo_core.closure_checks import require_closed_prerequisites
from cwo_core.native_authority import is_sha256
from cwo_core.native_live_availability import NativeLiveUnavailable
from cwo_core.native_pool_admission import PoolAdmissionReservation, canonical_admission_sha256
from cwo_core.native_pool_contracts import canonical_sha256
from cwo_core.policy_schema import strict_json_loads
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision import registered_pool_approval as approval
from cwo_core.supervision.registered_findings_commands import verify_tool_receipt
from cwo_core.worker_findings import verify_findings_receipt, verify_findings_wire_proofs
from registered_delegation_entry import protected_controller_store
from registered_native_pool_client import validate_structure


_PREPARED = "findings_review_prepared"
_PENDING = "findings_review_pending"
_ACCEPTED = "findings_review_accepted"
_CLOSED = "findings_review_closed"
_ARTIFACT_TYPE = "cwo-registered-findings-review"
_MAX_BYTES = 128 * 1024
_HOST_ATTACHED_MAX_BYTES = 2 * 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_ORIGIN_DIGESTS = ("connection_epoch_sha256", "terminal_boundary_sha256", "rollout_source_identity_sha256", "archive_sha256")
_ORIGIN_FIELDS = frozenset({"thread_id", "turn_id", "wire_proofs", *_ORIGIN_DIGESTS})
_TRANSACTION_DIGESTS = ("plan_sha256", "journal_last_event_sha256", "dispatch_sha256", "reservation_sha256",
                        "effect_journal_last_event_sha256")
_RELEASE_CLEARED = ("assignee", "heartbeat_at", "lease_expires_at")
_RELEASE_MUTABLE = frozenset({*_RELEASE_CLEARED, "updated_at", "revision", "comments"})
_RunBeads = Callable[[list[str]], str]


@dataclass(frozen=True, slots=True)
class _Review:
    artifact: dict[str, Any]
    digest: str

    def binding(self) -> dict[str, str]:
        return {"findings_pool_id": self.artifact["pool_id"], "bead_id": self.artifact["bead_id"],
                "baseline_sha256": self.artifact["baseline_sha256"],
                "manual_database_sha256": self.artifact["database_sha256"], "findings_review_sha256": self.digest}


def _require_review_size(artifact: dict[str, Any], raw: bytes) -> None:
    # Host-attached citations can expand the original bounded report when they
    # incorporate observed commands and excerpts for review.
    limit = _HOST_ATTACHED_MAX_BYTES if artifact["receipt"]["version"] == 2 else _MAX_BYTES
    approval.require(len(raw) <= limit, "The retained findings review exceeds its byte limit.")


def _artifact_name(bead_id: str) -> str:
    approval.require(type(bead_id) is str and _ID.fullmatch(bead_id) is not None, "The exact findings Bead ID is required.")
    return f"findings-{bead_id}.json"


def _require_baseline(task: dict[str, Any], expected: str) -> None:
    references, errors = requirement_baseline.scan_reference_comments(
        task["comments"], requirement_baseline.REFERENCE_PREFIX, requirement_baseline._REFERENCE, "baseline reference")
    versions: dict[int, str] = {}
    for _, reference in references:
        text, digest = reference["version"], reference["digest"]
        approval.require(len(text) <= 6 and reference["bead"] == task["id"], "The findings Bead baseline changed.")
        number = int(text)
        approval.require(versions.setdefault(number, digest) == digest, "The findings Bead baseline changed.")
    approval.require(not errors and bool(versions) and list(versions) == list(range(1, len(versions) + 1))
                     and versions[len(versions)] == expected, "The findings Bead baseline changed.")


def _release_projection(task: Mapping[str, Any]) -> str:
    return canonical_admission_sha256({key: value for key, value in task.items() if key not in _RELEASE_MUTABLE})


def _require_release_readback(review: _Review, run: _RunBeads) -> None:
    bead_id = review.artifact["bead_id"]
    task = manual_delivery.exact_task(run, bead_id)
    expected = review.artifact["release_projection_sha256"]
    matches = _release_projection(task) == expected
    if (not matches and "comments_omitted" not in task and task["comments"]
            and task.get("comment_count") == len(task["comments"])):
        # Beads adds this display marker to the count-only claim view.
        matches = _release_projection({**task, "comments_omitted": True}) == expected
    approval.require(task.get("status") == "in_progress" and all(task.get(key) in (None, "") for key in _RELEASE_CLEARED)
                     and matches, "The original findings claim release could not be confirmed.")
    _require_baseline(task, review.artifact["baseline_sha256"])


def _retain(approved: approval.ApprovedOrdinaryPool, admission: PoolAdmissionReservation,
            result: dict[str, Any], database: str) -> dict[str, _Review]:
    validation = result.get("validation", {})
    approval.require(validation.get("accepted") is True and validation.get("qualification_settlement", {}).get("outcome") == "verified",
                     "The original verified pool settlement is required for findings review.")
    transaction = {key: result.get(key) for key in ("transaction_id", "plan_sha256", "journal_last_event_sha256")}
    transaction.update(dispatch_sha256=result["launch_result"]["dispatch_receipt"]["dispatch_sha256"],
                       reservation_sha256=admission.receipt["reservation_sha256"],
                       effect_journal_last_event_sha256=result["qualification_accounting"]["effect_journal_last_event_sha256"])
    reviews = {}
    with PrivateDirectory.open(approved.root) as directory:
        for claim in admission.receipt["claims"]:
            review = _retain_child(approved, admission, claim, validation, transaction, database)
            raw = approval.encode(review.artifact)
            directory.write(_artifact_name(review.artifact["bead_id"]), raw)
            reviews[review.artifact["bead_id"]] = review
    return reviews


def _retain_child(approved: approval.ApprovedOrdinaryPool, admission: PoolAdmissionReservation,
                  claim: dict[str, Any], validation: dict[str, Any], transaction: dict[str, str], database: str) -> _Review:
    bead_id = claim["bead_id"]
    selected = [child for child in approved.children.values() if child.bead_id == bead_id]
    approval.require(len(selected) == 1 and selected[0].findings_report, "The original findings assignment is required.")
    child = selected[0]
    task = admission.claim_adapter.show_exact(bead_id)
    approval.require(canonical_admission_sha256(task) == claim["post_show_sha256"], "The original findings Bead claim changed.")
    worker = validation.get("worker_observations", {}).get(child.worker_id, {})
    origin = worker.get("findings_origin")
    approval.require(worker.get("task_completed") is True and worker.get("wire_settled") is True
                     and type(origin) is dict and origin.keys() == _ORIGIN_FIELDS
                     and origin["archive_sha256"] == canonical_sha256(worker.get("archive")),
                     "The original settled findings turn and archive are required.")
    body = {"type": _ARTIFACT_TYPE, "version": 1, "pool_id": approved.pool_id, "worker_id": child.worker_id,
            "bead_id": bead_id, "baseline_sha256": child.baseline_sha256,
            "release_projection_sha256": _release_projection(task), "claim_sha256": claim["post_show_sha256"],
            "database_sha256": database, "project": str(approved.project), "project_identity": approval.directory_identity(approved.project),
            "pool_root_identity": approval.directory_identity(approved.root), "approval_sha256": approved.binding_sha256,
            "approval_file_sha256": sha256(approved._raw).hexdigest(), "review_mode": child.review_mode,
            "command_count_cap": child.command_count_cap, "origin": {**transaction, **origin},
            "receipt": worker.get("findings_receipt")}
    if "script_sha256" in (getattr(child, "tool_handoff", None) or {}):
        body.update(tool_handoff=child.tool_handoff, tool_run_receipt=worker.get("tool_run_receipt"))
    _verify_retained_evidence(body)
    raw = approval.encode(body)
    _require_review_size(body, raw)
    return _Review(body, sha256(raw).hexdigest())


def _mark_prepared(store: host_records.HostRecordStore, review: _Review, run: _RunBeads) -> dict[str, Any]:
    binding = review.binding()
    with store._guarded_state(create=True) as (state, lock):
        events = host_records.read_verified_host_audit(state, store.limits)
        approval.require(_find_event(events, _PREPARED, **binding) is None, "The findings review was already prepared.")
        bead_id = binding["bead_id"]
        task = manual_delivery.exact_task(run, bead_id, include_comments=False)
        approval.require(canonical_admission_sha256(task) == review.artifact["claim_sha256"],
                         "The original findings Bead claim changed.")
        _require_baseline(manual_delivery.exact_task(run, bead_id), binding["baseline_sha256"])
        return manual_delivery._append(store, state, lock, event_type=_PREPARED, **binding)


def _mark_pending(store: host_records.HostRecordStore, review: _Review, prepared: dict[str, Any],
                  run: _RunBeads) -> dict[str, Any]:
    binding = review.binding()
    source = {**binding, "findings_prepared_event": prepared["event_hash"]}
    with store._guarded_state(create=True) as (state, lock):
        events = host_records.read_verified_host_audit(state, store.limits)
        history = _bead_events(events, _PREPARED, binding["manual_database_sha256"], binding["bead_id"])
        approval.require(bool(history) and history[-1] == prepared and manual_delivery._matches(prepared, **binding),
                         "A newer or different findings handoff supersedes the prepared delivery.")
        pending = _find_event(events, _PENDING, **source)
        if pending is not None:
            return pending
        _require_release_readback(review, run)
        return manual_delivery._append(store, state, lock, event_type=_PENDING, **source)


def handoff_findings(approved: approval.ApprovedOrdinaryPool, admission: PoolAdmissionReservation,
                     result: dict[str, Any], handoff: dict[str, Any]) -> None:
    """Retain the original findings, then release the exact claims for review."""
    handoff["findings"] = []
    approved.require_current(resolve_database=True)
    store = protected_controller_store(approved.project)
    database, run = manual_delivery.project_beads(approved.project)
    reviews = _retain(approved, admission, result, database)
    for claim in admission.receipt["claims"]:
        bead_id = claim["bead_id"]
        handoff["unconfirmed"] = bead_id
        approved.require_current(resolve_database=True)
        review = reviews[bead_id]
        prepared = _mark_prepared(store, review, run)
        admission.claim_adapter.release_owned_for_review(bead_id, expected_pre_show_sha256=claim["post_show_sha256"])
        handoff["released"].append(bead_id)
        pending = _mark_pending(store, review, prepared, run)
        handoff["findings"].append({"state": "pending-acceptance", "bead_id": bead_id, "review_sha256": review.digest,
                                    "pending_event": pending["event_hash"], "review_mode": review.artifact["review_mode"]})
        del handoff["unconfirmed"]


def _bead_events(events: list[dict[str, Any]], kind: str, database: str, bead_id: str) -> list[dict[str, Any]]:
    return [event for event in events if manual_delivery._matches(event, event_type=kind, bead_id=bead_id, manual_database_sha256=database)]


def _read_review(store: host_records.HostRecordStore, project: Path, pool_id: str, bead_id: str,
                 prepared: dict[str, Any]) -> _Review:
    root = approval.pool_state(store) / pool_id
    with PrivateDirectory.open(root) as directory:
        raw = directory.read(_artifact_name(bead_id), max_bytes=_HOST_ATTACHED_MAX_BYTES)
        original_approval = directory.read(approval.APPROVAL_FILE, max_bytes=approval.APPROVAL_MAX_BYTES)
    digest = sha256(raw).hexdigest()
    approval.require(digest == prepared.get("findings_review_sha256"), "The retained findings review differs from its host audit receipt.")
    artifact = strict_json_loads(raw.decode("utf-8"))
    review = _Review(artifact, digest)
    approval.require(type(artifact) is dict and artifact.get("type") == _ARTIFACT_TYPE
                     and type(artifact.get("version")) is int and artifact["version"] == 1
                     and (artifact.get("project"), artifact.get("project_identity"), artifact.get("pool_root_identity"))
                     == (str(project), approval.directory_identity(project), approval.directory_identity(root))
                     and artifact.get("approval_file_sha256") == sha256(original_approval).hexdigest(),
                     "The original protected findings review coordinates changed.")
    approval.require(artifact.get("review_mode") in approval.FINDINGS_REVIEW_MODES
                     and manual_delivery._matches(prepared, **review.binding()), "The original findings review binding changed.")
    _verify_retained_evidence(artifact)
    _require_review_size(artifact, raw)
    return review


def _verify_retained_evidence(artifact: dict[str, Any]) -> None:
    origin = artifact.get("origin")
    approval.require(type(origin) is dict and origin.keys() == _ORIGIN_FIELDS | {*_TRANSACTION_DIGESTS, "transaction_id"},
                     "The retained findings runtime origin is invalid.")
    approval.require(all(is_sha256(origin[key]) for key in (*_ORIGIN_DIGESTS, *_TRANSACTION_DIGESTS))
                     and all(type(origin[key]) is str and _ID.fullmatch(origin[key]) for key in ("thread_id", "turn_id", "transaction_id"))
                     and origin["journal_last_event_sha256"] != origin["effect_journal_last_event_sha256"],
                     "The original findings turn and journal digests are required.")
    receipt = artifact["receipt"]
    verify_findings_receipt(receipt, command_budget=artifact["command_count_cap"])
    verify_findings_wire_proofs(origin["wire_proofs"], receipt["transcript"])
    if "tool_handoff" in artifact:
        verify_tool_receipt(artifact.get("tool_run_receipt"), artifact["tool_handoff"], receipt)


def _reviewer(mode: str) -> tuple[str, str]:
    if mode == "hand":
        identity, ancestry = manual_delivery.reviewer_session()
        return identity, ancestry[0]
    return approval.project_controller_actor(), manual_delivery.delivery_session()


def _find_event(events: list[dict[str, Any]], kind: str, **binding: str) -> dict[str, Any] | None:
    found = [event for event in events if manual_delivery._matches(event, event_type=kind, **binding)]
    approval.require(len(found) <= 1, "The findings review audit binding is ambiguous.")
    return found[0] if found else None


def _close_review(store: host_records.HostRecordStore, run: _RunBeads, review: _Review,
                  pending: dict[str, Any], reviewer: tuple[str, str]) -> dict[str, Any]:
    binding = review.binding()
    bead_id, database = binding["bead_id"], binding["manual_database_sha256"]
    with store._guarded_state(create=True) as (state, lock):
        events = host_records.read_verified_host_audit(state, store.limits)
        pending_events = _bead_events(events, _PENDING, database, bead_id)
        preparations = _bead_events(events, _PREPARED, database, bead_id)
        approval.require(bool(pending_events) and pending_events[-1] == pending and bool(preparations)
                         and preparations[-1]["event_hash"] == pending.get("findings_prepared_event"),
                         "A newer findings delivery supersedes the reviewed receipt.")
        source = {**binding, "findings_pending_event": pending["event_hash"]}
        accepted = _find_event(events, _ACCEPTED, **source)
        claimed = accepted is None
        if claimed:
            _require_reviewable(review, run)
            accepted = manual_delivery._append(store, state, lock, event_type=_ACCEPTED, **source,
                                               manual_reviewer=reviewer[0], manual_review_session=reviewer[1])
        reason = f"Findings review accepted ({accepted['event_hash']})"
        if claimed:
            _require_reviewable(review, run)
            manual_delivery._close(run, bead_id, reason)
        manual_delivery.require_closed_readback(run, bead_id, reason)
        closed = {**source, "findings_acceptance_event": accepted["event_hash"]}
        closure = _find_event(events, _CLOSED, **closed) or manual_delivery._append(store, state, lock, event_type=_CLOSED, **closed)
    return {"state": "closed", "bead_id": bead_id, "review_sha256": review.digest,
            "acceptance_event": accepted["event_hash"], "closure_event": closure["event_hash"]}


def _require_reviewable(review: _Review, run: _RunBeads) -> None:
    _require_release_readback(review, run)
    require_closed_prerequisites(run, review.artifact["bead_id"])


def _review_state(events: list[dict[str, Any]], review: _Review, pending: dict[str, Any]) -> dict[str, Any]:
    source = {**review.binding(), "findings_pending_event": pending["event_hash"]}
    accepted = _find_event(events, _ACCEPTED, **source)
    if accepted is None:
        return {"state": "pending-acceptance"}
    closure = _find_event(events, _CLOSED, **source, findings_acceptance_event=accepted["event_hash"])
    if closure is None:
        return {"state": "acceptance-recorded", "acceptance_event": accepted["event_hash"]}
    return {"state": "closed", "acceptance_event": accepted["event_hash"], "closure_event": closure["event_hash"]}


def review_findings(project: Path, pool_id: str, bead_id: str, *, accept_sha256: str | None = None) -> dict[str, Any]:
    """Read or explicitly accept an exact findings delivery from the original project."""
    from registered_contained_pool_host import project_root

    validate_structure({"version": 1, "mode": "validate-only", "pool_id": pool_id, "workers": ["pool"]})
    _artifact_name(bead_id)
    project = project_root(project)
    store = protected_controller_store(project)
    database, run = manual_delivery.project_beads(project)
    events = store.audit_events()
    prepared = _find_event(events, _PREPARED, bead_id=bead_id, manual_database_sha256=database, findings_pool_id=pool_id)
    approval.require(prepared is not None, "The original prepared findings delivery is missing.")
    review = _read_review(store, project, pool_id, bead_id, prepared)
    if accept_sha256 is not None:
        approval.require(accept_sha256 == review.digest, "The acceptance digest differs from the retained findings review.")
    pending = _find_event(events, _PENDING, **review.binding(), findings_prepared_event=prepared["event_hash"])
    if pending is None:
        pending = _mark_pending(store, review, prepared, run)
        events = store.audit_events()
    if accept_sha256 is not None:
        return _close_review(store, run, review, pending, _reviewer(review.artifact["review_mode"]))
    return {**_review_state(events, review, pending), "review_sha256": review.digest,
            "pending_event": pending["event_hash"], "review": review.artifact}


def main(argv: list[str] | None = None) -> int:
    """Review the original findings from the current project."""
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--pool-id", required=True)
    parser.add_argument("--bead", required=True)
    parser.add_argument("--accept-sha256", help="Accept the exact retained review digest after checking the transcript.")
    args = parser.parse_args(argv)
    try:
        result = review_findings(Path.cwd(), args.pool_id, args.bead, accept_sha256=args.accept_sha256)
    except (OSError, ValueError, SystemExit, NativeLiveUnavailable) as exc:
        print(f"review-findings: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
