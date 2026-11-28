"""Protected producer for ordinary contained pool requests."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from cwo_core import manual_delivery, native_live_availability, workspace_capture
from cwo_core.beads_ready_set import build_ready_set_evidence, read_ready_set_admission_metadata as _admission_metadata
from cwo_core.native_pool_admission import AdmissionCandidate, build_admission_child_binding, reserve_pool_cohort
from cwo_core.native_pool_preflight import effective_child_packet_sha256
from cwo_core.native_pool_proportionality import pool_proportionality_check
from cwo_core.native_pool_transaction import execution_authoritative_bead_sha256
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision import registered_pool_approval as approval
from cwo_core.supervision.registered_pool_approval import (
    APPROVAL_FILE as APPROVAL_FILE, APPROVAL_MAX_BYTES as APPROVAL_MAX_BYTES, APPROVAL_SCOPE as APPROVAL_SCOPE,
    PATCH_OUTPUT_MODE as PATCH_OUTPUT_MODE, SUPPORTED_SELECTION as SUPPORTED_SELECTION,
    ApprovedOrdinaryPool as ApprovedOrdinaryPool, OrdinaryPoolChild as OrdinaryPoolChild,
    database_coordinates as database_coordinates, directory_identity as directory_identity, encode as encode,
    pool_state as pool_state, require as require,
)
from registered_delegation_entry import IDENTITY_SOURCE as IDENTITY_SOURCE, protected_controller_store as _protected_store
from registered_delegation_entry import bind_pool_signature
from registered_native_pool_client import CONTAINED_EXECUTION_ROUTE, validate_structure


REQUEST_FILE = "request.json"
actor = approval.project_controller_actor
_ISSUER, _SCOPE_FIELDS = approval._ISSUER, approval._SCOPE_FIELDS
_verify, _worktree_identity = approval._verify, approval._worktree_identity
def project_root(path):
    project = Path(path).absolute()
    require(project.resolve(strict=True) == project and workspace_capture.worktree_top_level(project) == str(project),
            "Run the pool from its original project checkout.")
    return project


def _cohort(approved):
    items, estimates = [], {}
    digest, run = manual_delivery.project_beads(approved.project)
    require(digest == approved._scope["database"]["sha256"], "The project Beads database changed.")
    ready = manual_delivery.projection(run(["ready", "--json", "--parent", approved._scope["epic_id"],
                                          "--unassigned", "--limit", "0"]), "ready pool Beads")
    require(type(ready) is list and all(type(row) is dict and type(row.get("id")) is str for row in ready),
            "The original project Beads ready set is required.")
    ranks = {row["id"]: rank for rank, row in enumerate(ready)}
    for child in approved.children.values():
        issue = dict(approved.claim_adapter.show_exact(child.bead_id))
        require(child.bead_id in ranks and execution_authoritative_bead_sha256(issue) == child.bead_projection_sha256,
                "An approved Bead changed before pool admission.")
        item = {"id": issue["id"], "raw": issue, "_cwo_canonical_ready_rank": ranks[child.bead_id]}
        metadata = _admission_metadata(item)
        require(metadata is not None and type(metadata.get("work_plan")) is dict,
                "Each Bead needs original pool readiness metadata.")
        estimate = metadata["work_plan"]
        require(estimate["write_paths"] == [child.write_path] and estimate["requested_model"] == approved.model,
                "The Bead's work plan differs from its signed pool assignment.")
        estimates[child.bead_id] = estimate
        items.append(item)
    evidence = build_ready_set_evidence(items, epic_id=approved._scope["epic_id"], requested_workers=len(items))
    assessment = pool_proportionality_check(evidence, estimates, requested_workers=len(items))
    selected = (assessment.get("selected_cohort") or {}).get("issue_ids", [])
    require(set(selected) == set(estimates), "Current readiness and proportionality did not admit the signed cohort.")
    return evidence, estimates, assessment


def _admit(approved, directory, packet_builder):
    evidence, estimates, assessment = _cohort(approved)
    approved._retain_admission_evidence(evidence, estimates)
    by_bead = {child.bead_id: child for child in approved.children.values()}
    packets = tuple(packet_builder(child.worker_id, child, estimates[child.bead_id])
                    for child in (by_bead[bead_id] for bead_id in assessment["selected_cohort"]["issue_ids"]))
    _require_packet_budget(approved, packets)
    indexed = {packet["child_id"]: packet for packet in packets}

    def child_binding(child_id):
        child, packet = approved.children[child_id], indexed[child_id]
        identity = _worktree_identity(child)
        require(identity == child.worktree_identity_sha256, "An approved worker worktree changed.")
        return build_admission_child_binding(evidence, estimates[child.bead_id], bead_id=child.bead_id,
            child_id=child_id, packet_id=packet["packet_id"], packet_sha256=effective_child_packet_sha256(packet),
            worktree_identity_sha256=identity)

    def revalidate(binding):
        approved.require_current()
        return child_binding(binding["child_id"])

    bindings = {child.bead_id: child_binding(key) for key, child in approved.children.items()}
    directory.write("execution-intent.json", encode({"approval_sha256": approved.binding_sha256,
                                                    "beads": sorted(bindings)}))
    admitted = reserve_pool_cohort(AdmissionCandidate(evidence, estimates, assessment, bindings),
        claim_adapter=approved.claim_adapter, admission_nonce=approved.binding_sha256, live_revalidate=revalidate)
    directory.write("admission.json", encode(admitted.receipt))
    require(admitted.admitted, "The original pool Beads claims were not admitted.")
    return admitted, packets


def _require_packet_budget(approved, packets):
    calibration = {"sessions": len(packets), "tool_calls": 1, "runtime_seconds": approved.calibration_seconds}
    productive = approved._scope["productive_limits"]
    for key in ("tool_calls", "runtime_seconds"):
        total = sum(packet["hard_budget"][key] for packet in packets)
        require(0 < total <= productive[key] and total + calibration[key] <= approved.limits[key],
                "The approved aggregate allowance cannot cover the productive and calibration phases.")
    require(approved.limits["sessions"] == 2 * len(packets), "The signed pool session allowance changed.")


class RegisteredContainedPoolHost:
    """Effect-bearing host for exactly one signed ordinary pool request."""

    def __init__(self, approved):
        require(type(approved) is ApprovedOrdinaryPool, "The exact approved ordinary pool is required.")
        self._approved = approved

    def run(self, request):
        structural = validate_structure(request)
        approved = self._approved
        approved.validate(request)
        if request["mode"] == "validate-only":
            return {**structural, "authority_validated": True}
        from registered_pool_ordinary_runtime import (
            build_registered_contained_pool_packet,
            require_ordinary_runtime_source,
            run_registered_contained_pool,
        )

        require_ordinary_runtime_source(approved)
        with PrivateDirectory.open(approved.root) as directory:
            require(directory.contains("execution-intent.json") is False, "The original pool approval was already used.")
            admission, packets = _admit(approved, directory, build_registered_contained_pool_packet)
        result = run_registered_contained_pool(approved, admission, packets=packets)
        return {**result, "execution_route": CONTAINED_EXECUTION_ROUTE, "evidence_directory": str(approved.root)}


def open_approved_pool(project, pool_id):
    """Resolve caller IDs only within the installed controller's private store."""
    native_live_availability.require_registered_contained_pool_live()
    validate_structure({"version": 1, "mode": "validate-only", "pool_id": pool_id, "workers": ["pool"]})
    project = project_root(project)
    database = database_coordinates(project)
    store = _protected_store(project)
    root = pool_state(store) / pool_id
    with PrivateDirectory.open(root) as directory:
        raw = directory.read(APPROVAL_FILE, max_bytes=APPROVAL_MAX_BYTES)
    envelope = manual_delivery.projection(raw.decode("utf-8"), "contained pool approval")
    require(type(envelope) is dict and set(envelope) == {"manifest", "directive"},
            "The original signed ordinary pool approval is required.")
    scope = envelope["manifest"]
    require(type(scope) is dict and scope.get("pool_id") == pool_id and scope.get("project") == str(project)
            and scope.get("database") == database,
            "The signed pool belongs to another project or Beads database.")
    signature = bind_pool_signature(store, project, database["sha256"], scope, envelope["directive"])
    _verify(scope, envelope["directive"], signature, datetime.now().timestamp())
    return RegisteredContainedPoolHost(ApprovedOrdinaryPool(_ISSUER, root, store, envelope, raw, signature))
