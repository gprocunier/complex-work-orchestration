"""Protected producer for ordinary contained pool requests."""
from __future__ import annotations

from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Callable, Iterator, Sequence

from cwo_core import host_records, manual_delivery, native_live_availability, workspace_capture
from cwo_core.beads_ready_set import (
    ADMISSION_METADATA_REQUIRED_FIELDS, ADMISSION_METADATA_VERSION, LEASE_SCOPE_TYPE, LEASE_SCOPE_VERSION,
    OrdinaryAdmissionDefaults, build_ready_set_evidence, canonical_json_sha256,
    read_ready_set_admission_metadata as _admission_metadata,
)
from cwo_core.invocation_ledger import MAX_UNITS
from cwo_core.native_authority import is_sha256
from cwo_core.native_pool_admission import AdmissionCandidate, BeadsClaimAdapter, build_admission_child_binding, reserve_pool_cohort
from cwo_core.native_pool_preflight import effective_child_packet_sha256
from cwo_core.native_pool_proportionality import pool_proportionality_check
from cwo_core.native_pool_transaction import execution_authoritative_bead_sha256
from cwo_core.native_tool_isolation import (
    contained_findings_tool_policy, contained_findings_tool_surface, contained_pool_tool_policy, contained_pool_tool_surface,
)
from cwo_core.policy import load_policy
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision import registered_pool_approval as approval
from cwo_core.worker_findings import FINDINGS_REPORT
from cwo_core.worker_patch import PATCH_OUTPUT_MODES
from cwo_core.supervision.registered_pool_approval import (
    APPROVAL_FILE as APPROVAL_FILE, APPROVAL_MAX_BYTES as APPROVAL_MAX_BYTES, APPROVAL_SCOPE as APPROVAL_SCOPE,
    PATCH_OUTPUT_MODE as PATCH_OUTPUT_MODE,
    ApprovedOrdinaryPool as ApprovedOrdinaryPool, OrdinaryPoolChild as OrdinaryPoolChild,
    database_coordinates as database_coordinates, directory_identity as directory_identity, encode as encode,
    pool_state as pool_state, require as require,
)
from cwo_core.work_sizing import (
    DIMENSIONS, SEMANTIC_ESTIMATE_KEYS, canonical_work_estimate_sha256, evaluate_work_estimate, is_read_only_work_estimate,
    validate_work_estimate, worker_role_for_work_kind,
)
from registered_delegation_entry import IDENTITY_SOURCE as IDENTITY_SOURCE, protected_controller_store as _protected_store
from registered_delegation_entry import bind_pool_signature
from registered_native_pool_client import CONTAINED_EXECUTION_ROUTE, validate_structure
from registered_pool_configuration import CATALOG_NAME, MAX_CATALOG_BYTES, require_trimmed_model_catalog
from registered_worker_selection import configure_assignment_model_catalog, pool_worker_catalog_verifier

REQUEST_FILE = "request.json"
actor = approval.project_controller_actor
_ISSUER, _SCOPE_FIELDS = approval._ISSUER, approval._SCOPE_FIELDS
_verify, _worktree_identity = approval._verify, approval._worktree_identity
def project_root(path):
    project = Path(path).absolute()
    require(project.resolve(strict=True) == project and workspace_capture.worktree_top_level(project) == str(project),
            "Run the pool from its original project checkout.")
    return project


def _ready_assignments(scope: dict, claim: BeadsClaimAdapter) -> Iterator[tuple[dict, dict]]:
    digest, run = manual_delivery.project_beads(Path(scope["project"]))
    require(digest == scope["database"]["sha256"], "The project Beads database changed.")
    ready = manual_delivery.projection(run(["ready", "--json", "--parent", scope["epic_id"],
                                          "--unassigned", "--limit", "0"]), "ready pool Beads")
    require(type(ready) is list and all(type(row) is dict and type(row.get("id")) is str for row in ready),
            "The original project Beads ready set is required.")
    ranks = {row["id"]: rank for rank, row in enumerate(ready)}
    for child in scope["children"]:
        bead = child["bead_id"]
        issue = dict(claim.show_exact(bead))
        require(bead in ranks, f"Make Bead {bead} ready and unassigned under epic {scope['epic_id']}.")
        require(execution_authoritative_bead_sha256(issue) == child["bead_projection_sha256"],
                f"Prepare a new assignment for changed Bead {bead}.")
        yield {"id": bead, "raw": issue, "_cwo_canonical_ready_rank": ranks[bead]}, child


def _write_paths(child: dict) -> list[str]:
    return [] if child.get("output_mode") == FINDINGS_REPORT else [child["write_path"]]


def _findings_estimate_inputs(child: dict) -> dict:
    return {"estimate_contract_version": 2, "work_kind": child["work_kind"],
            "semantic_estimate": dict.fromkeys(SEMANTIC_ESTIMATE_KEYS, 0),
            "task_profile": {"task_class": "diagnosis", "declared_outcome_count": 1, "command_count": 0,
                             "check_count": 1, "focused_test_count": 0, "full_suite_count": 0,
                             "read_context_count": 0, "source_mutation_count": 0, "commands": [],
                             "source_mutation_paths": []},
            "expected_artifacts": [FINDINGS_REPORT], "subsystems": [],
            "frozen_decisions": ["one read-only findings report and exact baseline"],
            "acceptance_checks": ["Review the findings and their command evidence against the retained baseline."]}


def _sized_assignment(child: dict, model: str, policy: dict) -> dict:
    sizing = policy["work_sizing"]["enforcement"]["foundation-canary"]
    findings = child.get("output_mode") == FINDINGS_REPORT
    profile = sizing["task_class_policy"]["diagnosis" if findings else "bounded-implementation"]
    bead, paths = child["bead_id"], _write_paths(child)
    estimates = {key: profile[key] for key in ("tool_calls_p50", "tool_calls_p90",
                                                "runtime_seconds_p50", "runtime_seconds_p90")}
    source = {
        "estimate_type": "cwo-native-work-estimate", "version": 1,
        "work_unit_id": f"ordinary-{bead}", "bead_id": bead, "requested_model": model,
        "primary_outcome": child["task"], "expert_profiles": ["workerbee"], "unresolved_decisions": [],
        "write_paths": paths, "context_manifest": [],
        "estimates": {**estimates, "context_tokens_p90": sizing["hard_caps"]["max_context_tokens_p90"]},
        "scores": dict.fromkeys(DIMENSIONS, 0),
    }
    if findings:
        source.update(_findings_estimate_inputs(child), pm_estimate=estimates, domain_expert_estimate=estimates)
    else:
        source.update(expected_artifacts=paths, subsystems=paths, frozen_decisions=["one registered writer and exact baseline"],
                      acceptance_checks=[f"Check the retained baseline against {paths[0]}."])
    return evaluate_work_estimate(source, policy=policy)


def _catalog_pin(scope: dict) -> str | None:
    catalog = scope["host_inputs"].get("model_catalog")
    if catalog is None:
        return None
    path = Path(scope["integration_root"]).parents[1] / CATALOG_NAME
    require(catalog["path"] == str(path), "Prepare the pool with its original bundled model catalog.")
    with PrivateDirectory.open(path.parent) as directory:
        raw = directory.read(path.name, max_bytes=MAX_CATALOG_BYTES)
    require_trimmed_model_catalog(raw, catalog["sha256"], model=scope["selection"][0])
    return catalog["sha256"]


def _scope_defaults(scope: dict, policy: dict) -> dict:
    model, effort, tier = scope["selection"]
    role = approval.configured_pool_role((model, effort, tier), escalation_reason=scope.get("escalation_reason"))
    require(role is not None, "Use the configured worker model and reasoning effort.")
    assigned_roles = {"terra" if child.get("output_mode") in PATCH_OUTPUT_MODES
                      else worker_role_for_work_kind(child.get("work_kind")) for child in scope["children"]}
    assigned_role = role
    if role == "sol":
        assigned_role = "luna" if approval.is_sol_high_findings(scope, role) else "terra"
    require(assigned_roles <= {None, assigned_role},
            "Use the worker role selected for the original pool assignments.")
    findings = scope["children"][0].get("output_mode") == FINDINGS_REPORT
    tools, surface = ((contained_findings_tool_policy(), contained_findings_tool_surface()) if findings
                      else (contained_pool_tool_policy(), contained_pool_tool_surface()))
    catalog = _catalog_pin(scope)
    require(not findings or catalog is not None, "A findings report requires a pinned bundled catalog for its worker model.")
    capability = {"receipt_type": "cwo-configured-pool-capability", "version": 1, "role": role,
                  "configured_model": model, "effort": effort, "service_tier": tier,
                  "bundled_catalog_sha256": catalog, "tool_surface_id": surface["surface_sha256"]}
    capability["receipt_sha256"] = canonical_json_sha256(capability)
    return {"version": ADMISSION_METADATA_VERSION, "architecture_authority": "architect",
            "execution_authority": "workerbee", "topology": policy["precommit_supervision"]["control_topology"],
            "share_boundary": "no-outside-sharing", "isolation_class": "read-only-shared" if findings else "mutable-isolated",
            "required_tools": tools["permitted_tools"], "tool_policy": tools, "tool_surface": surface,
            "tool_surface_id": surface["surface_sha256"], "capability_receipt": capability,
            "capability_assessed_at": scope["readiness"]["assessed_at"]}


def _assignment_defaults(scope: dict, child: dict, estimate: dict, budget: dict[str, int]) -> dict:
    bead, paths = child["bead_id"], _write_paths(child)
    lease = {"lease_scope_type": LEASE_SCOPE_TYPE, "version": LEASE_SCOPE_VERSION, "issue_id": bead,
             "integration_root_identity_sha256": scope["integration_identity_sha256"],
             "workspace_scope_sha256": child["worktree_identity_sha256"], "target_paths": paths}
    lease["lease_scope_sha256"] = canonical_json_sha256(lease)
    return {"work_plan": estimate, "declared_write_paths": paths, "integration_target_paths": paths,
            "declared_read_paths": paths if child.get("output_mode") in PATCH_OUTPUT_MODES else [],
            "lease_scope": lease, "hard_budget": budget,
            "worker_commitment": {"commitment_type": "cwo-ordinary-assignment-commitment", "version": 1,
                                  "decision": "assigned", "assignment_sha256": canonical_json_sha256(child),
                                  "work_estimate_sha256": canonical_work_estimate_sha256(estimate)}}


def _aggregate_budget(original: dict[str, dict], child_budgets: Sequence[dict[str, int]]) -> dict[str, int]:
    aggregate = {field: sum(row[field] for row in child_budgets) for field in child_budgets[0]}
    provided = {}
    for bead, admission in original.items():
        budget = admission.get("aggregate_hard_budget", {})
        require(type(budget) is dict and set(budget) <= set(aggregate), f"Set a valid aggregate_hard_budget on Bead {bead}.")
        for field, value in budget.items():
            require(type(value) is int and value >= 0 and provided.get(field, value) == value,
                    f"Align aggregate_hard_budget.{field} on Bead {bead} with the pool.")
            provided[field] = value
    effective = aggregate | provided
    require(all(effective[field] >= minimum for field, minimum in aggregate.items()),
            "Set aggregate_hard_budget to cover the pool's combined worker allowances.")
    return effective


def _ordinary_admissions(scope: dict, assignments: Sequence[tuple[dict, dict]], estimates: dict[str, dict],
                         original: dict[str, dict], policy: dict) -> tuple[dict[str, OrdinaryAdmissionDefaults], dict[str, int]]:
    shared = _scope_defaults(scope, policy)
    findings = shared["isolation_class"] == "read-only-shared"
    budgets = {child["bead_id"]: approval.ordinary_assignment_budget(estimates[child["bead_id"]],
                command_count_cap=child.get("command_count_cap")) for _, child in assignments}
    aggregate = _aggregate_budget(original, list(budgets.values()))
    require(not findings or aggregate["mutations"] == 0, "Findings reports require a zero aggregate mutation allowance.")
    defaults = {}
    for _, child in assignments:
        bead = child["bead_id"]
        supplied = original[bead]
        derived = shared | _assignment_defaults(scope, child, estimates[bead], budgets[bead])
        fields = ("declared_write_paths", "integration_target_paths", "isolation_class")
        if findings or ADMISSION_METADATA_REQUIRED_FIELDS - supplied.keys():
            fields += ("tool_policy", "tool_surface", "lease_scope", "hard_budget")
        if findings:
            fields += ("declared_read_paths", "required_tools", "tool_surface_id")
        for field in fields:
            require(supplied.get(field, derived[field]) == derived[field],
                    f"Align {field} on Bead {bead} with its registered assignment.")
        if "precommit_receipt" in supplied:
            commitment = supplied.get("worker_commitment")
            require(type(commitment) is dict and commitment.get("version") == 2,
                    f"Bind precommit_receipt on Bead {bead} to its validated worker commitment.")
        admission = {**derived, **supplied, "aggregate_hard_budget": aggregate}
        defaults[bead] = OrdinaryAdmissionDefaults(admission,
            None if "worker_commitment" in supplied else derived["worker_commitment"],
            None if "capability_receipt" in supplied else derived["capability_receipt"])
    return defaults, aggregate


def _assignment_estimate(child: dict, model: str, admission: dict, policy: dict) -> dict:
    bead = child["bead_id"]
    estimate = admission["work_plan"] if "work_plan" in admission else _sized_assignment(child, model, policy)
    errors = validate_work_estimate(estimate, policy=policy)
    if errors:
        raise ValueError(f"Correct work_plan on Bead {bead}. {errors[0]}")
    require(estimate["write_paths"] == _write_paths(child) and estimate["requested_model"] == model,
            f"Match work_plan on Bead {bead} to its exact assigned write scope and worker model.")
    if child.get("output_mode") == FINDINGS_REPORT:
        require(is_read_only_work_estimate(estimate) and estimate.get("work_kind") == child["work_kind"],
                f"Match work_plan on Bead {bead} to its read-only findings assignment.")
    if "work_plan" not in admission:
        require(estimate["route"] == "spark" and not estimate["protected_surface_matches"],
                f"Provide architect-reviewed sizing for the protected or wider scope on Bead {bead}.")
    return estimate


def paired_findings_limits(bead: str, issue: dict, model: str, task: str, command_count_cap: int) -> dict:
    policy = load_policy('native-worker-execution', fresh=True)
    admission = _admission_metadata({'id': bead, 'raw': issue}, strict=True) or {}
    row = {'bead_id': bead, 'task': task, 'output_mode': FINDINGS_REPORT,
           'work_kind': 'tool-call'}
    estimate = _assignment_estimate(row, model, admission, policy)
    budget = approval.ordinary_assignment_budget(estimate, command_count_cap=command_count_cap)
    aggregate = _aggregate_budget({bead: admission}, [budget])
    require(aggregate['mutations'] == 0 and 0 < aggregate['tool_calls'] < MAX_UNITS
            and 0 < aggregate['runtime_seconds'] <= MAX_UNITS, 'Supply a bounded read-only run allowance.')
    return {'sessions': 1, **{field: aggregate[field] for field in ('tool_calls', 'runtime_seconds')}}


def prepare_cohort(scope: dict, claim: BeadsClaimAdapter) -> tuple[dict, dict, dict, dict, dict]:
    assignments = tuple(_ready_assignments(scope, claim))
    model = scope["selection"][0]
    policy = load_policy("native-worker-execution", fresh=True)
    original, estimates = {}, {}
    for item, child in assignments:
        bead = item["id"]
        original[bead] = admission = _admission_metadata(item, strict=True) or {}
        estimates[bead] = _assignment_estimate(child, model, admission, policy)
    if "readiness" in scope:
        defaults, aggregate = _ordinary_admissions(scope, assignments, estimates, original, policy)
    else:
        defaults, aggregate = {}, next(iter(original.values())).get("aggregate_hard_budget", {})
    items = [item for item, _ in assignments]
    evidence = build_ready_set_evidence(items, epic_id=scope["epic_id"], requested_workers=len(items),
                                        policy_document=policy, ordinary_admissions=defaults)
    for item in evidence["excluded_ready_issues"]:
        raise ValueError(f"Fix pool readiness on Bead {item['id']}. {item['reasons'][0]['detail']}")
    assessment = pool_proportionality_check(evidence, estimates, requested_workers=len(items), policy_document=policy)
    require(set(_selected_beads(scope, assessment)) == set(estimates),
            "Use distinct, compatible Bead scopes with enough allowance and parallel work.")
    tools, seconds = aggregate["tool_calls"], aggregate["runtime_seconds"]
    require(len(items) <= tools < MAX_UNITS and 0 < seconds <= MAX_UNITS - scope["calibration_seconds"],
            "Set a positive bounded pool tool and runtime allowance that covers calibration.")
    limits = {"sessions": len(items), "tool_calls": tools, "runtime_seconds": seconds}
    if not defaults:
        return evidence, estimates, assessment, limits, {}
    snapshot = evidence["beads_readiness_snapshot"]
    binding = {key: snapshot[key] for key in ("native_worker_policy_sha256", "share_boundaries_policy_sha256")}
    binding["admission_sha256"] = {bead: canonical_json_sha256(data.admission) for bead, data in defaults.items()}
    return evidence, estimates, assessment, limits, binding


def _selected_beads(scope: dict, assessment: dict) -> list[str]:
    if scope.get("scope") in approval.SINGLE_WORKER_SCOPES:
        return [assessment["fallback_issue_id"]] if assessment["decision"] == "single" else []
    return (assessment.get("selected_cohort") or {}).get("issue_ids", [])


def _cohort(approved):
    scope = approved._scope
    evidence, estimates, assessment, limits, binding = prepare_cohort(scope, approved.claim_adapter)
    retained = {key: value for key, value in scope.get("readiness", {}).items() if key != "assessed_at"}
    require(limits == scope["productive_limits"] and binding == retained,
            "Prepare a new pool approval for the changed policy, catalog, or Bead readiness.")
    return evidence, estimates, assessment


def _follow_up_guard(approved: ApprovedOrdinaryPool) -> Callable[[list[dict]], None] | None:
    from registered_contained_pool_preparation import require_current_findings_follow_up
    from registered_findings_review import require_current_dispatch_review

    scope = approved._scope
    if "paired_approval" in scope:
        return None
    plan = require_current_findings_follow_up(approved.project, scope["children"][0])
    if plan is None:
        return None
    return partial(require_current_dispatch_review, database=scope["database"]["sha256"],
                   follow_up=plan["findings_follow_up"], pending_event=plan["pending_event"], decision_event=plan["decision_event"])


def _admit(approved, directory, packet_builder):
    evidence, estimates, assessment = _cohort(approved)
    approved._retain_admission_evidence(evidence, estimates)
    by_bead = {child.bead_id: child for child in approved.children.values()}
    packets = tuple(packet_builder(child.worker_id, child, estimates[child.bead_id], approved.selection)
                    for child in (by_bead[bead_id] for bead_id in _selected_beads(approved._scope, assessment)))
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
    verify_selection = pool_worker_catalog_verifier(approved.login_homes, approved.model, approved.effort)
    approval.record_execution_intent(approved, directory, sorted(bindings), _follow_up_guard(approved),
                                    verify_selection=verify_selection)
    admitted = reserve_pool_cohort(AdmissionCandidate(evidence, estimates, assessment, bindings),
        claim_adapter=approved.claim_adapter, admission_nonce=approved.binding_sha256, live_revalidate=revalidate)
    directory.write("admission.json", encode(admitted.receipt))
    require(admitted.admitted, "The original pool Beads claims were not admitted.")
    return admitted, packets


def _require_packet_budget(approved, packets):
    calibration = approval.calibration_limits(approved)
    productive = approved._scope["productive_limits"]
    for key in ("tool_calls", "runtime_seconds"):
        total = sum(packet["hard_budget"][key] for packet in packets)
        require(0 < total <= productive[key] and total + calibration[key] <= approved.limits[key],
                "The approved aggregate allowance cannot cover the productive and calibration phases.")
    require(approved.limits["sessions"] == len(packets) + calibration["sessions"],
            "The signed pool session allowance changed.")


class RegisteredContainedPoolHost:
    """Effect-bearing host for exactly one signed ordinary pool request."""

    def __init__(self, approved):
        require(type(approved) is ApprovedOrdinaryPool, "The exact approved ordinary pool is required.")
        self._approved = approved

    def queue_worker_withdrawal(self, child_id: str, *, request: dict | None = None) -> Path:
        """Queue one local decision against this already verified pool approval."""
        from cwo_core.native_pool_withdrawal_receipt import publish_withdrawal
        from cwo_core.supervision.registered_pool import ORDINARY_POOL_MODE

        approved = self._approved
        # A live worker may already have applied its approved write to the dispatch preimage.
        if request is not None:
            validate_structure(request)
            require(request["mode"] == "execute", "Worker withdrawal requires the approved execute request.")
            require(request["pool_id"] == approved.root.name and request["workers"] == list(approved.children),
                    "The request must select the exact signed pool cohort in order.")
        approved.require_current()
        return publish_withdrawal(approved.root / ORDINARY_POOL_MODE / "control", pool_id=approved.pool_id,
                                  approval_sha256=approved.binding_sha256, child_id=child_id)

    def run(self, request):
        structural = validate_structure(request)
        approved = self._approved
        approved.validate(request)
        if request["mode"] == "validate-only":
            return {**structural, "authority_validated": True}
        from registered_pool_ordinary_runtime import (
            build_registered_contained_pool_packet,
            require_ordinary_runtime_source,
            retain_tool_build,
            run_registered_contained_pool,
        )

        require_ordinary_runtime_source(approved)
        with PrivateDirectory.open(approved.root) as directory:
            require(directory.contains("execution-intent.json") is False, "The original pool approval was already used.")
            admission, packets = _admit(approved, directory, build_registered_contained_pool_packet)
        result = run_registered_contained_pool(approved, admission, packets=packets)
        if result.get("accepted") is True and result.get("state") == "ACCEPTED":
            handoff = result["manual_review_handoff"] = {"released": []}
            try:
                if any(child.findings_report for child in approved.children.values()):
                    from registered_findings_review import handoff_findings

                    handoff_findings(approved, admission, result, handoff)
                else:
                    for claim in admission.receipt["claims"]:
                        bead_id = handoff["unconfirmed"] = claim["bead_id"]
                        approved.require_current(resolve_database=True)
                        admission.claim_adapter.release_owned_for_review(bead_id, expected_pre_show_sha256=claim["post_show_sha256"])
                        handoff["released"].append(bead_id)
                        del handoff["unconfirmed"]
                    for child in approved.children.values():
                        if child.tool_run is not None:
                            handoff["tool_build_sha256"] = retain_tool_build(approved, child, result)
            except (OSError, ValueError, SystemExit, native_live_availability.NativeLiveUnavailable) as exc:
                handoff["error"] = str(exc)
                result["accepted"] = False
        return {**result, "execution_route": CONTAINED_EXECUTION_ROUTE, "evidence_directory": str(approved.root)}


def read_pool_approval(project: Path, pool_id: str) -> tuple[Path, host_records.HostRecordStore, dict, bytes, approval.PoolSignatureCheck]:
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
    scope_mismatch = "The signed pool belongs to another project or Beads database."
    require(type(scope) is dict and scope.get("pool_id") == pool_id and scope.get("project") == str(project), scope_mismatch)
    original_database = scope.get("database")
    if original_database != database and type(original_database) is dict:
        original_digest = original_database.get("sha256")
        if is_sha256(original_digest) and original_database == {**database, "sha256": original_digest}:
            raise ValueError("The signed pool's Beads storage identity does not match. If you restored this project's Beads "
                             "database, confirm that Beads selects the intended database, then submit a fresh "
                             "cwo-delegation.authorize_pool request in cwo-codex from the original checkout.")
    require(original_database == database, scope_mismatch)
    signature = bind_pool_signature(store, project, database["sha256"], scope, envelope["directive"])
    return root, store, envelope, raw, signature


def open_approved_pool(project, pool_id):
    """Resolve caller IDs only within the installed controller's private store."""
    root, store, envelope, raw, signature = read_pool_approval(project, pool_id)
    scope = envelope["manifest"]
    _verify(scope, envelope["directive"], signature, datetime.now().timestamp(),
            configure_selection=configure_assignment_model_catalog)
    require(scope["scope"] != approval.HOST_TOOL_SCOPE, "Run this approval through cwo run-tool.")
    return RegisteredContainedPoolHost(ApprovedOrdinaryPool(_ISSUER, root, store, envelope, raw, signature))
