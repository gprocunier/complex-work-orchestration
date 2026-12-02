"""Plan implementation by the current lead using the existing work-size policy."""

from __future__ import annotations

import json
import re
from typing import Any

from .model_identities import resolve_model
from .path_contract import path_components
from .risk_features import assessed_texts, normalized_tokens
from .work_sizing import REFINEMENT_LINEAGE_FIELDS, canonical_work_estimate_sha256, evaluate_work_estimate


_WORKER_OR_ISOLATION = re.compile(
    r"\b(?:delegat(?:e|ion)|workerbees?|subagents?|contractors?|parallel|"
    r"isolat(?:e|ed|ion)|containment|sandbox(?:ed)?|worktree)\b"
    r"|\b(?:use|launch|assign|spawn|dispatch|recruit)\b.{0,60}\bworkers?\b"
)
_DISPATCH_ONLY_STOPS = {"current-authority-missing", "native_precommit_containment"}
_SPECIAL_OBLIGATIONS = (
    "architect_adjudication_required", "blocking_review_required", "editor_gate_required",
    "evaluator_required", "sabotage_review_required", "zero_trust_consensus_required", "provider_conflict_detected",
    "architecture_critic_contracts", "requested_architecture_critic_executors",
    "acceptance_required_experts", "external_opt_in", "local_worker_allowed",
    "prefer_local_worker", "disclosure_escalation_approved",
)


def _has_special_obligation(route: dict[str, Any]) -> bool:
    assessment = route["risk_assessment"]
    operative = route["operative_route"]
    synthesis = route["model_synthesis"]
    checks = (
        route["route"] != "internal-worker",
        route["execution_environment"] != "connected-codex",
        route["risk_level"] not in {"low", "medium"},
        route["data_sensitivity"] not in {"public", "redacted", "internal"},
        route["share_boundary"] != "no-outside-sharing",
        bool(assessment.get("features") or assessment.get("prefix_floor")),
        bool(assessment.get("required_experts") or assessment.get("unmet_required_experts")),
        bool(set(route["hard_stops"]) - _DISPATCH_ONLY_STOPS),
        operative.get("stop_reason") not in _DISPATCH_ONLY_STOPS,
        bool(synthesis.get("active") or synthesis.get("recommended_mode") == "recommended"),
        any(route.get(field) for field in _SPECIAL_OBLIGATIONS),
    )
    return any(checks)


def _valid_paths(write_paths: list[str], paths: list[str]) -> bool:
    if not write_paths or sorted(write_paths) != sorted(set(paths)):
        return False
    return all(
        path.isprintable() and "\\" not in path and path_components(path) == tuple(path.split("/"))
        for path in write_paths
    )


def _bounded_coding_estimate(estimate: dict[str, Any]) -> bool:
    flags = estimate["semantic_estimate"]
    # The historic "spark" bucket is the current sizing policy's unsplit workload result.
    # It is not an executor selection and is never exported as one by this planner.
    return all((
        estimate["task_class"] == "bounded-implementation",
        estimate["fit_mode"] == "semantic",
        estimate["route"] == "spark",
        not estimate["hard_gate_reasons"],
        not estimate["protected_surface_matches"],
        bool(estimate["acceptance_checks"]),
        flags["expected_mutations"] > 0,
        flags["estimated_diff_p90"] > 0,
        not any(flags[key] for key in ("self_hosting_risk", "live_control_risk", "policy_surfaces")),
    ))


def plan_direct_lead(
    source: dict[str, Any], *, text: str, segments: list[str] | None, paths: list[str],
    route: dict[str, Any], level: str, alternate_plan_requested: bool,
) -> dict[str, Any]:
    """Return an implementation recommendation with no effect or acceptance authority."""
    if _has_special_obligation(route):
        return {"mode": "standard", "reason": "The policy route or risk assessment requires ordinary planning."}
    if alternate_plan_requested or level != "in-thread" or any(
        _WORKER_OR_ISOLATION.search(" ".join(normalized_tokens(item))) for item in assessed_texts(text, segments)
    ):
        return {"mode": "standard", "reason": "The task calls for delegation, isolation or a different planning route."}
    try:
        estimate = evaluate_work_estimate(source)
    except ValueError:
        return {"mode": "standard", "reason": "The lead work estimate did not validate."}
    if not _same_coding_task(estimate, text, paths):
        return {"mode": "standard", "reason": "The estimate must cover the exact coding task, lead model and scoped write paths."}
    if not _bounded_coding_estimate(estimate):
        return {"mode": "standard", "reason": "The estimate did not establish bounded single-session coding fit."}
    return {
        "mode": "direct-lead",
        "reason": "Sizing fits a single lead session and the task has no worker or isolation requirement.",
        "write_paths": estimate["write_paths"],
        "work_estimate_sha256": canonical_work_estimate_sha256(estimate),
    }


def _same_coding_task(estimate: dict[str, Any], text: str, paths: list[str]) -> bool:
    return all((
        estimate.get("estimate_contract_version") == 2,
        estimate.get("work_kind") in {"code", "patch", "whole-file"},
        estimate["requested_model"] == resolve_model("sol"),
        estimate["primary_outcome"] == text,
        not any(key in estimate for key in REFINEMENT_LINEAGE_FIELDS),
        _valid_paths(estimate["write_paths"], paths),
    ))


def direct_lead_prompt(plan: dict[str, Any], text: str, *, questions: list[dict[str, str]]) -> str:
    scope = json.dumps(plan["write_paths"], ensure_ascii=False)
    blocks = [
        text,
        f"Create or update one Beads task for this work and record the decision before implementation. {plan['reason']} "
        f"Retain the supplied estimate and the recomputed work estimate SHA-256 ({plan['work_estimate_sha256']}).",
        "Record the requirement baseline before editing. Implement the scoped change in this session "
        f"using the lead's existing permissions and the planned paths {scope}.",
        "Run the baseline acceptance checks and capture the exact candidate with test evidence. "
        "Post the delivery as pending-acceptance. Have an independent reviewer check the bound candidate and baseline "
        "and record the decision using accept-delivery from the authorized foreground. Follow the existing "
        "hand-delivery procedure in references/run-readiness.md.",
        "Replan before continuing if scope, risk or isolation needs change.",
    ]
    blocks.extend(f"Resolve before execution. {item['question']} Default guidance. {item['default']}" for item in questions)
    return "\n\n".join(blocks)
