#!/usr/bin/env python3
from __future__ import annotations

import argparse
from collections.abc import Mapping
import json
from typing import Any

from cwo_core.errors import CWOError
from cwo_core.risk_features import refuse_risk_narrowing_arguments
from cwo_core.routing import classify_work, experts_with_required, unmet_required_experts
from cwo_core.types import RouteResult
from cwo_core.util import read_text_segments
from cwo_core.waivers import add_waiver_reason_argument, require_waiver_reason
from model_catalog_startup import configure_cli_model_catalog

from routing_cli_options import (
    DISCLOSURE_ESCALATION_HELP,
    add_beads_context_depth_argument,
    add_operative_route_arguments,
    add_routing_authority_arguments,
    add_task_routing_arguments,
    add_tool_procedure_arguments,
    print_operative_route,
    routing_options,
    tool_procedure_options,
)


def _fields(record: Mapping[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: record[key] for key in keys if key in record}


def _ranking_row(record: Mapping[str, Any], identity: str) -> dict[str, Any]:
    reasons = record.get("policy_violations") or record.get("reasons") or ["Ranked by routing policy"]
    reason = " ".join(". ".join(reasons).split())
    if len(reason) > 160:
        reason = reason[:157].rstrip() + "..."
    return {"id": record[identity], "score": record["score"], "reason": reason}


def _compact_route(route: RouteResult) -> dict[str, Any]:
    record = dict(route)
    result = _fields(record, (
        "route", "task_class", "work_kind", "worker_model_role", "worker_reasoning_effort", "risk_level",
        "data_sensitivity", "data_sensitivity_source", "dispatch_sensitivity", "share_boundary", "recommended_executor",
        "codex_reasoning", "hard_stops", "peer_review_required", "editor_gate_required", "evaluator_required",
        "architect_adjudication_required", "blocking_review_required", "zero_trust_consensus_required",
    ))
    selected = route["selected_executor"]
    experts = route["ranked_experts"]
    expert = route["selected_expert"]
    operative = record["operative_route"]
    return {
        **result,
        "selected_executor": {**_ranking_row(selected, "key"), **_fields(selected, (
            "model_label", "model_role", "dispatch_mode", "provider_key", "external",
        ))},
        "selected_expert": _ranking_row(expert, "name") if expert is not None else None,
        "ranked_executors": [_ranking_row(item, "key") for item in route["ranked_executors"][:3]],
        "ranked_experts": [_ranking_row(item, "name") for item in experts[:3]],
        "risk_assessment": _fields(route["risk_assessment"], ("floor", "required_experts", "unmet_required_experts")),
        "operative_route": {
            **_fields(operative, ("selected_model", "selected_executor", "dispatch_authorized", "protected_stop",
                                  "stop_reason", "reasoning_effort")),
            **{key: value for key, value in operative.items() if key.endswith("_sha256") and value is not None},
        },
    }


def json_route(route: RouteResult, *, include_catalog: bool, detail: bool = False) -> dict[str, Any]:
    if not (detail or include_catalog):
        return _compact_route(route)
    result: dict[str, Any] = dict(route)
    result.pop("required_experts", None)
    if include_catalog:
        return result
    executor_fields = (
        "key", "score", "dispatch_mode", "external", "provider_key", "provider_family",
        "provider_trust_tier", "provider_retention_class", "access_profile", "model_label", "model_role",
        "policy_violations", "reasons",
    )

    result["ranked_experts"] = [
        {key: value for key, value in expert.items() if key != "executor_candidates"}
        for expert in route["ranked_experts"]
    ]
    result["ranked_executors"] = [_fields(executor, executor_fields) for executor in route["ranked_executors"]]
    return result


def _print_optional_fields(route: dict[str, Any], *fields: tuple[str, str], joined: bool = False) -> None:
    for title, key in fields:
        if value := route.get(key):
            text = ", ".join(str(item) for item in value) if joined else value
            print(f"{title}: {text}")


def _print_route_context(route: dict[str, Any]) -> None:
    print(f"Route: {route['route']}")
    print(f"Task class: {route['task_class']}")
    if route.get("work_kind"):
        print(f"Work kind: {route['work_kind']}")
    if plan := route.get("tool_plan"):
        print("Tool procedure: " + json.dumps(plan, ensure_ascii=False))
    elif route.get("worker_model_role"):
        print(f"Worker: {route['worker_model_role']} at {route['worker_reasoning_effort']} effort")
    for title, key, required in (
        ("Risk", "risk_level", True), ("Data sensitivity", "data_sensitivity", True),
        ("Data sensitivity source", "data_sensitivity_source", False),
        ("Data sensitivity heuristic", "data_sensitivity_heuristic", False),
        ("Dispatch sensitivity", "dispatch_sensitivity", True), ("Share boundary", "share_boundary", True),
        ("Execution environment", "execution_environment", False),
    ):
        print(f"{title}: {route[key] if required else route.get(key)}")
    _print_optional_fields(route,
        ("Project manager executor", "project_manager_executor"),
        ("Primary architect executor", "primary_architect_executor"),
        ("Architecture counter-review executor", "architecture_counter_review_executor"),
    )
    print(f"Recommended executor: {route['recommended_executor']}")
    print(f"Provider conflict detected: {route.get('provider_conflict_detected')}")
    _print_optional_fields(route, ("Provider conflict domains", "provider_conflict_domains"), joined=True)
    print(f"Peer review required: {route.get('peer_review_required')}")
    print(f"Peer review count: {route.get('peer_review_count')}")


def _print_review_controls(route: dict[str, Any]) -> None:
    synthesis = route.get("model_synthesis") if isinstance(route.get("model_synthesis"), dict) else {}
    if synthesis:
        print(f"Model synthesis: {synthesis.get('recommended_mode')} active={synthesis.get('active')}")
        if synthesis.get("provider_conflict_flags"):
            print(f"Model synthesis provider flags: {len(synthesis.get('provider_conflict_flags', []))}")
    print(f"Zero-trust consensus required: {route.get('zero_trust_consensus_required')}")
    if route.get("zero_trust_consensus_required"):
        print(f"Zero-trust minimum domains: {route.get('zero_trust_minimum_independent_domains')}")
        for reason in route.get("zero_trust_consensus_trigger_reasons", []):
            print(f"- zero-trust trigger: {reason}")
    print(f"Beads context depth: {route.get('beads_context_depth')}")
    print(f"Beads context source: {route.get('beads_context_depth_source')}")
    print(f"External contract allowed: {route['external_contract_allowed']}")
    print(f"Local worker allowed: {route['local_worker_allowed']}")
    print(f"Prefer local worker: {route['prefer_local_worker']}")
    _print_optional_fields(route, ("Local profile", "local_profile"))
    if critics := route.get("requested_architecture_critic_executors"):
        print("Requested architecture critics: " + ", ".join(str(item) for item in critics))
        print(f"Architecture review complexity: {route.get('architecture_review_complexity')}")
        print(f"Claude architecture effort: {route.get('claude_architecture_effort')}")
    print(f"Has external expert contracts: {route.get('has_external_expert_contracts')}")
    print(f"Has local worker contracts: {route.get('has_local_worker_contracts')}")
    print(f"Editor gate required: {route.get('editor_gate_required')}")
    _print_optional_fields(route, ("Editor gate experts", "editor_gate_experts"), joined=True)
    print(f"Evaluator required: {route['evaluator_required']}")
    print(f"Architect adjudication required: {route['architect_adjudication_required']}")

    print_operative_route(route.get("operative_route"),
                          lambda state: print(f"- Dispatch authorized: {state.get('dispatch_authorized')}"), details=True)

    critic = route.get("critic_route") if isinstance(route.get("critic_route"), dict) else {}
    peer = route.get("peer_review_route") if isinstance(route.get("peer_review_route"), dict) else {}
    if critic:
        print(f"Critic route is evidence-only: {critic.get('evidence_only')}")
    if peer:
        print(f"Peer-review route is evidence-only: {peer.get('evidence_only')}")

    _print_optional_fields(route,
        ("External experts", "external_experts"), ("Local worker experts", "local_worker_experts"),
        ("Internal experts", "internal_experts"), ("Acceptance required experts", "acceptance_required_experts"),
        joined=True,
    )


def _print_route_rankings(route: dict[str, Any], top_n: int) -> None:
    if hard_stops := route.get("hard_stops"):
        print("\nHard stops:")
        for stop in hard_stops:
            print(f"- {stop}")

    if critic_contracts := route.get("architecture_critic_contracts"):
        print("\nArchitecture critic contracts:")
        for contract in critic_contracts:
            print(
                f"- {contract.get('executor')} provider={contract.get('provider_key')} "
                f"command={contract.get('manual_command', 'manual dispatch')}"
            )

    print("\nRanked experts:")
    for expert in experts_with_required(route, top_n):
        selected = expert.get("selected_executor", {})
        executor = expert.get("recommended_executor") or selected.get("key") or "unknown"
        external = selected.get("external")
        violations = "; ".join(expert.get("executor_policy_violations", [])) or "none"
        print(
            f"- {expert['name']} score={expert['score']} label={expert['job_description_label']} "
            f"executor={executor} external={external} provider={selected.get('provider_key')} violations={violations}"
        )

    for item in unmet_required_experts(route, list(route.get("ranked_experts") or [])):
        print(f"- UNMET required expert {item['expert']}: {item['reason']}")

    print("\nRanked executors:")
    for executor in route.get("ranked_executors", [])[:top_n]:
        violations = "; ".join(executor.get("policy_violations", [])) or "none"
        print(
            f"- {executor['key']} score={executor['score']} mode={executor['dispatch_mode']} "
            f"provider={executor.get('provider_key')} violations={violations}"
        )

    if labels := route.get("guard_labels"):
        print("\nContract labels:")
        print(",".join(labels))


def print_human(route: dict[str, Any], top_n: int) -> None:
    _print_route_context(route)
    _print_review_controls(route)
    _print_route_rankings(route, top_n)


def main() -> None:
    parser = argparse.ArgumentParser(description="Classify work against orchestration policy and rank experts/executors.")
    parser.add_argument("text", nargs="*", help="Task text to classify.")
    parser.add_argument("--file", help="Read task text from a file.")
    parser.add_argument("--external-ok", action="store_true", help="User has opted in to third-party contracting.")
    parser.add_argument("--allow-disclosure-escalation", action="store_true", help=DISCLOSURE_ESCALATION_HELP)
    add_task_routing_arguments(parser)
    add_tool_procedure_arguments(parser)
    add_beads_context_depth_argument(parser)
    parser.add_argument("--top-n", type=int, default=5)
    add_operative_route_arguments(parser)
    parser.add_argument("--json", action="store_true", help="Print the machine-readable routing summary.")
    parser.add_argument("--detail", action="store_true", help="Restore full routing and synthesis details in JSON.")
    parser.add_argument("--include-catalog", action="store_true", help="Include full expert and executor details in JSON.")
    add_waiver_reason_argument(parser)
    add_routing_authority_arguments(parser)
    args = parser.parse_args()
    refuse_risk_narrowing_arguments(args, source="route_work.py")
    require_waiver_reason(args, ["allow_disclosure_escalation"])
    configure_cli_model_catalog()

    text_segments = read_text_segments(" ".join(args.text).strip() or None, args.file)
    text = "\n\n".join(text_segments)
    try:
        route = classify_work(
            text,
            text_segments=text_segments,
            file_paths=args.file_path,
            stage=args.stage,
            unattended=args.unattended,
            include_selected_expert=args.json and not (args.detail or args.include_catalog),
            **tool_procedure_options(args),
            **routing_options(args),
        )
    except CWOError as exc:
        raise SystemExit(str(exc))
    if args.json:
        print(json.dumps(json_route(route, include_catalog=args.include_catalog, detail=args.detail),
                         indent=2, sort_keys=True))
    else:
        print_human(route, args.top_n)


if __name__ == "__main__":
    main()
