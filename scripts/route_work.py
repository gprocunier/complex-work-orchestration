#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from typing import Any

from cwo_core.errors import CWOError
from cwo_core.risk_features import add_risk_narrowing_arguments, refuse_risk_narrowing_arguments
from cwo_core.routing import classify_work, experts_with_required, unmet_required_experts
from cwo_core.types import RouteResult
from cwo_core.util import read_text_segments
from cwo_core.waivers import add_waiver_reason_argument, require_waiver_reason
from cwo_core.work_sizing import WORK_KINDS
from model_catalog_startup import configure_cli_model_catalog

from routing_cli_options import (
    DISCLOSURE_ESCALATION_HELP,
    add_beads_context_depth_argument,
    add_operative_route_arguments,
    add_task_routing_arguments,
    routing_options,
)


def json_route(route: RouteResult, *, include_catalog: bool) -> dict[str, Any]:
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
    result["ranked_executors"] = [
        {key: executor[key] for key in executor_fields if key in executor}
        for executor in route["ranked_executors"]
    ]
    return result


def _print_task(route: dict[str, object]) -> None:
    print(f"Task class: {route['task_class']}")
    if route.get("work_kind"):
        print(f"Work kind: {route['work_kind']}")
    if route.get("worker_model_role"):
        print(f"Worker: {route['worker_model_role']} at {route['worker_reasoning_effort']} effort")


def print_human(route: dict[str, object], top_n: int) -> None:
    print(f"Route: {route['route']}")
    _print_task(route)
    print(f"Risk: {route['risk_level']}")
    print(f"Data sensitivity: {route['data_sensitivity']}")
    print(f"Data sensitivity source: {route.get('data_sensitivity_source')}")
    print(f"Data sensitivity heuristic: {route.get('data_sensitivity_heuristic')}")
    print(f"Dispatch sensitivity: {route['dispatch_sensitivity']}")
    print(f"Share boundary: {route['share_boundary']}")
    print(f"Execution environment: {route.get('execution_environment')}")
    if route.get("project_manager_executor"):
        print(f"Project manager executor: {route.get('project_manager_executor')}")
    if route.get("primary_architect_executor"):
        print(f"Primary architect executor: {route.get('primary_architect_executor')}")
    if route.get("architecture_counter_review_executor"):
        print(f"Architecture counter-review executor: {route.get('architecture_counter_review_executor')}")
    print(f"Recommended executor: {route['recommended_executor']}")
    print(f"Provider conflict detected: {route.get('provider_conflict_detected')}")
    conflicts = route.get("provider_conflict_domains") or []
    if conflicts:
        print(f"Provider conflict domains: {', '.join(str(item) for item in conflicts)}")
    print(f"Peer review required: {route.get('peer_review_required')}")
    print(f"Peer review count: {route.get('peer_review_count')}")
    synthesis = route.get("model_synthesis") if isinstance(route.get("model_synthesis"), dict) else {}
    if synthesis:
        print(f"Model synthesis: {synthesis.get('recommended_mode')} active={synthesis.get('active')}")
        if synthesis.get("provider_conflict_flags"):
            print(f"Model synthesis provider flags: {len(synthesis.get('provider_conflict_flags', []))}")
    print(f"Zero-trust consensus required: {route.get('zero_trust_consensus_required')}")
    if route.get("zero_trust_consensus_required"):
        print(f"Zero-trust minimum domains: {route.get('zero_trust_minimum_independent_domains')}")
        for reason in route.get("zero_trust_consensus_trigger_reasons", []):  # type: ignore[assignment]
            print(f"- zero-trust trigger: {reason}")
    print(f"Beads context depth: {route.get('beads_context_depth')}")
    print(f"Beads context source: {route.get('beads_context_depth_source')}")
    print(f"External contract allowed: {route['external_contract_allowed']}")
    print(f"Local worker allowed: {route['local_worker_allowed']}")
    print(f"Prefer local worker: {route['prefer_local_worker']}")
    if route.get("local_profile"):
        print(f"Local profile: {route['local_profile']}")
    if route.get("requested_architecture_critic_executors"):
        print(
            "Requested architecture critics: "
            + ", ".join(str(item) for item in route.get("requested_architecture_critic_executors", []))
        )
        print(f"Architecture review complexity: {route.get('architecture_review_complexity')}")
        print(f"Claude architecture effort: {route.get('claude_architecture_effort')}")
    print(f"Has external expert contracts: {route.get('has_external_expert_contracts')}")
    print(f"Has local worker contracts: {route.get('has_local_worker_contracts')}")
    print(f"Editor gate required: {route.get('editor_gate_required')}")
    if route.get("editor_gate_experts"):
        print(f"Editor gate experts: {', '.join(str(item) for item in route.get('editor_gate_experts', []))}")
    print(f"Evaluator required: {route['evaluator_required']}")
    print(f"Architect adjudication required: {route['architect_adjudication_required']}")

    operative = route.get("operative_route") if isinstance(route.get("operative_route"), dict) else {}
    if operative:
        print("\nOperative route:")
        print(f"- Primary model: {operative.get('primary_model')}")
        print(f"- Spark availability: {operative.get('availability_status')}")
        _print_operative_worker(operative)
        print(f"- Selection source: {operative.get('selection_source') or 'none'}")
        print(f"- Dispatch authorized: {operative.get('dispatch_authorized')}")
        if operative.get("stop_reason"):
            print(f"- Stop reason: {operative.get('stop_reason')}")
        fallback = operative.get("fallback") if isinstance(operative.get("fallback"), dict) else {}
        if fallback.get("decision_required"):
            print(f"- Recommended fallback: {fallback.get('recommended_model') or 'Wait for Spark'}")
            print(f"- Recommendation reason: {fallback.get('recommendation_reason')}")
            for candidate in fallback.get("candidates", []):
                state = "eligible" if candidate.get("eligible") else "excluded"
                reasons = candidate.get("inclusion_reasons") if candidate.get("eligible") else candidate.get("exclusion_reasons")
                print(f"  - {candidate.get('model')}: {state}; {', '.join(str(item) for item in reasons or [])}")
            print("- Explicit fallback choice required:")
            for option in fallback.get("options", []):
                print(f"  - {option.get('label')}: {option.get('description')}")

    critic = route.get("critic_route") if isinstance(route.get("critic_route"), dict) else {}
    peer = route.get("peer_review_route") if isinstance(route.get("peer_review_route"), dict) else {}
    if critic:
        print(f"Critic route is evidence-only: {critic.get('evidence_only')}")
    if peer:
        print(f"Peer-review route is evidence-only: {peer.get('evidence_only')}")

    mixed_summary = [
        ("External experts", route.get("external_experts") or []),
        ("Local worker experts", route.get("local_worker_experts") or []),
        ("Internal experts", route.get("internal_experts") or []),
        ("Acceptance required experts", route.get("acceptance_required_experts") or []),
    ]
    for title, experts in mixed_summary:
        if experts:
            print(f"{title}: {', '.join(str(item) for item in experts)}")

    hard_stops = route.get("hard_stops") or []
    if hard_stops:
        print("\nHard stops:")
        for stop in hard_stops:  # type: ignore[assignment]
            print(f"- {stop}")

    critic_contracts = route.get("architecture_critic_contracts") or []
    if critic_contracts:
        print("\nArchitecture critic contracts:")
        for contract in critic_contracts:  # type: ignore[assignment]
            print(
                f"- {contract.get('executor')} provider={contract.get('provider_key')} "
                f"command={contract.get('manual_command', 'manual dispatch')}"
            )

    print("\nRanked experts:")
    shown = experts_with_required(route, top_n)  # risk-required experts are listed even past --top-n
    for expert in shown:
        selected = expert.get("selected_executor", {})
        executor = expert.get("recommended_executor") or selected.get("key") or "unknown"
        external = selected.get("external")
        violations = "; ".join(expert.get("executor_policy_violations", [])) or "none"
        print(
            f"- {expert['name']} score={expert['score']} label={expert['job_description_label']} "
            f"executor={executor} external={external} provider={selected.get('provider_key')} violations={violations}"
        )

    for item in unmet_required_experts(route, list(route.get("ranked_experts") or [])):  # type: ignore[arg-type]
        print(f"- UNMET required expert {item['expert']}: {item['reason']}")

    print("\nRanked executors:")
    for executor in route.get("ranked_executors", [])[:top_n]:  # type: ignore[index]
        violations = "; ".join(executor.get("policy_violations", [])) or "none"
        print(
            f"- {executor['key']} score={executor['score']} mode={executor['dispatch_mode']} "
            f"provider={executor.get('provider_key')} violations={violations}"
        )

    labels = route.get("guard_labels", [])
    if labels:
        print("\nContract labels:")
        print(",".join(labels))  # type: ignore[arg-type]


def _print_operative_worker(operative: dict[str, Any]) -> None:
    print(f"- Selected model: {operative.get('selected_model') or 'none'}")
    if operative.get("reasoning_effort"):
        print(f"- Reasoning effort: {operative['reasoning_effort']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Classify work against orchestration policy and rank experts/executors.")
    parser.add_argument("text", nargs="*", help="Task text to classify.")
    parser.add_argument("--file", help="Read task text from a file.")
    parser.add_argument("--external-ok", action="store_true", help="User has opted in to third-party contracting.")
    parser.add_argument("--allow-disclosure-escalation", action="store_true", help=DISCLOSURE_ESCALATION_HELP)
    add_task_routing_arguments(parser)
    parser.add_argument("--work-kind", choices=WORK_KINDS, help="Declare the assignment's required output.")
    add_beads_context_depth_argument(parser)
    parser.add_argument("--top-n", type=int, default=5)
    add_operative_route_arguments(parser)
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--include-catalog", action="store_true", help="Include full expert and executor details in JSON.")
    add_waiver_reason_argument(parser)
    parser.add_argument("--current-authority", help="Trusted task-fit and allocation evidence JSON for current routing.")
    add_risk_narrowing_arguments(parser)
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
            work_kind=args.work_kind,
            **routing_options(args),
        )
    except CWOError as exc:
        raise SystemExit(str(exc))
    if args.json:
        print(json.dumps(json_route(route, include_catalog=args.include_catalog), indent=2, sort_keys=True))
    else:
        print_human(route, args.top_n)


if __name__ == "__main__":
    main()
