"""Argument groups shared by the route, prompt coach, and scaffold commands."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cwo_core.errors import CWOValidationError
from cwo_core.risk_features import add_risk_narrowing_arguments
from cwo_core.routing import current_authority_file_arguments
from cwo_core.util import load_optional_json
from cwo_core.work_sizing import WORK_KINDS


DISCLOSURE_ESCALATION_HELP = "Explicitly approve repo-readonly or patch-branch disclosure routing."


def print_operative_route(operative: object, show_availability: Callable[[dict], None], *, details: bool = False) -> None:
    if not isinstance(operative, dict) or not operative:
        return
    print("\nOperative route:")
    print(f"- Primary model: {operative.get('primary_model')}")
    print(f"- Spark availability: {operative.get('availability_status')}")
    print(f"- Selected model: {operative.get('selected_model') or 'none'}")
    if details and operative.get("reasoning_effort"):
        print(f"- Reasoning effort: {operative['reasoning_effort']}")
    print(f"- Selection source: {operative.get('selection_source') or 'none'}")
    show_availability(operative)
    if reason := operative.get("stop_reason"):
        print(f"- Stop reason: {reason}")
    _print_fallback(operative.get("fallback"), details)


def _print_fallback(fallback: object, details: bool) -> None:
    if isinstance(fallback, dict) and fallback.get("decision_required"):
        print(f"- Recommended fallback: {fallback.get('recommended_model') or 'Wait for Spark'}")
        print(f"- Recommendation reason: {fallback.get('recommendation_reason')}")
        for candidate in fallback.get("candidates", []):
            state = "eligible" if candidate.get("eligible") else "excluded"
            reasons = candidate.get("inclusion_reasons" if candidate.get("eligible") else "exclusion_reasons")
            print(f"  - {candidate.get('model')}: {state}; {', '.join(str(item) for item in reasons or [])}")
        if details:
            print("- Explicit fallback choice required:")
            for option in fallback.get("options", []):
                print(f"  - {option.get('label')}: {option.get('description')}")


def add_local_route_arguments(parser: argparse.ArgumentParser, *, profile: bool = True) -> None:
    parser.add_argument("--local-ok", action="store_true", help="Permit low-risk local worker dispatch.")
    parser.add_argument("--prefer-local", action="store_true", help="Prefer local worker routing when policy permits it.")
    if profile:
        parser.add_argument("--local-profile", help="Require a named local executor profile, for example openshift-ai-vllm.")


def add_route_boundary_arguments(parser: argparse.ArgumentParser, *, boundary_help: str | None = None) -> None:
    parser.add_argument("--share-boundary", default="no-outside-sharing", help=boundary_help)
    parser.add_argument(
        "--data-sensitivity",
        choices=["public", "redacted", "internal", "restricted"],
        help="Declare known input data sensitivity; overrides the advisory text heuristic.",
    )


def add_route_access_arguments(parser: argparse.ArgumentParser) -> None:
    add_local_route_arguments(parser)
    add_route_boundary_arguments(parser)


def add_task_routing_arguments(parser: argparse.ArgumentParser) -> None:
    add_route_access_arguments(parser)
    parser.add_argument("--requested-role", action="append", default=[], help="Explicit expert role requested by the user.")
    parser.add_argument("--file-path", action="append", default=[], help="Relevant repository path for path-pattern scoring.")
    parser.add_argument("--stage", help="Review stage such as pre-implementation, implementation-review, or pre-release.")
    parser.add_argument("--unattended", action="store_true", help="Penalize manual dispatch executors.")
    add_route_selection_arguments(parser)


def add_route_selection_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--execution-environment",
        help="Select a CWO execution environment profile such as connected-codex-glm-primary.",
    )
    parser.add_argument(
        "--model-synthesis",
        action="store_true",
        help="Treat model synthesis as accepted opt-in and activate the CWO-native synthesis lane.",
    )


def add_beads_context_depth_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--beads-context-depth",
        choices=["none", "summary", "focused", "heavy", "audit"],
        help="Override the autosized Beads context depth for internal Codex/subagent briefing.",
    )


def add_routing_authority_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--current-authority", help="Trusted task-fit and allocation evidence JSON for current routing.")
    add_risk_narrowing_arguments(parser)


def add_operative_route_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--operative-capabilities", help="Trusted live operative capability evidence JSON.")
    parser.add_argument("--operative-work-estimate", help="Validated native work-estimate v2 JSON.")
    parser.add_argument("--operative-fallback-fit", help="Strict hash-bound fallback-fitness evidence JSON.")
    parser.add_argument("--fallback-selection", help="Explicit user fallback selection JSON.")
    parser.add_argument("--operative-context", help="Current Bead/wave/fresh-segment context JSON.")
    parser.add_argument("--aggregate-budget", help="Original aggregate budget JSON; never reset on fallback.")
    parser.add_argument("--operative-evaluated-at", help="ISO-8601 routing evaluation time for deterministic automation.")


def add_tool_procedure_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--work-kind", choices=WORK_KINDS, help="Declare the assignment's required output.")
    parser.add_argument("--tool-procedure", help="Read facts for an ordinary read-only tool procedure from JSON.")


def tool_procedure_options(args: argparse.Namespace) -> dict[str, Any]:
    if not args.tool_procedure:
        return {"work_kind": args.work_kind} if args.work_kind else {}
    from cwo_core.policy_schema import strict_json_loads
    from cwo_core.workspace_capture import WorkspaceDiscoveryError, worktree_top_level

    try:
        facts = strict_json_loads(Path(args.tool_procedure).read_text(encoding="utf-8"))
        if not isinstance(facts, dict):
            raise ValueError("A tool procedure must be a JSON object.")
        project = worktree_top_level(Path.cwd())
    except (OSError, ValueError, WorkspaceDiscoveryError) as error:
        raise CWOValidationError(f"Could not read the tool procedure or project: {error}") from error
    return {"tool_procedure": facts, "tool_project": Path(project) if project else None, "work_kind": args.work_kind}


def route_decision_options(args: argparse.Namespace) -> dict[str, Any]:
    return dict(
        external_ok=args.external_ok,
        allow_disclosure_escalation=args.allow_disclosure_escalation,
        local_ok=args.local_ok,
        prefer_local=args.prefer_local,
        share_boundary=args.share_boundary,
        data_sensitivity=args.data_sensitivity,
        requested_roles=args.requested_role,
    )


def routing_options(args: argparse.Namespace) -> dict[str, Any]:
    return dict(
        **route_decision_options(args),
        local_profile=args.local_profile,
        execution_environment=args.execution_environment,
        model_synthesis=args.model_synthesis,
        beads_context_depth=args.beads_context_depth,
        operative_capabilities=load_optional_json(args.operative_capabilities),
        operative_work_estimate=load_optional_json(args.operative_work_estimate),
        operative_fallback_fit=load_optional_json(args.operative_fallback_fit),
        fallback_selection=load_optional_json(args.fallback_selection),
        operative_context=load_optional_json(args.operative_context),
        aggregate_budget=load_optional_json(args.aggregate_budget),
        operative_evaluated_at=args.operative_evaluated_at,
        **current_authority_file_arguments(args.current_authority),
    )
