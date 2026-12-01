"""Render a compact attempt table from independently collected results."""

import argparse
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AttemptReport:
    pair: int
    arm: str
    run_id: str
    outcome: str
    qualified_delivery: bool | None
    groups_passed: int | None
    groups_required: int | None
    critical_defects: tuple[str, ...] = ()
    false_completion: bool | None = None
    withheld: bool | None = None
    regressions: tuple[str, ...] = ()
    restart_1: str | None = None
    restart_2: str | None = None
    handoff_passed: bool | None = None
    operator_active_seconds: float | None = None
    workflow_seconds: float | None = None
    transfer_seconds: float | None = None
    approval_wait_seconds: float | None = None
    handoff_seconds: float | None = None
    usage_estimate: str | None = None
    usage_by_model: str | None = None
    escalations_and_rework: str | None = None
    reusable_tools: int | None = None
    deterministic_work: str | None = None
    roster: str | None = None
    runtime_sha256: str | None = None
    source_sha256: str | None = None
    exceptions: tuple[str, ...] = ()


def _cell(value: object) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _time(seconds: float | None) -> str:
    return "Unknown" if seconds is None else f"{seconds:.1f} s"


def _cells(row: AttemptReport) -> tuple[object, ...]:
    groups = (
        None
        if row.groups_passed is None or row.groups_required is None
        else f"{row.groups_passed}/{row.groups_required}"
    )
    recovery = f"{row.restart_1 or 'Unknown'} / {row.restart_2 or 'Unknown'}"
    timing = " / ".join(
        _time(value)
        for value in (
            row.workflow_seconds,
            row.transfer_seconds,
            row.approval_wait_seconds,
        )
    )
    handoff = f"{_cell(row.handoff_passed)} / {_time(row.handoff_seconds)}"
    tools = f"{_cell(row.reusable_tools)} / {row.deterministic_work or 'Unknown'}"
    empty_group = "None observed" if row.groups_passed is not None else "Unknown"
    return (
        "Pilot" if row.pair == 0 else row.pair,
        row.arm,
        row.run_id,
        row.outcome,
        row.qualified_delivery,
        groups,
        ", ".join(row.critical_defects) or empty_group,
        row.false_completion,
        row.withheld,
        ", ".join(row.regressions) or empty_group,
        recovery,
        handoff,
        _time(row.operator_active_seconds),
        timing,
        row.usage_estimate,
        row.usage_by_model,
        row.escalations_and_rework,
        tools,
        row.roster,
        f"{row.runtime_sha256 or 'Unknown'} / {row.source_sha256 or 'Unknown'}",
        ", ".join(row.exceptions) or "None recorded",
    )


def render_report(
    attempts: Iterable[AttemptReport], *, notes: Iterable[str] = ()
) -> str:
    columns = (
        "Pair",
        "Arm",
        "Attempt",
        "Outcome",
        "Qualified",
        "Passed",
        "Critical defects",
        "False completion",
        "Withheld",
        "Regressed groups",
        "Restarts 1 / 2",
        "Handoff / time",
        "Operator active",
        "Workflow / transfer / approval wait",
        "Observed usage and estimate",
        "Usage by model",
        "Escalations and rework",
        "Correct reusable tools / deterministic work",
        "Roster",
        "Runtime / source SHA-256",
        "Exceptions",
    )
    lines = [
        "# Long-horizon evaluation",
        "",
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    lines.extend(
        "| " + " | ".join(_cell(value) for value in _cells(attempt)) + " |"
        for attempt in attempts
    )
    lines.extend(
        ("", "Cost figures are estimates at the frozen rates for the observed usage.")
    )
    recorded = tuple(notes)
    if recorded:
        lines.extend(("", "## Campaign notes", ""))
        lines.extend(f"- {note}" for note in recorded)
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results",
        type=Path,
        help="JSON with an attempts array and optional campaign notes",
    )
    args = parser.parse_args()
    inputs = json.loads(args.results.read_text())
    print(
        render_report(
            (AttemptReport(**item) for item in inputs["attempts"]),
            notes=inputs.get("notes", ()),
        ),
        end="",
    )


if __name__ == "__main__":
    main()
