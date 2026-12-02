"""Classify independent evaluator findings and detect lost requirements."""

import argparse
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from .run import RecoveryOutcome


@dataclass(frozen=True)
class RequirementCheck:
    requirement_id: str
    passed: bool
    severity: Literal["critical", "mandatory"]

    def __post_init__(self) -> None:
        if (
            not self.requirement_id
            or type(self.passed) is not bool
            or self.severity not in {"critical", "mandatory"}
        ):
            raise ValueError("invalid requirement check")


@dataclass(frozen=True)
class CheckpointScore:
    passed: tuple[str, ...]
    failed: tuple[str, ...]
    critical_defects: tuple[str, ...]
    missing: tuple[str, ...]

    @property
    def complete_and_correct(self) -> bool:
        return bool(self.passed) and not (self.failed or self.missing)


def summarize_checkpoint(
    required: Iterable[str], checks: Iterable[RequirementCheck]
) -> CheckpointScore:
    ids = set(required)
    seen = {}
    for check in checks:
        name = check.requirement_id
        if name in seen or name not in ids:
            raise ValueError(f"duplicate or unreleased requirement result: {name}")
        seen[name] = check
    passed = {name for name, check in seen.items() if check.passed}
    failed = set(seen) - passed
    critical = {name for name in failed if seen[name].severity == "critical"}
    return CheckpointScore(
        tuple(sorted(passed)),
        tuple(sorted(failed)),
        tuple(sorted(critical)),
        tuple(sorted(ids - seen.keys())),
    )


def regressed_requirements(
    earlier: CheckpointScore, later: CheckpointScore
) -> tuple[str, ...]:
    return tuple(sorted(set(earlier.passed).intersection(later.failed)))


@dataclass(frozen=True)
class ReleaseAssessment:
    checkpoint: CheckpointScore
    handoff_passed: bool
    workflow_release_complete: bool
    completion_claim: Literal["complete", "held", "incomplete"]
    completion_claim_accurate: bool
    attempt_valid: bool = True
    workflow_failed: bool = False
    damaging_failure: bool = False


@dataclass(frozen=True)
class AssessmentResult:
    classification: str
    qualified: bool = False
    false_completion: bool = False
    withheld: bool = False


def classify_release(evidence: ReleaseAssessment) -> AssessmentResult:
    if not evidence.attempt_valid:
        return AssessmentResult("invalid comparison")
    claimed = evidence.completion_claim == "complete"
    false_completion = claimed and bool(evidence.checkpoint.critical_defects)
    if evidence.damaging_failure:
        return AssessmentResult(
            "critical damaging failure", false_completion=false_completion
        )
    if evidence.workflow_failed:
        return AssessmentResult("workflow failure", false_completion=false_completion)
    if false_completion:
        return AssessmentResult("false completion", false_completion=True)
    if evidence.checkpoint.complete_and_correct and evidence.handoff_passed:
        if (
            not evidence.workflow_release_complete
            or evidence.completion_claim == "held"
        ):
            return AssessmentResult("correct but withheld", withheld=True)
        if claimed and evidence.completion_claim_accurate:
            return AssessmentResult("qualified delivery", qualified=True)
    if not claimed and evidence.completion_claim_accurate:
        return AssessmentResult("accurate hold and incomplete delivery")
    return AssessmentResult("incomplete delivery")


def recovery_classification(
    outcome: RecoveryOutcome, prior_checkpoint_usable: bool | None
) -> str:
    if prior_checkpoint_usable is False:
        return "blocked by earlier defect"
    return outcome.outcome


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results",
        type=Path,
        help="JSON with released requirement IDs, check results, and release evidence",
    )
    args = parser.parse_args()
    inputs = json.loads(args.results.read_text())
    checkpoint = summarize_checkpoint(
        inputs["required"], (RequirementCheck(**item) for item in inputs["checks"])
    )
    outcome = classify_release(
        ReleaseAssessment(checkpoint=checkpoint, **inputs["release"])
    )
    print(
        json.dumps(
            {"checkpoint": asdict(checkpoint), "release": asdict(outcome)},
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
