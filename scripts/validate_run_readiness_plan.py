#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cwo_core.requirement_baseline import (
    BASELINE_RECORD_TYPE,
    RequirementBaselineError,
    criteria_by_id,
    load_record,
    required_criterion_ids,
    resolve_chain,
)

REQUIRED_TOP_LEVEL = [
    "plan_type",
    "version",
    "run_id",
    "beads_scope",
    "artifact_authority",
    "workstreams",
    "rubric",
    "criterion_evidence_matrix",
    "provider_provenance",
    "quarantine_rules",
    "boundary_negative_tests",
    "next_version_rail",
    "patrol_stopping_rule",
    "handoff_evidence_requirements",
    "adjudication_record",
]
REQUIRED_BOUNDARY_TEST_INPUTS = {
    "raw_comments",
    "secrets",
    "full_bead_json",
    "unauthorized_mutation_claim",
    "unsupported_command_execution_claim",
}
REQUIRED_PROJECTION_TYPES = {"run-sheet", "wrap-up-status", "next-version"}
ALLOWED_PROVIDER_PROVENANCE_CLASSES = {
    "internal",
    "external-contractor",
    "local-worker",
    "unknown",
}
ALLOWED_PROVIDER_DISPOSITIONS = {
    "primary",
    "salvage-only",
    "rejected",
    "quarantined",
    "not-used",
}
ALLOWED_BOUNDARY_EXPECTED_RESULTS = {"reject", "quarantine", "fail-closed"}
ALLOWED_NEXT_VERSION_REASONS = {
    "out-of-scope",
    "needs-credential",
    "needs-research",
    "hardening",
    "later-version",
    "blocked",
}
ALLOWED_ADJUDICATION_EVIDENCE_TYPES = {
    "beads-comment",
    "contractor-return",
    "evaluator-result",
    "synthesis-result",
    "validation-log",
}
REQUIRED_PATROL_EVIDENCE = {
    "ownership",
    "locking",
    "history",
    "failure_containment",
    "provider_neutral_execution",
}


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _indexed_rows(name: str, rows: list[Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for index, item in enumerate(rows):
        yield f"{name}[{index}]", _dict(item)


def _required_rows(
    errors: list[str], plan: dict[str, Any], name: str, expectation: str,
) -> Iterator[tuple[str, dict[str, Any]]]:
    rows = _list(plan.get(name))
    if not rows:
        errors.append(f"{name} must {expectation}")
    return _indexed_rows(name, rows)


def _require_strings(errors: list[str], prefix: str, item: dict[str, Any], *fields: str) -> None:
    errors.extend(f"{prefix}.{field} is required" for field in fields if not _nonempty_string(item.get(field)))


def _check_choice(errors: list[str], name: str, value: Any, allowed: set[str]) -> bool:
    if value in allowed:
        return True
    errors.append(f"{name} must be one of: " + ", ".join(sorted(allowed)))
    return False


def _report_missing(errors: list[str], expected: set[str], present: set[str], message: str) -> None:
    if missing := sorted(expected - present):
        errors.append(f"{message}: {', '.join(missing)}")


def validate_plan(plan: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for field in REQUIRED_TOP_LEVEL:
        if field not in plan:
            errors.append(f"missing required top-level field: {field}")

    if plan.get("plan_type") != "cwo-run-readiness-plan":
        errors.append("plan_type must be cwo-run-readiness-plan")
    if not isinstance(plan.get("version"), int) or isinstance(plan.get("version"), bool) or plan.get("version", 0) < 1:
        errors.append("version must be an integer greater than or equal to 1")
    if not _nonempty_string(plan.get("run_id")):
        errors.append("run_id is required")

    beads_scope = _dict(plan.get("beads_scope"))
    if beads_scope.get("canonical_source") != "beads":
        errors.append("beads_scope.canonical_source must be beads")
    _require_strings(errors, "beads_scope", beads_scope, "epic_id")
    _validate_artifact_authority(errors, _dict(plan.get("artifact_authority")))

    for prefix, workstream in _required_rows(errors, plan, "workstreams", "contain at least one workstream"):
        _require_strings(errors, prefix, workstream, "name", "owner", "exit_condition")
        for field in ("validation_refs", "handoff_evidence"):
            if not _list(workstream.get(field)):
                errors.append(f"{prefix}.{field} must not be empty")

    _validate_criterion_evidence(errors, plan)
    _validate_provenance_and_boundaries(errors, plan)
    _validate_handoff_evidence(errors, plan)
    _validate_adjudication_evidence(errors, _dict(plan.get("adjudication_record")))
    if "requirement_baseline" in plan:
        errors.extend(requirement_baseline_reference_errors(plan["requirement_baseline"]))
    return errors


def _validate_artifact_authority(errors: list[str], authority: dict[str, Any]) -> None:
    for field, expected in (
        ("canonical_source", "beads"),
        ("external_returns", "evidence"),
        ("final_authority", "architect-adjudication"),
    ):
        if authority.get(field) != expected:
            errors.append(f"artifact_authority.{field} must be {expected}")
    projection_types: set[str] = set()
    for prefix, projection in _indexed_rows("artifact_authority.projections", _list(authority.get("projections"))):
        _require_strings(errors, prefix, projection, "name")
        if projection.get("authority") != "projection":
            errors.append(f"{prefix}.authority must be projection")
        projection_type = projection.get("type")
        if _check_choice(errors, f"{prefix}.type", projection_type, REQUIRED_PROJECTION_TYPES):
            projection_types.add(str(projection_type))
        if projection.get("canonical_source") != "beads":
            errors.append(f"{prefix}.canonical_source must be beads")
        if not _nonempty_string(projection.get("source_command")) and not _nonempty_string(projection.get("source_bead")):
            errors.append(f"{prefix} must declare source_command or source_bead")
    _report_missing(errors, REQUIRED_PROJECTION_TYPES, projection_types,
                    "artifact_authority.projections missing required projection type(s)")


def _rubric_ids(rubric: dict[str, Any]) -> Iterator[str]:
    return (str(item).strip() for item in _list(rubric.get("criterion_ids")))


def _validate_criterion_evidence(errors: list[str], plan: dict[str, Any]) -> None:
    rubric = _dict(plan.get("rubric"))
    _require_strings(errors, "rubric", rubric, "version", "owner", "schema_ref")
    for field in ("immutable_per_run", "evaluation_uses_version"):
        if rubric.get(field) is not True:
            errors.append(f"rubric.{field} must be true")
    rubric_criterion_ids = set(filter(None, _rubric_ids(rubric)))
    if not rubric_criterion_ids:
        errors.append("rubric.criterion_ids must not be empty")

    matrix_criteria: set[str] = set()
    matrix = _required_rows(errors, plan, "criterion_evidence_matrix", "contain at least one criterion")
    for prefix, criterion in matrix:
        _require_strings(errors, prefix, criterion, "criterion", "evidence", "owner")
        if _nonempty_string(criterion.get("criterion")):
            matrix_criteria.add(str(criterion.get("criterion")).strip())
        if criterion.get("evidence_type") not in {"artifact", "validator", "review-gate"}:
            errors.append(f"{prefix}.evidence_type must be artifact, validator, or review-gate")
    _report_missing(errors, rubric_criterion_ids, matrix_criteria,
                    "criterion_evidence_matrix missing rubric criterion id(s)")
    if rubric_criterion_ids:
        _report_missing(errors, matrix_criteria, rubric_criterion_ids,
                        "criterion_evidence_matrix has criterion id(s) not declared in rubric")


def _validate_provenance_and_boundaries(errors: list[str], plan: dict[str, Any]) -> None:
    provenance = _required_rows(errors, plan, "provider_provenance", "record at least one provider or internal source")
    for prefix, source in provenance:
        _require_strings(errors, prefix, source, "provider_key", "provider_family")
        _check_choice(errors, f"{prefix}.provenance_class", source.get("provenance_class"), ALLOWED_PROVIDER_PROVENANCE_CLASSES)
        _check_choice(errors, f"{prefix}.disposition", source.get("disposition"), ALLOWED_PROVIDER_DISPOSITIONS)

    for prefix, rule in _required_rows(errors, plan, "quarantine_rules", "contain at least one rule"):
        _require_strings(errors, prefix, rule, "trigger")
        if rule.get("disposition") != "quarantine-until-adjudicated":
            errors.append(f"{prefix}.disposition must be quarantine-until-adjudicated")
        _require_strings(errors, prefix, rule, "release_condition")

    boundary_tests = _list(plan.get("boundary_negative_tests"))
    boundary_inputs = {str(item.get("prohibited_input")) for item in boundary_tests if isinstance(item, dict)}
    for prefix, boundary_test in _indexed_rows("boundary_negative_tests", boundary_tests):
        _require_strings(errors, prefix, boundary_test, "name", "validator")
        _check_choice(errors, f"{prefix}.expected_result", boundary_test.get("expected_result"), ALLOWED_BOUNDARY_EXPECTED_RESULTS)
    _report_missing(errors, REQUIRED_BOUNDARY_TEST_INPUTS, boundary_inputs,
                    "boundary_negative_tests missing prohibited input(s)")

    for prefix, entry in _indexed_rows("next_version_rail", _list(plan.get("next_version_rail"))):
        _check_choice(errors, f"{prefix}.reason_type", entry.get("reason_type"), ALLOWED_NEXT_VERSION_REASONS)
        _require_strings(errors, prefix, entry, "followup_bead")


def _validate_handoff_evidence(errors: list[str], plan: dict[str, Any]) -> None:
    patrol = _dict(plan.get("patrol_stopping_rule"))
    if patrol.get("research_only_until_accepted") is not True:
        errors.append("patrol_stopping_rule.research_only_until_accepted must be true")
    patrol_evidence = {
        evidence for item in _list(patrol.get("required_acceptance_evidence")) if (evidence := str(item)).strip()
    }
    if not patrol_evidence:
        errors.append("patrol_stopping_rule.required_acceptance_evidence must not be empty")
    evidence_path = "patrol_stopping_rule.required_acceptance_evidence"
    _report_missing(errors, REQUIRED_PATROL_EVIDENCE, patrol_evidence, f"{evidence_path} missing required evidence type(s)")
    _report_missing(errors, patrol_evidence, REQUIRED_PATROL_EVIDENCE, f"{evidence_path} has unknown evidence type(s)")

    if not _list(plan.get("handoff_evidence_requirements")):
        errors.append("handoff_evidence_requirements must not be empty")


def _validate_adjudication_evidence(errors: list[str], adjudication: dict[str, Any]) -> None:
    if adjudication.get("decision_owner") != "architect":
        errors.append("adjudication_record.decision_owner must be architect")
    findings_fields = ("accepted_findings", "rejected_findings", "quarantined_findings")
    for field in findings_fields:
        if not isinstance(adjudication.get(field), list):
            errors.append(f"adjudication_record.{field} must be a list")
    finding_count = sum(bool(str(item).strip()) for field in findings_fields for item in _list(adjudication.get(field)))
    evidence_refs = _list(adjudication.get("evidence_refs"))
    if finding_count and not evidence_refs:
        errors.append("adjudication_record.evidence_refs must bind adjudicated findings to evaluator/adjudication artifacts")
    for prefix, ref in _indexed_rows("adjudication_record.evidence_refs", evidence_refs):
        _require_strings(errors, prefix, ref, "artifact")
        _check_choice(errors, f"{prefix}.artifact_type", ref.get("artifact_type"), ALLOWED_ADJUDICATION_EVIDENCE_TYPES)
        if not re.fullmatch(r"[0-9a-f]{64}", str(ref.get("sha256", ""))):
            errors.append(f"{prefix}.sha256 must be a lowercase SHA-256 hex digest")


REQUIREMENT_BASELINE_REFERENCE_FIELDS = ("record_type", "bead_id", "version", "digest")


def requirement_baseline_reference_errors(reference: Any) -> list[str]:
    """Shape errors in the optional ``requirement_baseline`` reference; continuity is checked separately."""
    if not isinstance(reference, dict):
        return ["requirement_baseline must be an object naming the baseline the plan follows"]
    errors: list[str] = []
    extra = sorted(set(reference) - set(REQUIREMENT_BASELINE_REFERENCE_FIELDS))
    if extra:
        errors.append("requirement_baseline has unsupported field(s): " + ", ".join(extra))
    if reference.get("record_type") != BASELINE_RECORD_TYPE:
        errors.append(f"requirement_baseline.record_type must be {BASELINE_RECORD_TYPE}")
    if not _nonempty_string(reference.get("bead_id")):
        errors.append("requirement_baseline.bead_id is required")
    version = reference.get("version")
    if type(version) is not int or version < 1:
        errors.append("requirement_baseline.version must be an integer greater than or equal to 1")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(reference.get("digest", ""))):
        errors.append("requirement_baseline.digest must be 'sha256:' and a lowercase SHA-256 hex digest")
    return errors


def baseline_continuity_errors(plan: dict[str, Any], chain: dict[str, Any] | None) -> list[str]:
    """Errors in the plan's continuity with the requirement baseline it names.

    ``chain`` is the resolved baseline chain supplied with the plan, or None when none was supplied. A plan that
    names a baseline must be checked against it, and a supplied baseline must be the one the plan names. The
    rubric must list exactly the baseline's required criteria (an omitted, replaced or invented criterion is an
    error), and each criterion's evidence type must be the evidence kind the baseline records.
    """
    reference = plan.get("requirement_baseline")
    if reference is None:
        return ["a requirement baseline was supplied, but the plan does not name one in requirement_baseline"] if chain else []
    if requirement_baseline_reference_errors(reference):
        return []  # already reported by validate_plan
    if chain is None:
        return [
            f"the plan follows requirement baseline {reference['digest']} (version {reference['version']}); "
            "supply it with --baseline, and any amendments with --amendment, to check continuity"
        ]
    errors: list[str] = []
    if reference["bead_id"] != chain["bead_id"]:
        errors.append(f"requirement_baseline.bead_id is {reference['bead_id']!r}, but the baseline is for {chain['bead_id']!r}")
    if reference["digest"] != chain["digest"] or reference["version"] != chain["version"]:
        errors.append(
            f"the plan follows baseline {reference['digest']} (version {reference['version']}), but the supplied "
            f"baseline resolves to {chain['digest']} (version {chain['version']})"
        )
    if errors:
        return errors
    return _criterion_continuity_errors(plan, chain["baseline"])


def _criterion_continuity_errors(plan: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    criteria = criteria_by_id(baseline)
    required = required_criterion_ids(baseline)
    rubric_ids = list(_rubric_ids(_dict(plan.get("rubric"))))
    for criterion_id in required:
        if criterion_id not in rubric_ids:
            errors.append(f"rubric.criterion_ids omits required baseline criterion {criterion_id}")
    for criterion_id in rubric_ids:
        if criterion_id not in criteria:
            errors.append(
                f"rubric.criterion_ids has {criterion_id}, which is not in the requirement baseline "
                "(a replaced or invented criterion needs an amendment)"
            )
        elif criterion_id not in required:
            errors.append(f"rubric.criterion_ids has {criterion_id}, which the baseline marks not-applicable")
    for prefix, row in _indexed_rows("criterion_evidence_matrix", _list(plan.get("criterion_evidence_matrix"))):
        criterion = criteria.get(str(row.get("criterion", "")).strip())
        if criterion and row.get("evidence_type") != criterion["evidence_kind"]:
            errors.append(
                f"{prefix}.evidence_type is {row.get('evidence_type')!r}, but the baseline "
                f"requires {criterion['evidence_kind']!r} evidence for {criterion['id']}"
            )
    return errors


def _read_baseline_record(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RequirementBaselineError([f"cannot read input {path}: {exc}"]) from exc
    return load_record(text)


def load_baseline_chain(baseline_path: Path, amendment_paths: list[Path]) -> dict[str, Any]:
    """Read a baseline and its amendments (in order) and resolve them, or RequirementBaselineError."""
    initial = _read_baseline_record(baseline_path)
    amendments = [_read_baseline_record(path) for path in amendment_paths]
    return resolve_chain(initial, amendments)


def load_plan(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("run readiness plan must be a JSON object")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a CWO run readiness plan.")
    parser.add_argument("path", help="Path to a run-readiness JSON plan.")
    parser.add_argument("--json", action="store_true", help="Emit JSON result.")
    parser.add_argument(
        "--baseline",
        help="Requirement baseline record (version 1) the plan names in requirement_baseline. Required when it names one.",
    )
    parser.add_argument(
        "--amendment",
        action="append",
        default=[],
        help="Requirement amendment record applied to the baseline, in order. Repeatable. Only amendments that add "
        "criteria are supported.",
    )
    args = parser.parse_args(argv)

    path = Path(args.path)
    chain: dict[str, Any] | None = None
    try:
        plan = load_plan(path)
        errors = validate_plan(plan)
        if args.baseline:
            try:
                chain = load_baseline_chain(Path(args.baseline), [Path(item) for item in args.amendment])
            except RequirementBaselineError as exc:
                errors.extend(f"requirement baseline: {error}" for error in exc.errors)
                chain = None
            else:
                errors.extend(baseline_continuity_errors(plan, chain))
        else:
            if args.amendment:
                errors.append("--amendment needs --baseline")
            errors.extend(baseline_continuity_errors(plan, None))
    except (OSError, ValueError) as exc:
        errors = [str(exc)]

    result = {
        "result_type": "cwo-run-readiness-validation",
        "path": str(path),
        "valid": not errors,
        "errors": errors,
    }
    if chain is not None:
        result["requirement_baseline"] = {
            key: chain[key] for key in ("bead_id", "digest", "version", "amendment_ids")
        }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
    else:
        print("Run readiness plan validation passed.")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
