#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

from cwo_core.audit import iter_audit_events, record_audit_event
from cwo_core.epic_convergence import CALL_CATEGORIES, GRAPH_COUNTER_FIELDS
from cwo_core.native_disposition import ARTIFACT_DISPOSITIONS, SESSION_DISPOSITIONS
from cwo_core.host_records import configured_store
from cwo_core.telemetry import SENSITIVE_AUDIT_FIELDS, TELEMETRY_USAGE_FIELDS, telemetry_fields
from cwo_core.waivers import add_waiver_reason_argument, require_waiver_reason


NUMERIC_FIELDS = {
    "agent_model_calls",
    "retry_count",
    "retries",
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "active_seconds",
    "elapsed_seconds",
    "prompt_chars",
}
STRING_FIELDS = {
    "dispatch_id",
    "bead_id",
    "executor",
    "executor_key",
    "provider",
    "provider_key",
    "provider_family",
    "provider_retention_class",
    "model",
    "model_label",
    "job_description_label",
    "expert_profile",
    "expert_profile_path",
    "telemetry_missing_reason",
    "telemetry_source",
    "workerbee_planned_mode",
    "workerbee_planned_model",
    "workerbee_actual_mode",
    "workerbee_actual_model",
    "workerbee_delegation_status",
    "workerbee_delegation_source",
    "session_disposition",
    "artifact_disposition",
}
CONVERGENCE_IDENTITY_FIELDS = {
    "epic_id",
    "work_unit_id",
    "packet_id",
    "session_id",
    "phase",
    "event",
}
LIST_FIELDS = {
    "telemetry_missing_reasons",
    "workerbee_planned_lanes",
    "workerbee_actual_lanes",
    "workerbee_delegation_gap_reasons",
}
OBJECT_FIELDS = {"artifact_validation", "workerbee_planned_delegation", "graph_counters"}
WORKERBEE_FIELDS = {
    "workerbee_planned_mode",
    "workerbee_planned_model",
    "workerbee_planned_lanes",
    "workerbee_actual_mode",
    "workerbee_actual_model",
    "workerbee_actual_lanes",
    "workerbee_delegation_status",
    "workerbee_delegation_source",
    "workerbee_delegation_gap_reasons",
}
NATIVE_DISPOSITION_FIELDS = {
    "session_disposition",
    "artifact_disposition",
    "artifact_validation",
}
ALLOWED_FIELDS = (
    NUMERIC_FIELDS
    | STRING_FIELDS
    | CONVERGENCE_IDENTITY_FIELDS
    | LIST_FIELDS
    | OBJECT_FIELDS
    | {"call_category", "usage"}
)
IMPORT_CONTENT_FIELDS = NUMERIC_FIELDS | WORKERBEE_FIELDS | NATIVE_DISPOSITION_FIELDS | {
    "usage", "graph_counters", "telemetry_missing_reason", "telemetry_missing_reasons",
}
USAGE_ALIASES = (
    ("input_tokens", ("input_tokens", "prompt_tokens", "input")),
    ("output_tokens", ("output_tokens", "completion_tokens", "output")),
    ("total_tokens", ("total_tokens", "total")),
    ("agent_model_calls", ("tool_calls",)),
    ("elapsed_seconds", ("runtime_seconds",)),
)
IMPORT_PROFILE_FIELDS = (
    "provider_family", "provider_retention_class", "job_description_label", "expert_profile", "expert_profile_path",
)
IMPORT_USAGE_FIELDS = (
    "retries", "input_tokens", "output_tokens", "total_tokens", "active_seconds", "elapsed_seconds",
    "telemetry_missing_reason", "telemetry_missing_reasons", "model", "model_label",
)
IMPORT_WORK_FIELDS = (
    "epic_id", "work_unit_id", "packet_id", "session_id", "phase", "event", "call_category", "graph_counters", "usage",
    "workerbee_planned_mode", "workerbee_planned_model", "workerbee_planned_lanes", "workerbee_actual_mode",
    "workerbee_actual_model", "workerbee_actual_lanes", "workerbee_delegation_status",
    "workerbee_delegation_source", "workerbee_delegation_gap_reasons",
)
DISPATCH_EVENT_TYPES = {
    "chatgpt_browser_dispatch",
    "dispatch",
    "dispatch_prepared",
    "external_manual_dispatch",
    "local_worker_dispatch",
    "manual_dispatch",
    "work_dispatched",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Import explicit model usage telemetry sidecars into the CWO audit log."
    )
    parser.add_argument("--file", required=True, help="Telemetry sidecar JSON file.")
    parser.add_argument("--audit-file", help="Audit JSONL path. Defaults to ../.cwo-host-state/<package-name>/audit.jsonl (verified segments included).")
    parser.add_argument("--allow-unmatched", action="store_true", help="Record imports without a matching dispatch audit event.")
    parser.add_argument("--dry-run", action="store_true", help="Validate and render events without appending to the audit log.")
    parser.add_argument("--json", action="store_true", help="Print JSON summary.")
    add_waiver_reason_argument(parser)
    args = parser.parse_args(argv)
    require_waiver_reason(args, ["allow_unmatched"])

    audit_file = Path(args.audit_file) if args.audit_file else configured_store().audit_file
    try:
        records, source_label = load_sidecar(Path(args.file))
        existing_events = iter_audit_events(audit_file)
        imports = [
            build_import_event(
                record,
                existing_events,
                source_label=source_label,
                allow_unmatched=args.allow_unmatched,
                waiver_reason=args.waiver_reason,
            )
            for record in records
        ]
        recorded = [] if args.dry_run else [record_audit_event(event, audit_file) for event in imports]
    except (OSError, ValueError, json.JSONDecodeError, SystemExit) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    result = {
        "result_type": "cwo-execution-telemetry-import",
        "dry_run": bool(args.dry_run),
        "audit_file": str(audit_file),
        "imported": len(imports),
        "events": recorded or imports,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        action = "validated" if args.dry_run else "imported"
        print(f"{action} {len(imports)} telemetry record(s) into {audit_file}")
    return 0


def load_sidecar(path: Path) -> tuple[list[dict[str, Any]], str]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    source_label = str(path)
    if isinstance(payload, dict) and isinstance(payload.get("source_label"), str):
        source_label = payload["source_label"]
    if isinstance(payload, dict) and isinstance(payload.get("records"), list):
        raw_records = payload["records"]
    elif isinstance(payload, list):
        raw_records = payload
    elif isinstance(payload, dict):
        raw_records = [payload]
    else:
        raise ValueError(f"{path}: telemetry sidecar must be an object, array, or object with records")
    records = []
    for index, raw_record in enumerate(raw_records, start=1):
        if not isinstance(raw_record, dict):
            raise ValueError(f"{path}: record {index} must be an object")
        records.append(normalize_import_record(raw_record, path=path, index=index))
    if not records:
        raise ValueError(f"{path}: telemetry sidecar contains no records")
    return records, source_label


def normalize_import_record(record: dict[str, Any], *, path: Path, index: int) -> dict[str, Any]:
    fields = record.keys()
    unknown = sorted(fields - ALLOWED_FIELDS - {"source_label"})
    sensitive = sorted(fields & SENSITIVE_AUDIT_FIELDS)
    if sensitive:
        raise ValueError(f"{path}: record {index} contains sensitive field(s): {', '.join(sensitive)}")
    if unknown:
        raise ValueError(f"{path}: record {index} contains unsupported field(s): {', '.join(unknown)}")

    normalized = _normalize_import_fields(record, path=path, index=index)
    if "call_category" in record:
        normalized["call_category"] = _normalize_call_category(record["call_category"], path, index)
    if "graph_counters" in record:
        normalized["graph_counters"] = _normalize_graph_counters(
            record["graph_counters"],
            path=path,
            index=index,
        )
    if "workerbee_planned_delegation" in record:
        planned = record["workerbee_planned_delegation"]
        if not isinstance(planned, dict):
            raise ValueError(f"{path}: record {index} field workerbee_planned_delegation must be an object")
        _copy_workerbee_plan(planned, normalized)
    if "artifact_validation" in record:
        normalized["artifact_validation"] = _normalize_artifact_validation(record["artifact_validation"], path, index)

    usage = record.get("usage")
    if usage is not None:
        _add_usage_fields(usage, normalized, path=path, index=index)

    if not normalized.get("dispatch_id") and not normalized.get("bead_id"):
        raise ValueError(f"{path}: record {index} must include dispatch_id or bead_id")
    if IMPORT_CONTENT_FIELDS.isdisjoint(normalized):
        raise ValueError(f"{path}: record {index} must include telemetry values or missing reasons")
    return normalized


def _normalize_import_fields(record: dict[str, Any], *, path: Path, index: int) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for field in STRING_FIELDS:
        text = _short_text(record.get(field))
        if text is not None:
            normalized[field] = text
    for field, allowed in (("session_disposition", SESSION_DISPOSITIONS), ("artifact_disposition", ARTIFACT_DISPOSITIONS)):
        if field in normalized and normalized[field] not in allowed:
            raise ValueError(f"{path}: record {index} {field} is invalid")
    for field in NUMERIC_FIELDS:
        if field in record:
            normalized[field] = _nonnegative_number(record[field], path=path, index=index, field=field)
    for field in LIST_FIELDS:
        if field in record:
            if not isinstance(record[field], list):
                raise ValueError(f"{path}: record {index} field {field} must be an array")
            normalized[field] = _short_texts(record[field])
    for field in CONVERGENCE_IDENTITY_FIELDS:
        if field in record:
            normalized[field] = _nullable_short_text(record[field], path=path, index=index, field=field)
    return normalized


def _normalize_call_category(value: Any, path: Path, index: int) -> str | None:
    if value is None:
        return None
    category = _short_text(value) if isinstance(value, str) else None
    if category is None:
        raise ValueError(f"{path}: record {index} call_category must be a string or null")
    if category not in CALL_CATEGORIES:
        raise ValueError(f"{path}: record {index} call_category is invalid")
    return category


def _normalize_artifact_validation(validation: Any, path: Path, index: int) -> dict[str, Any]:
    if not isinstance(validation, dict):
        raise ValueError(f"{path}: record {index} field artifact_validation must be an object")
    required = {"eligible", "max_attempts", "attempts_used", "outcome", "reason"}
    if set(validation) != required:
        raise ValueError(f"{path}: record {index} field artifact_validation has invalid keys")
    if not isinstance(validation["eligible"], bool):
        raise ValueError(f"{path}: record {index} artifact_validation.eligible must be boolean")
    if validation["max_attempts"] != 1 or validation["attempts_used"] not in {0, 1}:
        raise ValueError(f"{path}: record {index} artifact_validation attempt counts are invalid")
    if validation["outcome"] not in {"not-run", "passed", "failed"}:
        raise ValueError(f"{path}: record {index} artifact_validation.outcome is invalid")
    if (validation["attempts_used"] == 0 and validation["outcome"] != "not-run") or (
        validation["attempts_used"] == 1
        and (validation["outcome"] not in {"passed", "failed"} or validation["eligible"] is not False)
    ):
        raise ValueError(f"{path}: record {index} artifact_validation attempt state is inconsistent")
    reason = _short_text(validation["reason"])
    if reason is None:
        raise ValueError(f"{path}: record {index} artifact_validation.reason is required")
    return {**validation, "reason": reason}


def build_import_event(
    record: dict[str, Any],
    existing_events: list[dict[str, Any]],
    *,
    source_label: str,
    allow_unmatched: bool,
    waiver_reason: str = "",
) -> dict[str, Any]:
    target = resolve_target(record, existing_events)
    if target is None and not allow_unmatched:
        key = record.get("dispatch_id") or record.get("bead_id")
        raise ValueError(f"no matching dispatch audit event for telemetry import {key!r}")

    target_fields = target or {}
    waived = allow_unmatched and target is None
    event = {
        "event_type": "execution_telemetry_import",
        "dispatch_id": record.get("dispatch_id") or target_fields.get("dispatch_id"),
        "bead_id": record.get("bead_id") or target_fields.get("bead_id"),
        "executor_key": _import_identity(record, target_fields, "executor"),
        "provider_key": _import_identity(record, target_fields, "provider"),
        "dispatch_mode": target_fields.get("dispatch_mode"),
        "telemetry_target_event_hash": target_fields.get("event_hash"),
        "waiver_required": bool(waived),
        "waiver_flags": ["--allow-unmatched"] if waived else [],
        "waiver_reason": waiver_reason if waived else None,
        **_import_telemetry_fields(record, target_fields, source_label),
        "session_disposition": record.get("session_disposition"),
        "artifact_disposition": record.get("artifact_disposition"),
        "artifact_validation": record.get("artifact_validation"),
    }
    return {key: value for key, value in event.items() if value not in [None, "", []]}


def _import_identity(record: dict[str, Any], target: dict[str, Any], field: str) -> Any:
    key = f"{field}_key"
    return record.get(key) or record.get(field) or target.get(key) or target.get(field)


def _import_telemetry_fields(record: dict[str, Any], target: dict[str, Any], source_label: str) -> dict[str, Any]:
    return telemetry_fields(
        telemetry_kind="usage_import",
        telemetry_status="imported",
        telemetry_source=record.get("telemetry_source") or source_label,
        agent_model_calls=record.get("agent_model_calls"),
        retry_count=record.get("retry_count", record.get("retries")),
        **{field: record.get(field) for field in IMPORT_USAGE_FIELDS},
        **{field: record.get(field) or target.get(field) for field in IMPORT_PROFILE_FIELDS},
        **{field: record.get(field) for field in IMPORT_WORK_FIELDS},
    )


def resolve_target(record: dict[str, Any], existing_events: list[dict[str, Any]]) -> dict[str, Any] | None:
    dispatch_id = record.get("dispatch_id")
    bead_id = record.get("bead_id")
    candidates = [event for event in existing_events if is_dispatch_target(event)]
    if dispatch_id:
        matches = [event for event in candidates if event.get("dispatch_id") == dispatch_id]
        if matches:
            return matches[-1]
    if bead_id:
        matches = [event for event in candidates if event.get("bead_id") == bead_id]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValueError(f"bead_id {bead_id!r} matches multiple dispatch events; provide dispatch_id")
    return None


def is_dispatch_target(event: dict[str, Any]) -> bool:
    event_type = str(event.get("event_type") or "").strip().lower()
    telemetry_kind = str(event.get("telemetry_kind") or "").strip().lower()
    if event_type == "execution_telemetry_import" or telemetry_kind == "usage_import":
        return False
    return event_type in DISPATCH_EVENT_TYPES or event_type.endswith("_dispatch")


def _add_usage_fields(value: Any, normalized: dict[str, Any], *, path: Path, index: int) -> None:
    usage = _normalize_usage(value, path=path, index=index)
    normalized["usage"] = usage
    for target, aliases in USAGE_ALIASES:
        if target in normalized:
            continue
        # An explicit null in the first present alias suppresses the derived scalar.
        key = next((alias for alias in aliases if alias in usage), None)
        if key is not None and usage[key] is not None:
            normalized[target] = _nonnegative_number(usage[key], path=path, index=index, field=f"usage.{key}",
                                                     integer=target == "agent_model_calls")


def _copy_workerbee_plan(planned: dict[str, Any], normalized: dict[str, Any]) -> None:
    for field in ("mode", "model"):
        key = f"workerbee_planned_{field}"
        if key not in normalized:
            text = _short_text(planned.get(field) or planned.get(f"recommended_{field}"))
            if text is not None:
                normalized[key] = text
    if "workerbee_planned_lanes" not in normalized:
        lanes = planned.get("lanes")
        if lanes is None:
            lanes = planned.get("suggested_lanes")
        if isinstance(lanes, list):
            normalized["workerbee_planned_lanes"] = _short_texts(lanes)


def _nonnegative_number(
    value: Any,
    *,
    path: Path,
    index: int,
    field: str,
    integer: bool = False,
) -> int | float:
    if value is None or isinstance(value, bool):
        raise ValueError(f"{path}: record {index} field {field} must be a non-negative number")
    if integer and not isinstance(value, int):
        raise ValueError(f"{path}: record {index} field {field} must be a non-negative integer")
    if not isinstance(value, (int, float)) or not math.isfinite(float(value)) or value < 0:
        raise ValueError(f"{path}: record {index} field {field} must be a non-negative number")
    return value


def _nullable_short_text(value: Any, *, path: Path, index: int, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{path}: record {index} field {field} must be a string or null")
    text = _short_text(value)
    if text is None:
        raise ValueError(f"{path}: record {index} field {field} must be a string or null")
    return text


def _normalize_graph_counters(value: Any, *, path: Path, index: int) -> dict[str, int | None]:
    if not isinstance(value, dict):
        raise ValueError(f"{path}: record {index} graph_counters must be an object")
    unknown = sorted(set(value) - set(GRAPH_COUNTER_FIELDS))
    if unknown:
        raise ValueError(
            f"{path}: record {index} graph_counters has unknown fields: {', '.join(unknown)}"
        )
    counters: dict[str, int | None] = {}
    for field in GRAPH_COUNTER_FIELDS:
        if field not in value:
            continue
        candidate = value[field]
        if candidate is None:
            counters[field] = None
            continue
        if isinstance(candidate, bool) or not isinstance(candidate, int) or candidate < 0:
            raise ValueError(
                f"{path}: record {index} graph_counters.{field} must be a nonnegative integer or null"
            )
        counters[field] = candidate
    return counters


def _normalize_usage(value: Any, *, path: Path, index: int) -> dict[str, int | float | None]:
    if not isinstance(value, dict):
        raise ValueError(f"{path}: record {index} field usage must be an object")
    unknown = sorted(set(value) - TELEMETRY_USAGE_FIELDS)
    if unknown:
        raise ValueError(f"{path}: record {index} usage has unknown fields: {', '.join(unknown)}")
    nullable = {"tool_calls", "runtime_seconds", "context_compactions", "full_suite_runs"}
    integer_fields = {"tool_calls", "context_compactions", "full_suite_runs"}
    normalized: dict[str, int | float | None] = {}
    for field, candidate in value.items():
        if candidate is None:
            if field not in nullable:
                raise ValueError(
                    f"{path}: record {index} field usage.{field} must be a non-negative number"
                )
            normalized[field] = None
            continue
        normalized[field] = _nonnegative_number(
            candidate,
            path=path,
            index=index,
            field=f"usage.{field}",
            integer=field in integer_fields,
        )
    return normalized


def _short_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return " ".join(text.split())


def _short_texts(values: list[Any]) -> list[str]:
    return [text for value in values if (text := _short_text(value))]


if __name__ == "__main__":
    raise SystemExit(main())
