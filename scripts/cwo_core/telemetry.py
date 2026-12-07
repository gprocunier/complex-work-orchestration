from __future__ import annotations

import math
from typing import Any

from .util import artifact_hash
from .epic_convergence import CALL_CATEGORIES, GRAPH_COUNTER_FIELDS, nonnegative_integer_or_null
from .peer_review import peer_review_result_fields, validate_peer_review_request
from .peer_review_identity import DispatchReader, validate_separation
from .policy import load_policy


# Ordered fields copied by the usage importer and report merge.
USAGE_DETAIL_FIELDS = ("retries", "input_tokens", "output_tokens", "total_tokens", "active_seconds", "elapsed_seconds")
CONVERGENCE_IMPORT_IDENTITY_FIELDS = ("epic_id", "work_unit_id", "packet_id", "session_id", "phase", "event")
WORKERBEE_IMPORT_FIELDS = (
    "workerbee_planned_mode", "workerbee_planned_model", "workerbee_planned_lanes",
    "workerbee_actual_mode", "workerbee_actual_model", "workerbee_actual_lanes",
    "workerbee_delegation_status", "workerbee_delegation_source", "workerbee_delegation_gap_reasons",
)
NATIVE_DELEGATION_DECLINED = "native_delegation_declined"
DECLINE_REASON_LIMIT = 240


_FIELD_GROUPS = load_policy("telemetry-fields")
TELEMETRY_NUMERIC_FIELDS = set(_FIELD_GROUPS["TELEMETRY_NUMERIC_FIELDS"])
TELEMETRY_SIGNED_NUMERIC_FIELDS = set(_FIELD_GROUPS["TELEMETRY_SIGNED_NUMERIC_FIELDS"])
TELEMETRY_BOOLEAN_FIELDS = set(_FIELD_GROUPS["TELEMETRY_BOOLEAN_FIELDS"])
TELEMETRY_STRING_FIELDS = set(_FIELD_GROUPS["TELEMETRY_STRING_FIELDS"])
TELEMETRY_STRING_LIST_FIELDS = set(_FIELD_GROUPS["TELEMETRY_STRING_LIST_FIELDS"])
AUDIT_NUMERIC_FIELDS = set(_FIELD_GROUPS["AUDIT_NUMERIC_FIELDS"])
AUDIT_BOOLEAN_FIELDS = set(_FIELD_GROUPS["AUDIT_BOOLEAN_FIELDS"])
AUDIT_STRING_FIELDS = set(_FIELD_GROUPS["AUDIT_STRING_FIELDS"])
AUDIT_STRING_LIST_FIELDS = set(_FIELD_GROUPS["AUDIT_STRING_LIST_FIELDS"])
AUDIT_OBJECT_FIELDS = set(_FIELD_GROUPS["AUDIT_OBJECT_FIELDS"])
TELEMETRY_OBJECT_FIELDS = set(_FIELD_GROUPS["TELEMETRY_OBJECT_FIELDS"])
TELEMETRY_CALL_CATEGORY_FIELDS = set(_FIELD_GROUPS["TELEMETRY_CALL_CATEGORY_FIELDS"])
TELEMETRY_USAGE_FIELDS = set(_FIELD_GROUPS["TELEMETRY_USAGE_FIELDS"])
TELEMETRY_CONVERGENCE_IDENTITY_FIELDS = set(_FIELD_GROUPS["TELEMETRY_CONVERGENCE_IDENTITY_FIELDS"])
WORKSPACE_MUTATION_NUMERIC_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_NUMERIC_FIELDS"])
WORKSPACE_MUTATION_BOOLEAN_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_BOOLEAN_FIELDS"])
WORKSPACE_MUTATION_STRING_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_STRING_FIELDS"])
WORKSPACE_MUTATION_STRING_LIST_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_STRING_LIST_FIELDS"])
WORKSPACE_MUTATION_CHANGE_LIST_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_CHANGE_LIST_FIELDS"])
WORKSPACE_MUTATION_CHANGE_FIELDS = set(_FIELD_GROUPS["WORKSPACE_MUTATION_CHANGE_FIELDS"])
NATIVE_POOL_SUMMARY_FIELDS = set(_FIELD_GROUPS["NATIVE_POOL_SUMMARY_FIELDS"])
NATIVE_POOL_NUMERIC_FIELDS = set(_FIELD_GROUPS["NATIVE_POOL_NUMERIC_FIELDS"])
NATIVE_POOL_STRING_FIELDS = set(_FIELD_GROUPS["NATIVE_POOL_STRING_FIELDS"])
NATIVE_POOL_STRING_LIST_FIELDS = set(_FIELD_GROUPS["NATIVE_POOL_STRING_LIST_FIELDS"])
NATIVE_POOL_STATUSES = set(_FIELD_GROUPS["NATIVE_POOL_STATUSES"])
NATIVE_POOL_DISPOSITIONS = set(_FIELD_GROUPS["NATIVE_POOL_DISPOSITIONS"])
NATIVE_POOL_LEASE_STATES = set(_FIELD_GROUPS["NATIVE_POOL_LEASE_STATES"])
NATIVE_POOL_SESSION_DISPOSITIONS = set(_FIELD_GROUPS["NATIVE_POOL_SESSION_DISPOSITIONS"])
NATIVE_POOL_ARTIFACT_DISPOSITIONS = set(_FIELD_GROUPS["NATIVE_POOL_ARTIFACT_DISPOSITIONS"])
SENSITIVE_AUDIT_FIELDS = set(_FIELD_GROUPS["SENSITIVE_AUDIT_FIELDS"])


def _sanitize_nullable_short_text(value: Any) -> str | None:
    if value is None or not isinstance(value, str):
        return None
    return normalize_short_text(value)


def _sanitize_telemetry_usage(value: Any) -> dict[str, int | float | None] | None:
    if value is None or not isinstance(value, dict):
        return None
    unknown = sorted(set(value) - TELEMETRY_USAGE_FIELDS)
    if unknown:
        return None
    sanitized: dict[str, int | float | None] = {}
    for field, candidate in value.items():
        if candidate is None:
            sanitized[field] = None
            continue
        if field == "runtime_seconds":
            runtime_seconds = normalize_finite_number(candidate)
            if runtime_seconds is None or runtime_seconds < 0:
                return None
            sanitized[field] = runtime_seconds
            continue
        if field in {"tool_calls", "context_compactions", "full_suite_runs"}:
            try:
                sanitized[field] = nonnegative_integer_or_null(candidate, f"usage.{field}")
            except (TypeError, ValueError):
                return None
            continue
        number = normalize_nonnegative_number(candidate)
        if number is None:
            return None
        sanitized[field] = number
    return sanitized


def _sanitize_graph_counters(value: Any) -> dict[str, int | None] | None:
    if value is None or not isinstance(value, dict):
        return None
    if sorted(set(value) - set(GRAPH_COUNTER_FIELDS)):
        return None
    sanitized: dict[str, int | None] = {}
    for field, candidate in value.items():
        try:
            sanitized[field] = nonnegative_integer_or_null(candidate, f"graph_counters.{field}")
        except (TypeError, ValueError):
            return None
    return sanitized


def _audit_peer_review_fields(event: dict[str, Any], read_dispatch: DispatchReader | None) -> dict[str, Any]:
    """Preserve the exact constrained pair, never normalize a bound identity."""
    status = event.get("peer_review_status")
    reviewer = event.get("peer_review_reviewer")
    record = event.get("peer_review_record")
    if status is None and reviewer is None and record is None:
        return {}
    record = validate_peer_review_request(status, reviewer, record)
    if record is None:
        return {}
    separation = validate_separation(reviewer, event.get("peer_review_separation"), read_dispatch=read_dispatch)
    return peer_review_result_fields(reviewer, record, separation)


def _audit_database_identity_fields(value: Any) -> dict[str, Any]:
    fields = {"database_id", "device", "inode", "owner", "mode"}
    if type(value) is not dict or set(value) != fields:
        return {}
    identity = value["database_id"]
    if type(identity) is not str or not 0 < len(identity) <= 256 or any(ord(c) < 32 for c in identity):
        return {}
    if not all(type(value[name]) is int and value[name] >= 0 for name in fields - {"database_id"}):
        return {}
    return {"database_identity": dict(value)} if value["mode"] <= 0o777 else {}


def sanitize_audit_event(event: dict[str, Any], *, read_dispatch: DispatchReader | None = None) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in event.items():
        if key in SENSITIVE_AUDIT_FIELDS:
            continue
        if key in TELEMETRY_SIGNED_NUMERIC_FIELDS:
            numeric = normalize_finite_number(value)
            if numeric is not None:
                sanitized[key] = numeric
            continue
        if key in TELEMETRY_NUMERIC_FIELDS:
            numeric = normalize_nonnegative_number(value)
            if numeric is not None:
                sanitized[key] = numeric
            continue
        if key in TELEMETRY_CALL_CATEGORY_FIELDS:
            if isinstance(value, str) and value in CALL_CATEGORIES:
                sanitized[key] = value
            continue
        if key in TELEMETRY_CONVERGENCE_IDENTITY_FIELDS:
            text = _sanitize_nullable_short_text(value)
            if text is not None:
                sanitized[key] = text
            continue
        if key == "usage":
            usage = _sanitize_telemetry_usage(value)
            if usage is not None:
                sanitized[key] = usage
            continue
        if key == "graph_counters":
            graph_counters = _sanitize_graph_counters(value)
            if graph_counters is not None:
                sanitized[key] = graph_counters
            continue
        if key in TELEMETRY_BOOLEAN_FIELDS:
            if isinstance(value, bool):
                sanitized[key] = value
            continue
        if key in TELEMETRY_STRING_FIELDS:
            text = normalize_short_text(value)
            if text is not None:
                sanitized[key] = text
            continue
        if key in TELEMETRY_STRING_LIST_FIELDS:
            strings = normalize_string_list(value)
            if strings:
                sanitized[key] = strings
            continue
        if key in AUDIT_NUMERIC_FIELDS:
            numeric = normalize_nonnegative_number(value)
            if numeric is not None:
                sanitized[key] = numeric
            continue
        if key in AUDIT_BOOLEAN_FIELDS:
            if isinstance(value, bool):
                sanitized[key] = value
            continue
        if key in AUDIT_STRING_FIELDS:
            text = normalize_short_text(value)
            if text is not None:
                sanitized[key] = text
            continue
        if key in AUDIT_STRING_LIST_FIELDS:
            strings = normalize_string_list(value)
            if strings:
                sanitized[key] = strings
            continue
        if key in AUDIT_OBJECT_FIELDS:
            if key == "workspace_mutation":
                workspace_mutation = sanitize_workspace_mutation(value)
                if workspace_mutation is not None:
                    sanitized[key] = workspace_mutation
            elif key == "artifact_validation":
                artifact_validation = sanitize_artifact_validation(value)
                if artifact_validation is not None:
                    sanitized[key] = artifact_validation
            elif key == "native_pool_summary":
                native_pool_summary = sanitize_native_pool_summary(value)
                if native_pool_summary is not None:
                    sanitized[key] = native_pool_summary
            continue

    if "total_tokens" not in sanitized:
        input_tokens = sanitized.get("input_tokens")
        output_tokens = sanitized.get("output_tokens")
        if isinstance(input_tokens, (int, float)) and isinstance(output_tokens, (int, float)):
            sanitized["total_tokens"] = input_tokens + output_tokens
    sanitized.update(_audit_peer_review_fields(event, read_dispatch))
    sanitized.update(_audit_database_identity_fields(event.get("database_identity")))
    sanitized.update(_audit_findings_review_fields(event))
    sanitized.update(_audit_delivery_fields(event))
    sanitized.update(_audit_decline_fields(event))
    return sanitized


_DELIVERY_FIELDS = {
    "manual_delivery_recorded": ("delivery_wrapper_family",),
    "delivery_comment_confirmed": ("manual_delivery_event",),
    "evaluator_delivery_accepted": ("evaluator_delivery_event", "evaluator_decision_sha256", "evaluator_model",
                                  "evaluator_family", "evaluator_reviewed_at", "evaluator_review_note",
                                  "evaluator_delivering_family", "evaluator_delivering_family_source"),
    "evaluator_delivery_closed": ("evaluator_acceptance_event", "evaluator_decision_sha256"),
    "delivery_close_intent": ("delivery_acceptance_event",),
    "delivery_close_refused": ("delivery_acceptance_event", "expected_delivery_event", "observed_delivery_event",
                               "delivery_close_stage", "delivery_close_refusal_reason"),
    "registered_tool_library_accepted": ("evaluator_acceptance_event",),
}


_DELIVERY_FLAGS = {
    "manual_delivery_recorded": "delivery_comment_intent",
    "manual_delivery_accepted": "delivery_close_needs_intent",
    "evaluator_delivery_accepted": "delivery_close_needs_intent",
}


def _audit_delivery_fields(event: dict[str, Any]) -> dict[str, Any]:
    kind = event.get("event_type")
    if not isinstance(kind, str):
        return {}
    result: dict[str, Any] = {key: text for key in _DELIVERY_FIELDS.get(kind, ())
                              if (text := normalize_short_text(event.get(key))) is not None}
    flag = _DELIVERY_FLAGS.get(kind)
    if flag is not None and event.get(flag) is True:
        result[flag] = True
    return result


def _audit_findings_review_fields(event: dict[str, Any]) -> dict[str, str]:
    if event.get("event_type") not in ("findings_review_prepared", "findings_review_pending", "findings_review_accepted",
                                       "findings_review_refused", "findings_review_closed"):
        return {}
    fields = ("findings_pool_id", "findings_review_sha256", "findings_prepared_event", "findings_pending_event",
              "findings_acceptance_event", "findings_assessment_sha256", "findings_disposition")
    return {key: text for key in fields if (text := normalize_short_text(event.get(key))) is not None}


def _audit_decline_fields(event: dict[str, Any]) -> dict[str, str]:
    if event.get("event_type") != NATIVE_DELEGATION_DECLINED:
        return {}
    reason = normalize_decline_reason(event.get("decline_reason"))
    return {} if reason is None else {"decline_reason": reason}


def sanitize_native_pool_summary(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or set(value) != NATIVE_POOL_SUMMARY_FIELDS:
        return None
    sanitized: dict[str, Any] = {}
    for field in NATIVE_POOL_NUMERIC_FIELDS:
        numeric = normalize_nonnegative_number(value.get(field))
        if numeric is None:
            return None
        sanitized[field] = numeric
    for field in NATIVE_POOL_STRING_FIELDS:
        candidate = value.get(field)
        if candidate is None and field in {"receipt_sha256", "pool_disposition"}:
            sanitized[field] = None
            continue
        text = normalize_short_text(candidate)
        if text is None:
            return None
        sanitized[field] = text
    for field in NATIVE_POOL_STRING_LIST_FIELDS:
        candidate = value.get(field)
        if not isinstance(candidate, list):
            return None
        strings = normalize_string_list(candidate)
        if len(strings) != len(candidate):
            return None
        sanitized[field] = strings
    accepting = value.get("accepting")
    if accepting is not None and not isinstance(accepting, bool):
        return None
    sanitized["accepting"] = accepting
    if sanitized["status"] not in NATIVE_POOL_STATUSES:
        return None
    if sanitized["pool_disposition"] not in NATIVE_POOL_DISPOSITIONS:
        return None
    if any(item not in NATIVE_POOL_LEASE_STATES for item in sanitized["lease_states"]):
        return None
    if any(item not in NATIVE_POOL_SESSION_DISPOSITIONS for item in sanitized["session_dispositions"]):
        return None
    if any(item not in NATIVE_POOL_ARTIFACT_DISPOSITIONS for item in sanitized["artifact_dispositions"]):
        return None
    return sanitized


def sanitize_artifact_validation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    eligible = value.get("eligible")
    max_attempts = value.get("max_attempts")
    attempts_used = value.get("attempts_used")
    outcome = value.get("outcome")
    reason = normalize_short_text(value.get("reason"))
    if not isinstance(eligible, bool):
        return None
    if max_attempts != 1 or attempts_used not in {0, 1}:
        return None
    if outcome not in {"not-run", "passed", "failed"} or reason is None:
        return None
    if (attempts_used == 0 and outcome != "not-run") or (
        attempts_used == 1 and (outcome not in {"passed", "failed"} or eligible is not False)
    ):
        return None
    return {
        "eligible": eligible,
        "max_attempts": max_attempts,
        "attempts_used": attempts_used,
        "outcome": outcome,
        "reason": reason,
    }


def telemetry_fields(**values: Any) -> dict[str, Any]:
    return {
        key: value
        for key, value in sanitize_audit_event(values).items()
        if key in TELEMETRY_NUMERIC_FIELDS
        or key in TELEMETRY_BOOLEAN_FIELDS
        or key in TELEMETRY_STRING_FIELDS
        or key in TELEMETRY_OBJECT_FIELDS
        or key in TELEMETRY_STRING_LIST_FIELDS
        or key in TELEMETRY_CALL_CATEGORY_FIELDS
        or key in TELEMETRY_CONVERGENCE_IDENTITY_FIELDS
    }


def normalize_finite_number(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return int(number) if number.is_integer() else number


def normalize_nonnegative_number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and math.isfinite(value) and value >= 0:
        return value
    return None


def normalize_decline_reason(value: object) -> str | None:
    """Bound plain text consistently for the foreground reply and host audit."""
    if type(value) is not str:
        return None
    text = "".join(character if character.isprintable() else " " for character in value[:DECLINE_REASON_LIMIT])
    return text if text.strip() else None


def normalize_short_text(value: Any, *, limit: int = 240) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 15] + "...[truncated]"
    return text


def normalize_string_list(value: Any, *, limit: int = 50) -> list[str]:
    if not isinstance(value, list):
        return []
    strings: list[str] = []
    for item in value[:limit]:
        text = normalize_short_text(item)
        if text is not None:
            strings.append(text)
    return strings


def sanitize_workspace_mutation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    sanitized: dict[str, Any] = {}
    for key in WORKSPACE_MUTATION_NUMERIC_FIELDS:
        numeric = normalize_nonnegative_number(value.get(key))
        if numeric is not None:
            sanitized[key] = numeric
    for key in WORKSPACE_MUTATION_BOOLEAN_FIELDS:
        candidate = value.get(key)
        if isinstance(candidate, bool):
            sanitized[key] = candidate
    for key in WORKSPACE_MUTATION_STRING_FIELDS:
        text = normalize_short_text(value.get(key))
        if text is not None:
            sanitized[key] = text
    for key in WORKSPACE_MUTATION_STRING_LIST_FIELDS:
        strings = normalize_string_list(value.get(key))
        if strings:
            sanitized[key] = strings
    for key in WORKSPACE_MUTATION_CHANGE_LIST_FIELDS:
        changes = sanitize_workspace_mutation_changes(value.get(key))
        if changes:
            sanitized[key] = changes
    return sanitized or None


def sanitize_workspace_mutation_changes(value: Any) -> list[dict[str, str | None]]:
    if not isinstance(value, list):
        return []
    sanitized: list[dict[str, str | None]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        change: dict[str, str | None] = {}
        for key in WORKSPACE_MUTATION_CHANGE_FIELDS:
            candidate = item.get(key)
            if candidate is None:
                change[key] = None
                continue
            text = normalize_short_text(candidate)
            if text is not None:
                change[key] = text
        if change:
            sanitized.append(change)
    return sanitized


def safe_text_hash(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if not text:
        return None
    return artifact_hash(text)
