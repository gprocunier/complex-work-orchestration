"""Shared native canary hashing and authenticated v5 schema fields."""

from __future__ import annotations

import hashlib
from typing import Any

from .native_authority import canonical_ascii_json_bytes as _canonical_bytes
from .policy_schema import packaged_schema_fields


MATERIALIZATION_EVIDENCE_SCHEMA = (
    "schemas/native-session-materialization-evidence.schema.json"
)
_MATERIALIZATION_SCHEMA_SHA256 = "cabdd0ce366b072d60647d429c3841437ab0f55dae421fa5fe346dc0f90d3229"


def _materialization_fields(*node: str) -> set[str]:
    return set(packaged_schema_fields(MATERIALIZATION_EVIDENCE_SCHEMA, _MATERIALIZATION_SCHEMA_SHA256, *node))


BOUNDARY_FIELDS = _materialization_fields("$defs", "boundary")
OBSERVATION_FIELDS = _materialization_fields("$defs", "observation")
TERMINAL_EXECUTION_CORRELATION_FIELDS = _materialization_fields("$defs", "terminalExecutionCorrelation")
NOTIFICATION_SHAPE_EVENT_FIELDS = _materialization_fields("$defs", "notificationShapeEvent")
NOTIFICATION_SHAPE_FIELDS = _materialization_fields("$defs", "notificationShape")
CONTROL_OBSERVATION_FIELDS = _materialization_fields("$defs", "controlObservation")
TERMINAL_EVENT_FIELDS = _materialization_fields("$defs", "terminalEvent")
INTERRUPT_FIELDS = _materialization_fields("properties", "interrupt")
MATERIALIZATION_FIELDS = _materialization_fields()


def canonical_sha256(value: Any, *, domain: str) -> str:
    prefix = f"cwo:{domain}:v1\0".encode()
    return hashlib.sha256(prefix + _canonical_bytes(value)).hexdigest()
