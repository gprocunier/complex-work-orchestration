"""Immutable offline admission bindings, bounded copying and their deterministic digest."""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from hashlib import sha256
import json
import math

from . import invocation_ledger as ledger_api

MAX_BYTES = 4 * 1024 * 1024
MAX_LIFETIME_SECONDS = 3600


class AdmissionError(ValueError):
    """An offline admission failed a required consistency check."""


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise AdmissionError(reason)


def _time(value: int | float) -> None:
    _require(type(value) in (int, float), "Offline admission time must be a finite number.")
    if type(value) is float:
        _require(math.isfinite(value), "Offline admission time must be finite.")
    _require(0 <= value <= ledger_api.MAX_TIME, "Offline admission time exceeds the ledger bound.")


def _times(now: int | float, expires_at: int | float) -> None:
    _time(now)
    _time(expires_at)
    _require(0 < expires_at - now <= MAX_LIFETIME_SECONDS,
             "Offline admission expiry must follow issue time by at most one hour.")


@dataclass(frozen=True, slots=True)
class PreparedAdmission:
    """Immutable offline bindings; construction alone does not authenticate custody."""

    route_input_bytes: bytes
    node_id: str
    selected_node_bytes: bytes
    request_bytes: bytes
    policy_bytes: bytes
    plan_bytes: bytes
    aggregate_context_bytes: bytes
    scope_sha256: str
    budget_id: str
    amounts_bytes: bytes
    limits_bytes: bytes
    planned_totals_bytes: bytes
    execution_bytes: bytes
    issued_at: int | float
    expires_at: int | float
    production_ready: bool = field(default=False, init=False)
    effect_authority: bool = field(default=False, init=False)
    operative: bool = field(default=False, init=False)
    qualified: bool = field(default=False, init=False)


def admission_snapshot(value: object) -> PreparedAdmission:
    """Copy an exact bounded receipt with all authority flags false."""
    if type(value) is not PreparedAdmission:
        raise AdmissionError("A complete immutable offline admission is required.")
    values = {}
    for item in fields(PreparedAdmission):
        _require(hasattr(value, item.name), "Offline admission record is incomplete.")
        current = getattr(value, item.name)
        if not item.init:
            _require(current is False, "Offline admission cannot carry authority.")
        elif item.name in ("issued_at", "expires_at"):
            values[item.name] = current
        else:
            expected = bytes if item.name.endswith("_bytes") else str
            _require(type(current) is expected and len(current) <= MAX_BYTES,
                     "Offline admission fields require bounded exact immutable types.")
            values[item.name] = current
    _times(values["issued_at"], values["expires_at"])
    return PreparedAdmission(**values)


def encode_admission_json(value: object) -> bytes:
    """Serialize the shared admission and reconciliation evidence format."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def receipt_sha256(admission: PreparedAdmission) -> str:
    """Hash the receipt's canonical field values, including its authority flags."""
    values = {}
    for item in fields(PreparedAdmission):
        value = getattr(admission, item.name)
        values[item.name] = value.decode("utf-8") if type(value) is bytes else value
    return sha256(encode_admission_json(values)).hexdigest()
