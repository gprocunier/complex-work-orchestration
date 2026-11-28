"""Immutable offline admission bindings, bounded copying and their deterministic digest."""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from hashlib import sha256
import json
import math

from . import invocation_ledger as ledger_api

MAX_BYTES = 4 * 1024 * 1024
MAX_LIFETIME_SECONDS = 3600
MAX_DEPTH, MAX_ENTRIES = 48, 100_000
MAX_INTEGER = 2**53 - 1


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


class InvalidInput(ValueError):
    """A bounded refusal of supplied preparation data."""


def _require_route_input(condition, reason):
    if not condition:
        raise InvalidInput(reason)


def _copy(value, depth, budget):
    _require_route_input(depth <= MAX_DEPTH, "input nesting exceeds the preparation bound")
    budget[0] += 1
    _require_route_input(budget[0] <= MAX_ENTRIES, "input entries exceed the preparation bound")
    kind = type(value)
    if kind in (dict, list):
        _require_route_input(len(value) <= MAX_ENTRIES - budget[0], "input container exceeds the entry bound")
        if kind is dict:
            result = {}
            for key, child in value.items():
                _require_route_input(type(key) is str, "input keys must be exact strings")
                result[_copy(key, depth + 1, budget)] = _copy(child, depth + 1, budget)
            return result
        return [_copy(child, depth + 1, budget) for child in value]
    if kind is str:
        try:
            budget[1] += len(value.encode("utf-8"))
        except UnicodeError as exc:
            raise InvalidInput("input text is not valid UTF-8") from exc
        _require_route_input(budget[1] <= MAX_BYTES, "input text exceeds the byte bound")
    elif kind is int:
        _require_route_input(-MAX_INTEGER <= value <= MAX_INTEGER, "input integer exceeds the preparation bound")
    elif kind is float:
        _require_route_input(math.isfinite(value), "input numbers must be finite")
    else:
        _require_route_input(value is None or kind is bool, "input contains an unsupported value type")
    return value


def _snapshot(value):
    copied = _copy(value, 0, [0, 0])
    frozen = encode_admission_json(copied)
    _require_route_input(len(frozen) <= MAX_BYTES, "input exceeds the encoded byte bound")
    return copied, frozen


snapshot_route_json = _snapshot


_encode = encode_admission_json
SCOPE_TYPE = "cwo-experimental-route-ledger-scope-v1"


CONTEXT_FIELDS = (
    "aggregate_id", "parent_id", "run_id", "purpose", "output", "acceptance",
    "task_contract", "policy_sha256", "estimator_version", "projection_policy",
    "bound_input_sha256",
)


def _exact(value, fields, label):
    _require_route_input(type(value) is dict and set(value) == set(fields), label + ": fields differ")


def _same(left, right):
    return encode_admission_json(left) == encode_admission_json(right)


def _digest(value):
    return sha256(encode_admission_json(value)).hexdigest()


def scope_context(route):
    """Identify supplied route context; this does not authenticate its source."""
    return {field: route[field] for field in CONTEXT_FIELDS}


def scope_sha256(context):
    """Hash the documented context record without granting provenance."""
    return _digest({"scope_type": SCOPE_TYPE, "context": context})


def _parse_integer(text):
    _require_route_input(len(text.lstrip("-")) <= 16, "JSON integer exceeds the preparation bound")
    value = int(text)
    _require_route_input(-MAX_INTEGER <= value <= MAX_INTEGER, "JSON integer exceeds the preparation bound")
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require_route_input(key not in result, "JSON object repeats a textual key")
        result[key] = value
    return result


def _constant(_text):
    raise InvalidInput("JSON numbers must be finite")


def _scan(text):
    depth, entries, quoted, escaped, atom = 0, 0, False, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
            entries += 1
            atom = False
        elif char in "[{":
            depth += 1
            entries += 1
            atom = False
        elif char in "]}":
            depth -= 1
            atom = False
        elif char in ",: \t\r\n":
            atom = False
        elif not atom:
            entries += 1
            atom = True
        _require_route_input(depth <= MAX_DEPTH + 1 and entries <= MAX_ENTRIES, "JSON structure exceeds the preparation bound")


def _decode(raw):
    _require_route_input(type(raw) is bytes and len(raw) <= MAX_BYTES, "stdin exceeds the UTF-8 byte bound")
    try:
        text = raw.decode("utf-8")
        _scan(text)
        return json.loads(text, object_pairs_hook=_pairs, parse_int=_parse_integer, parse_constant=_constant)
    except (ValueError, OverflowError, RecursionError, UnicodeError) as exc:
        raise InvalidInput("stdin is not supported bounded JSON") from exc


decode_route_json = _decode
