"""Validate the v1 allocation transport format."""

import json
import re
from datetime import datetime, timezone
from typing import TypedDict


class Allocation(TypedDict):
    schema_version: int
    event_id: str
    resource_id: str
    platform: str
    pool_id: str
    owner_key: str
    service_class: str
    start: str
    end: str
    cpu_mcpu: int
    memory_mib: int


class ValidationError(ValueError):
    """A user-supplied record does not meet the input contract."""


_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_IDENTIFIERS = ("event_id", "resource_id", "pool_id", "owner_key", "service_class")
_RESOURCE_FIELDS = ("cpu_mcpu", "memory_mib")


def parse_timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValidationError(f"{field} must use YYYY-MM-DDTHH:MM:SSZ whole-second UTC format")
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ValidationError(f"{field} is not a valid UTC timestamp: {value!r}") from error


def _unique_fields(entries: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in entries:
        if key in fields:
            raise ValidationError(f"duplicate field: {key}")
        fields[key] = value
    return fields


def _check_fields(record: object) -> Allocation:
    if not isinstance(record, dict):
        raise ValidationError("allocation must be a JSON object")
    missing = Allocation.__required_keys__ - record.keys()
    extra = record.keys() - Allocation.__required_keys__
    if missing:
        raise ValidationError(f"missing fields: {', '.join(sorted(missing))}")
    if extra:
        raise ValidationError(f"unknown fields: {', '.join(sorted(extra))}")
    return record


def parse_allocation(line: str) -> Allocation:
    try:
        parsed = json.loads(line, object_pairs_hook=_unique_fields)
    except json.JSONDecodeError as error:
        raise ValidationError(f"invalid JSON at column {error.colno}: {error.msg}") from error
    except ValidationError:
        raise
    except (ValueError, RecursionError) as error:
        raise ValidationError(f"invalid JSON value: {error}") from error

    record = _check_fields(parsed)
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValidationError("schema_version must be the integer 1")
    if record["platform"] not in ("platform-a", "platform-b"):
        raise ValidationError("platform must be platform-a or platform-b")
    for field in _IDENTIFIERS:
        value = record[field]
        if not isinstance(value, str) or not value:
            raise ValidationError(f"{field} must be nonempty text")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValidationError(f"{field} contains invalid Unicode") from error
    for field in _RESOURCE_FIELDS:
        value = record[field]
        if type(value) is not int or value < 0:
            raise ValidationError(f"{field} must be a nonnegative integer")
    start = parse_timestamp(record["start"], "start")
    end = parse_timestamp(record["end"], "end")
    if end <= start:
        raise ValidationError("end must be strictly after start")
    return record
