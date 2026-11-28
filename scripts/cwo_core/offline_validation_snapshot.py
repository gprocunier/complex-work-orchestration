"""Plain, bounded JSON snapshots for offline validation."""

import json
import math

MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_INPUT_DEPTH = 64
MAX_NODES = 100_000
MAX_ERROR_CHARACTERS = 1024
HOST_FALSE_FIELDS = {"effect_authority": False, "production_ready": False, "accepted_for_use": False}
_FALSE = {**HOST_FALSE_FIELDS, "operative": False}


class ValidationError(ValueError):
    """A bounded validation refusal with a copied diagnostic report."""

    def __init__(self, message, report=None):
        message = _bounded_text(message)
        super().__init__(message)
        self._report = _encode(report or {"offline_validation_complete": False,
                                         "errors": [message], **_FALSE})

    @property
    def report(self):
        return json.loads(self._report)


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _bounded_text(value):
    if type(value) is not str:
        return "The diagnostic is not plain text."
    return value[:MAX_ERROR_CHARACTERS]


def _plain_record(value, maximum):
    if type(value) is not dict or len(value) > maximum:
        raise ValidationError("An input record has an unsupported type or field count.")
    if any(type(key) is not str for key in value):
        raise ValidationError("Input field names must be plain text.")


def _children(item, remaining):
    record = type(item) is dict
    if len(item) * (2 if record else 1) > remaining:
        raise ValidationError("The input exceeds the pending inspection bound.")
    if record:
        _plain_record(item, MAX_NODES)
        for key, value in item.items():
            yield key
            yield value
    else:
        yield from item


def _utf8(text):
    return text.encode("utf-8", errors="strict")


def _text_size(text, remaining):
    bound = min(remaining, MAX_RECORD_BYTES)
    if len(text) > bound:
        raise ValidationError("The input text exceeds the byte bound.")
    size = len(_utf8(text))
    if size > bound:
        raise ValidationError("The input text exceeds the byte bound.")
    return size


def _scalar_size(item, remaining=MAX_RECORD_BYTES):
    kind = type(item)
    if kind is str:
        return _text_size(item, remaining)
    if kind is int:
        if item.bit_length() > 64:
            raise ValidationError("An input integer exceeds the inspection bound.")
        return 0
    if kind is float:
        if not math.isfinite(item):
            raise ValidationError("Input numbers must be finite.")
        return 0
    if item is not None and kind is not bool:
        raise ValidationError("The input has an unsupported value type.")
    return 0


def _snapshot(value, limit=MAX_RECORD_BYTES):
    pending, nodes, size = [(value, 0)], 0, 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_INPUT_DEPTH:
            raise ValidationError("The input exceeds the inspection bound.")
        kind = type(item)
        if kind is dict or kind is list:
            remaining = MAX_NODES - nodes - len(pending)
            pending.extend((child, depth + 1) for child in _children(item, remaining))
        else:
            size += _scalar_size(item, limit - size)
    data = _encode(value)
    if len(data) > limit:
        raise ValidationError("The input exceeds the serialized byte bound.")
    return data


def _exception_text(exc):
    name = type(exc).__name__[:128]
    arguments = BaseException.args.__get__(exc)
    if arguments and type(arguments[0]) is str:
        return name + ": " + _bounded_text(arguments[0])
    return name
