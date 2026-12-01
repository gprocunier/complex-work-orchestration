"""Decode and classify bounded protocol messages."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from collections.abc import Iterable
from typing import Any, cast


class PreparationError(ValueError):
    """A malformed message or refused fake preparation transition."""


COMMAND = "item/commandExecution/requestApproval"
FILE = "item/fileChange/requestApproval"
PERMISSIONS = "item/permissions/requestApproval"
APPROVAL_METHODS = frozenset({COMMAND, FILE, PERMISSIONS})
_SERVER_METHODS = APPROVAL_METHODS | frozenset({
    "item/tool/requestUserInput", "mcpServer/elicitation/request", "item/tool/call",
    "account/chatgptAuthTokens/refresh", "attestation/generate", "currentTime/read",
    "applyPatchApproval", "execCommandApproval",
})


def _shape(required: dict[str, Any], optional: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    return {"required": required, "optional": optional or {}}


_NETWORK_RULE = _shape({"action": frozenset({"allow", "deny"}), "host": str})
_DECISION = (
    frozenset({"accept", "acceptForSession", "decline", "cancel"}),
    _shape({"acceptWithExecpolicyAmendment": _shape({"execpolicy_amendment": [str]})}),
    _shape({"applyNetworkPolicyAmendment": _shape({"network_policy_amendment": _NETWORK_RULE})}),
)
_SPECIAL = (
    _shape({"kind": frozenset({"root", "minimal", "tmpdir", "slash_tmp"})}),
    _shape({"kind": frozenset({"project_roots"})}, {"subpath": (str, None)}),
    _shape({"kind": frozenset({"unknown"}), "path": str}, {"subpath": (str, None)}),
)
_PATH = (
    _shape({"type": frozenset({"path"}), "path": str}),
    _shape({"type": frozenset({"glob_pattern"}), "pattern": str}),
    _shape({"type": frozenset({"special"}), "value": _SPECIAL}),
)
_FILESYSTEM = _shape({}, {
    "entries": ([_shape({"access": frozenset({"read", "write", "deny"}), "path": _PATH})], None),
    "read": ([str], None), "write": ([str], None),
    "globScanMaxDepth": (range(1, 2**63), None),
})
_PROFILE = _shape({}, {
    "fileSystem": (_FILESYSTEM, None),
    "network": (_shape({}, {"enabled": (bool, None)}), None),
})
_ACTION = (
    _shape({"type": frozenset({"read"}), "command": str, "name": str, "path": str}),
    _shape({"type": frozenset({"listFiles"}), "command": str}, {"path": (str, None)}),
    _shape({"type": frozenset({"search"}), "command": str},
           {"path": (str, None), "query": (str, None)}),
    _shape({"type": frozenset({"unknown"}), "command": str}),
)
_COMMON = {"threadId": str, "turnId": str, "itemId": str, "startedAtMs": int}
_PARAMS = {
    COMMAND: _shape(_COMMON, {
        "approvalId": (str, None), "kind": frozenset({"command", "writeStdin"}),
        "command": (str, None), "cwd": (str, None), "reason": (str, None),
        "environmentId": (str, None), "commandActions": ([_ACTION], None),
        "additionalPermissions": (_PROFILE, None), "availableDecisions": ([_DECISION], None),
        "proposedExecpolicyAmendment": ([str], None),
        "proposedNetworkPolicyAmendments": ([_NETWORK_RULE], None),
        "networkApprovalContext": (_shape({
            "host": str, "protocol": frozenset({"http", "https", "socks5Tcp", "socks5Udp"}),
        }), None),
    }),
    FILE: _shape(_COMMON, {"reason": (str, None), "grantRoot": (str, None)}),
    PERMISSIONS: _shape(dict(_COMMON, cwd=str, permissions=_PROFILE), {
        "reason": (str, None), "environmentId": (str, None),
    }),
}


def _valid(value: Any, spec: Any) -> bool:
    if spec is None:
        return value is None
    if isinstance(spec, type):
        return type(value) is spec
    if type(spec) is tuple:
        return any(_valid(value, branch) for branch in spec)
    if type(spec) is frozenset:
        return type(value) is str and value in spec
    if type(spec) is range:
        return type(value) is int and value in spec
    if type(spec) is list:
        return type(value) is list and all(_valid(item, spec[0]) for item in value)
    if type(value) is not dict:
        return False
    required, optional = spec["required"], spec["optional"]
    return (
        required.keys() <= value.keys() <= required.keys() | optional.keys()
        and all(_valid(item, (required | optional)[name]) for name, item in value.items())
    )


def _measure(value: Any, budget: list[int], depth: int = 0) -> None:
    budget[0] -= 1
    if budget[0] < 0 or depth > 16:
        raise PreparationError("message-size-or-depth")
    if type(value) is dict:
        if len(value) > 256 or any(type(k) is not str or len(k) > 256 for k in value):
            raise PreparationError("message-object")
        children: Iterable[Any] = value.values()
    elif type(value) is list:
        if len(value) > 256:
            raise PreparationError("message-array")
        children = value
    else:
        if not _scalar_ok(value):
            raise PreparationError("message-scalar")
        return
    for item in children:
        _measure(item, budget, depth + 1)


def _scalar_ok(value: Any) -> bool:
    kind = type(value)
    if kind is str:
        return len(value) <= 8192
    if kind is int:
        return -(2**63) <= cast(int, value) < 2**63
    if kind is float:
        return math.isfinite(value)
    return value is None or kind is bool


def canonical_message_json(value: Any) -> str:
    """Encode a protocol value within the wire's structural and byte bounds."""
    _measure(value, [4096])
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded) > 65536:
        raise PreparationError("message-bytes")
    return encoded


def is_protocol_text(value: Any) -> bool:
    """Check the text bound used for wire identifiers and method names."""
    return type(value) is str and 0 < len(value) <= 256 and "\x00" not in value


def request_id_key(value: Any) -> tuple[type, int | str]:
    """Validate an RPC request ID and preserve its type in correlation keys."""
    if type(value) is int and -(2**63) <= value < 2**63:
        return int, value
    if is_protocol_text(value):
        return str, value
    raise PreparationError("request-id")


# Existing registered fixtures use this attribute on their protocol import.
_id_key = request_id_key


@dataclass(frozen=True)
class Response:
    request_id: int | str
    frame_json: str


@dataclass(frozen=True)
class Notification:
    method: str
    frame_json: str


@dataclass(frozen=True)
class ServerRequest:
    request_id: int | str
    method: str
    params_json: str


def _check_approval_params(method: str, params: dict[str, Any]) -> None:
    if not _valid(params, _PARAMS[method]):
        raise PreparationError("approval-params")
    if any(not is_protocol_text(params[name]) for name in ("threadId", "turnId", "itemId")):
        raise PreparationError("approval-correlation")
    if params.get("approvalId") is not None and not is_protocol_text(params["approvalId"]):
        raise PreparationError("approval-id")


def _check_response_error(error: Any) -> None:
    if (type(error) is not dict or not {"code", "message"} <= error.keys()
            or set(error) - {"code", "message", "data"}
            or type(error["code"]) is not int or type(error["message"]) is not str):
        raise PreparationError("response-error")


def _check_method_envelope(message: dict[str, Any], keys: set[str]) -> None:
    if keys in ({"method", "params"}, {"id", "method", "params"}):
        return
    if keys != {"method", "params", "emittedAtMs"}:
        raise PreparationError("ambiguous-method-envelope")
    timestamp = message["emittedAtMs"]
    if type(timestamp) is not int or not 0 <= timestamp < 2**63:
        raise PreparationError("notification-timestamp")


def classify_message(value: Any) -> Response | Notification | ServerRequest:
    """Classify a strict bounded object, without any lifecycle or decision work."""
    frame = canonical_message_json(value)
    message = json.loads(frame)
    if type(message) is not dict:
        raise PreparationError("message-not-object")
    keys = set(message)
    if "method" in message:
        _check_method_envelope(message, keys)
        method, params = message["method"], message["params"]
        if not is_protocol_text(method) or type(params) is not dict:
            raise PreparationError("method-or-params")
        if "id" not in message:
            if method in _SERVER_METHODS:
                raise PreparationError("server-request-id-required")
            return Notification(method, frame)
        request_id_key(message["id"])
        if method in _PARAMS:
            _check_approval_params(method, params)
        return ServerRequest(message["id"], method, canonical_message_json(params))
    if keys not in ({"id", "result"}, {"id", "error"}):
        raise PreparationError("ambiguous-response-envelope")
    request_id_key(message["id"])
    if "error" in message:
        _check_response_error(message["error"])
    return Response(message["id"], frame)


@dataclass(frozen=True)
class Correlation:
    epoch: str
    request_id: int | str
    thread_id: str
    turn_id: str
    item_id: str
    approval_id: str | None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PreparationError("duplicate-textual-key")
        result[key] = value
    return result


def _nonfinite(_value: str) -> None:
    raise PreparationError("nonfinite-number")


def _check_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > 17:
                raise PreparationError("message-size-or-depth")
        elif character in "]}":
            depth -= 1


def decode_protocol_frame(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
        _check_depth(text)
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_nonfinite)
    except PreparationError:
        raise
    except UnicodeError as error:
        raise PreparationError("invalid-utf8") from error
    except (ValueError, OverflowError, RecursionError) as error:
        raise PreparationError("invalid-json-or-native-limit") from error
