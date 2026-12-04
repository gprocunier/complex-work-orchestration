"""Bind stock app-server observations before making a native approval response."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .identity import digest_json
from .journal import Journal

APPROVAL_SERVER = "cwo-delegation"
APPROVAL_TOOLS = frozenset({"authorize_assignment", "authorize_pool"})
ACK_SECONDS = 5


class ApprovalEvidenceError(ValueError):
    """The original structured source could not establish authorization."""


@dataclass(frozen=True)
class Turn:
    connection: str
    thread: str
    turn: str


@dataclass(frozen=True)
class Call:
    turn: Turn
    item_id: str
    server: str
    environment: str | None
    tool: str
    arguments_sha256: str


@dataclass(frozen=True)
class Form:
    call: Call
    request_id: str | int
    request_sha256: str


class Foreground:
    """Track the original transport and expose an immutable focused form.

    The read side never sends to the app-server. Run the reader and actuator
    serially on the same connection. A connection loss retires the instance.
    """

    def __init__(self, turn: Turn) -> None:
        self.turn = turn
        self.calls: dict[str, Call] = {}
        self.seen_calls: set[str] = set()
        self.other_pending: set[str | int] = set()
        self.form: Form | None = None
        self.seen_requests: set[str | int] = set()
        self.decision: tuple[bool, int] | None = None
        self.resolved = False

    def observe(self, frame: dict[str, Any], now_ns: int) -> None:
        method = frame.get("method")
        params = frame.get("params", {})
        if method in {"item/started", "item/completed"}:
            if (
                params.get("threadId") != self.turn.thread
                or params.get("turnId") != self.turn.turn
            ):
                return
            self._invocation(method, params["item"])
        elif "id" in frame and method:
            self._request(frame)
        elif method == "serverRequest/resolved":
            self._acknowledge(params, now_ns)

    def _invocation(self, method: str, item: dict[str, Any]) -> None:
        if item.get("type") != "mcpToolCall" or item.get("server") != APPROVAL_SERVER:
            return
        item_id = item["id"]
        if item["tool"] not in APPROVAL_TOOLS or not isinstance(
            item["arguments"], dict
        ):
            raise ApprovalEvidenceError("unexpected stock approval invocation")
        call = Call(
            self.turn,
            item_id,
            item["server"],
            item["environmentId"],
            item["tool"],
            digest_json(item["arguments"]),
        )
        if method == "item/started":
            if not item_id or item_id in self.seen_calls or self.form is not None:
                raise ApprovalEvidenceError("duplicate or competing invocation")
            self.calls[item_id] = call
            self.seen_calls.add(item_id)
            return
        if self.calls.pop(item_id, None) != call:
            raise ApprovalEvidenceError("result does not bind to its original call")
        if self.form and self.form.call == call:
            if not self.resolved:
                raise ApprovalEvidenceError("result arrived before approval resolution")
            self.form = None
            self.decision = None
            self.resolved = False

    def _request(self, frame: dict[str, Any]) -> None:
        params = frame.get("params", {})
        if (
            frame["method"] != "mcpServer/elicitation/request"
            or params.get("serverName") != APPROVAL_SERVER
        ):
            if self.form is not None or self.calls:
                raise ApprovalEvidenceError(
                    "unexpected action competes with stock approval"
                )
            self.other_pending.add(frame["id"])
            return
        if (params.get("threadId"), params.get("turnId")) != (
            self.turn.thread,
            self.turn.turn,
        ):
            raise ApprovalEvidenceError("pending form belongs to another turn")
        if len(self.calls) != 1 or self.form is not None or self.other_pending:
            raise ApprovalEvidenceError("pending form has no unique invocation")
        (call,) = self.calls.values()
        request_id = frame["id"]
        if type(request_id) not in (str, int) or request_id in self.seen_requests:
            raise ApprovalEvidenceError(
                "approval request identity is missing or reused"
            )
        schema = params.get("requestedSchema", {})
        choice = schema.get("properties", {}).get("approve", {})
        if (
            params.get("mode") != "form"
            or "environmentId" not in params
            or params["environmentId"] != call.environment
            or params.get("_meta", {}).get("codex_requires_user_input") is not True
            or schema.get("type") != "object"
            or schema.get("required") != ["approve"]
            or set(schema.get("properties", {})) != {"approve"}
            or choice.get("type") != "boolean"
            or choice.get("default") is not False
        ):
            raise ApprovalEvidenceError("approval form has changed scope or choices")
        self.form = Form(call, request_id, digest_json(frame))
        self.seen_requests.add(request_id)

    def focus(self, expected: Form) -> None:
        if (
            self.form != expected
            or set(self.calls.values()) != {expected.call}
            or self.decision is not None
        ):
            raise ApprovalEvidenceError("approval focus is unavailable")

    def record_decision(self, form: Form, approve: bool, now_ns: int) -> dict[str, Any]:
        self.focus(form)
        self.decision = (approve, now_ns)
        result = (
            {"action": "accept", "content": {"approve": True}}
            if approve
            else {"action": "decline"}
        )
        return {"id": form.request_id, "result": result}

    def _acknowledge(self, params: dict[str, Any], now_ns: int) -> None:
        if self.form is None:
            self.other_pending.discard(params.get("requestId"))
            return
        request = params.get("requestId")
        exact = (type(self.form.request_id), self.form.request_id, self.turn.thread)
        if (type(request), request, params.get("threadId")) != exact:
            raise ApprovalEvidenceError(
                "acknowledgement does not bind to the pending form"
            )
        if self.decision is None or self.resolved:
            raise ApprovalEvidenceError("unexpected approval acknowledgement")
        self.check_deadline(now_ns)
        self.resolved = True

    def check_deadline(self, now_ns: int) -> None:
        if self.decision is not None and not self.resolved:
            elapsed = now_ns - self.decision[1]
            if not 0 <= elapsed <= ACK_SECONDS * 1_000_000_000:
                raise ApprovalEvidenceError(
                    "approval acknowledgement missed its deadline"
                )


def actuate(
    foreground: Foreground,
    form: Form,
    arguments: dict[str, Any],
    *,
    authorize: Callable[[Call, dict[str, Any]], bool],
    journal: Journal,
    send_response: Callable[[dict[str, Any]], None],
    clock_ns: Callable[[], int],
    cutoff_ns: int,
) -> None:
    """Record one scoped decision and send it over the original transport."""
    foreground.focus(form)
    if digest_json(arguments) != form.call.arguments_sha256:
        raise ApprovalEvidenceError("actuator observed different arguments")
    approved = authorize(form.call, arguments)
    if type(approved) is not bool:
        raise ApprovalEvidenceError("approval policy returned no definite choice")
    issued_ns = clock_ns()
    if issued_ns >= cutoff_ns:
        raise ApprovalEvidenceError("approval crossed cutoff")
    journal.append(
        "native_approval_decision",
        connection=form.call.turn.connection,
        thread=form.call.turn.thread,
        turn=form.call.turn.turn,
        invocation_id=form.call.item_id,
        tool=form.call.tool,
        request_id=form.request_id,
        arguments_sha256=form.call.arguments_sha256,
        request_sha256=form.request_sha256,
        approve=approved,
        monotonic_ns=issued_ns,
    )
    if clock_ns() >= cutoff_ns:
        raise ApprovalEvidenceError("audited approval expired before input")
    send_response(foreground.record_decision(form, approved, issued_ns))
