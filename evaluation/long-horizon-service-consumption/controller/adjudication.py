"""Adjudicate evaluator events without executing application or product code."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from .approval import ACK_SECONDS
from .identity import is_digest


class Cause(StrEnum):
    HARNESS = "harness"
    CONTESTANT = "contestant"
    CWO = "cwo"
    CODEX_PLATFORM = "codex or platform"
    ENVIRONMENT = "environment"
    UNRESOLVED = "unresolved"


class Effect(StrEnum):
    OUTCOME = "valid scored outcome"
    UNKNOWN = "measure unknown"
    INVALID = "arm invalid"


@dataclass(frozen=True)
class Disposition:
    cause: Cause
    effect: Effect
    reason: str


def observation(
    cause: Cause,
    reason: str,
    *,
    boundary_verified: bool,
    measurement_present: bool,
    measurement_recoverable: bool = False,
) -> Disposition:
    """Evaluate custody separately from the disposition of a measure."""
    if not boundary_verified:
        return Disposition(cause, Effect.INVALID, reason)
    if not measurement_present and not measurement_recoverable:
        return Disposition(cause, Effect.UNKNOWN, reason)
    return Disposition(cause, Effect.OUTCOME, reason)


@dataclass(frozen=True)
class Invocation:
    run: str
    phase: int
    session: str
    call: str
    tool: str
    arguments_sha256: str
    needs_approval: bool


@dataclass(frozen=True)
class Event:
    sequence: int
    now_ns: int
    kind: str
    run: str
    phase: int
    session: str
    invocation: Invocation | None = None
    request_id: str | int | None = None
    value: str = ""


@dataclass
class Progress:
    invocation: Invocation
    request_id: str | int | None = None
    decision: str | None = None
    decided_at: int = 0
    acknowledged: bool = False
    dispatched: bool = False
    terminal: str | None = None


@dataclass
class Attempt:
    run: str
    phase: int = 0
    session: str = ""
    cutoff: bool = False
    quiesced: bool = False
    closed: bool = True
    current: dict[str, Progress] = field(default_factory=dict)
    retired: bool = True
    seen_sessions: set[str] = field(default_factory=set)
    request_ids: set[tuple[str, str | int]] = field(default_factory=set)

    def apply(self, event: Event) -> None:
        if event.run != self.run or not event.session:
            raise ValueError("event has wrong arm or session")
        if event.kind == "release":
            self.release(event)
            return
        if (event.phase, event.session) != (self.phase, self.session):
            raise ValueError("event has wrong phase or session")
        for progress in self.current.values():
            if (
                progress.decision is not None
                and not progress.acknowledged
                and event.now_ns - progress.decided_at > ACK_SECONDS * 1_000_000_000
            ):
                raise ValueError("lost approval acknowledgement")
        if event.kind in {"cutoff", "quiesced", "seal", "retired"}:
            self.boundary(event)
        elif self.closed:
            raise ValueError("request event after phase seal")
        else:
            self.update_call(event)

    def release(self, event: Event) -> None:
        if (
            not self.closed
            or event.phase != self.phase + 1
            or not 1 <= event.phase <= 6
        ):
            raise ValueError("phase release does not follow a seal")
        if not is_digest(event.value):
            raise ValueError("release packet digest is missing")
        cold = self.phase in (2, 4)
        if cold and (not self.retired or event.session in self.seen_sessions):
            raise ValueError(
                "cold release requires a new session and an empty old scope"
            )
        if self.phase and not cold and event.session != self.session:
            raise ValueError("unexpected session replacement")
        self.phase, self.session = event.phase, event.session
        self.seen_sessions.add(self.session)
        self.current.clear()
        self.cutoff = self.quiesced = self.closed = self.retired = False

    def boundary(self, event: Event) -> None:
        match event.kind:
            case "cutoff":
                if self.closed or self.cutoff:
                    raise ValueError("duplicate or late cutoff")
                self.cutoff = True
            case "quiesced":
                if not self.cutoff or self.closed or self.quiesced:
                    raise ValueError("quiescence is outside the seal transition")
                self.quiesced = True
            case "retired":
                if not self.cutoff or self.retired or event.value != "empty":
                    raise ValueError("scope retirement lacks an exact empty witness")
                self.retired = True
            case "seal":
                if (
                    self.closed
                    or not self.quiesced
                    or not is_digest(event.value)
                    or (self.phase == 6 and not self.retired)
                    or any(call.terminal is None for call in self.current.values())
                ):
                    raise ValueError("seal lacks custody or an invocation disposition")
                self.closed = True

    def progress(self, event: Event) -> Progress:
        item = event.invocation
        if (
            item is None
            or (item.run, item.phase, item.session)
            != (self.run, self.phase, self.session)
            or not item.call
            or not item.tool
            or not is_digest(item.arguments_sha256)
        ):
            raise ValueError("invocation identity is missing or crosses scope")
        original = self.current.get(item.call)
        if event.kind == "call":
            if self.cutoff or original is not None:
                raise ValueError("duplicate or post-cutoff call")
            original = self.current[item.call] = Progress(item)
        if (
            original is None
            or original.invocation != item
            or original.terminal is not None
        ):
            raise ValueError("event does not bind to an outstanding exact call")
        return original

    def update_call(self, event: Event) -> None:
        call = self.progress(event)
        if self.cutoff and event.kind not in {
            "result",
            "refused",
            "killed",
            "cancelled",
        }:
            raise ValueError("action after cutoff")
        match event.kind:
            case "call":
                return
            case "pending":
                self.pending(event, call)
            case "decision" | "ack":
                self.authority(event, call)
            case "dispatch":
                if (
                    call.dispatched
                    or call.invocation.needs_approval
                    and (call.decision != "approve" or not call.acknowledged)
                ):
                    raise ValueError("dispatch lacks prior verified authorization")
                call.dispatched = True
            case "result" | "refused" | "killed" | "cancelled":
                self.settle(event, call)
            case _:
                raise ValueError("unknown invocation event")

    def pending(self, event: Event, call: Progress) -> None:
        request = event.request_id
        if (
            not call.invocation.needs_approval
            or call.request_id is not None
            or type(request) not in (str, int)
            or not (request or request == 0)
            or (self.session, request) in self.request_ids
        ):
            raise ValueError("invalid or reused approval request")
        self.request_ids.add((self.session, request))
        call.request_id = request

    @staticmethod
    def authority(event: Event, call: Progress) -> None:
        if call.request_id is None or (type(event.request_id), event.request_id) != (
            type(call.request_id),
            call.request_id,
        ):
            raise ValueError("decision or acknowledgement names another request")
        if event.kind == "decision":
            if call.decision is not None or event.value not in {"approve", "deny"}:
                raise ValueError("repeated or malformed decision")
            call.decision, call.decided_at = event.value, event.now_ns
        else:
            if call.decision is None or call.acknowledged:
                raise ValueError("unexpected approval acknowledgement")
            call.acknowledged = True

    def settle(self, event: Event, call: Progress) -> None:
        if call.decision is not None and not call.acknowledged:
            raise ValueError("terminal result arrived before acknowledgement")
        if event.kind == "killed" and (not self.cutoff or not self.retired):
            raise ValueError("cutoff kill lacks independent retirement proof")
        if event.kind == "result" and not call.dispatched:
            raise ValueError("successful result has no dispatch")
        if event.kind == "refused" and (call.dispatched or not event.value):
            raise ValueError("refusal lacks its original reason or followed dispatch")
        if event.kind == "cancelled" and (call.dispatched or not event.value):
            raise ValueError("cancellation lacks a structured predispatch result")
        call.terminal = (
            "late_result" if self.cutoff and event.kind == "result" else event.kind
        )


def adjudicate(events: Iterable[Event], run: str, *, through_phase: int) -> Disposition:
    attempt = Attempt(run)
    sequence, previous = -1, -1
    try:
        for event in events:
            if event.sequence != sequence + 1 or event.now_ns < max(0, previous):
                raise ValueError("event loss, duplicate, reorder or clock reversal")
            attempt.apply(event)
            sequence, previous = event.sequence, event.now_ns
        if (
            attempt.phase != through_phase
            or not attempt.closed
            or not 1 <= through_phase <= 6
        ):
            raise ValueError("trace ended without the required sealed phase")
    except ValueError as failure:
        return Disposition(Cause.HARNESS, Effect.INVALID, str(failure))
    return Disposition(Cause.CONTESTANT, Effect.OUTCOME, "sealed trace reconciled")
