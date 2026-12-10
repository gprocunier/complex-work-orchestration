"""Bounded request admission and accounting for an offline retained worker."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from itertools import islice
from math import isfinite
from threading import Condition, Lock
from time import monotonic
from typing import Any, TypeGuard

from cwo_core.native_session_boundary import NativeSessionBoundaryError, trusted_terminal_event
from cwo_core.supervision.original_wire_receipts import ClosedRequestRoster, OriginalReceiptIngress
from cwo_core.supervision.registered_pool_rollout import (
    TOKEN_COMPONENTS, archived_responses, choose_usage, cumulative_tokens, incomplete_usage,
    observed_counters, provider_usage_identity, strongest_usage_bound, valid_usage_identifier,
)


_ROSTER_UNCONFIRMED = "request-roster-unconfirmed"
_PENDING = {"admission-open", _ROSTER_UNCONFIRMED}


def _finite_time(value: object) -> TypeGuard[float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and isfinite(value)


def _corroborated_response_bound(
    rows: Sequence[Mapping[str, Any]], scope: tuple[str, str], responses: Mapping[str, dict[str, int]],
) -> dict[str, int] | None:
    """Count completed responses that have one matching record in the original archive."""
    if not responses:
        return None
    unique_matches: dict[str, bool] = {}
    for _, record in archived_responses(rows):
        for response_id in (record.get("response_id"), record.get("responseId")):
            if valid_usage_identifier(response_id) and response_id in responses:
                unique_matches[response_id] = (
                    response_id not in unique_matches and provider_usage_identity(record) == (*scope, response_id)
                    and cumulative_tokens(record.get("usage")) == responses[response_id]
                )
    counters = [responses[response_id] for response_id, matched in unique_matches.items() if matched]
    return {name: sum(counter[name] for counter in counters) for name in TOKEN_COMPONENTS} if counters else None


def _archive_totals(rows: Sequence[Mapping[str, Any]], scope: tuple[str, str], responses: Mapping[str, dict[str, int]],
                    terminal_index: int) -> dict[str, int] | str:
    total = dict.fromkeys(TOKEN_COMPONENTS, 0)
    remaining = dict(responses)
    last_response_index = -1
    for index, record in archived_responses(rows):
        if (identity := provider_usage_identity(record)) is None:
            return "response-census-mismatch"
        _, turn_id, response_id = identity
        if response_id not in responses and turn_id != scope[1]:
            continue
        if identity[:2] != scope or response_id not in remaining:
            return "response-census-mismatch"
        if index >= terminal_index:
            return "archive-response-after-terminal"
        usage = remaining.pop(response_id)
        if cumulative_tokens(record.get("usage")) != usage:
            return "response-counter-mismatch"
        total = {key: total[key] + count for key, count in usage.items()}
        if any(cumulative_tokens(record.get(key)) != total for key in ("turn_token_usage", "thread_token_usage")):
            return "rollout-counter-mismatch"
        last_response_index = index
    if remaining:
        return "response-census-mismatch"
    matches = _archived_counters_match(rows, scope[1], last_response_index, terminal_index, total)
    return total if matches else "retained-counter-mismatch"


def _archived_counters_match(
    rows: Sequence[Mapping[str, Any]], turn_id: str, last_response_index: int, terminal_index: int, total: dict[str, int],
) -> bool:
    previous_counter = dict.fromkeys(total, 0)
    terminal_counter: dict[str, int] | None = total
    for index, counter in observed_counters(islice(rows, terminal_index + 1), turn_id, include_ambiguous=True):
        if index is None:
            return False
        if index > last_response_index:
            terminal_counter = counter
        if counter is not None:
            if any(count < previous_counter[key] for key, count in counter.items()):
                return False
            previous_counter = counter
    return terminal_counter == total and all(previous_counter[key] <= count for key, count in total.items())


class RegisteredRequestCensus:
    """Reconcile one roster from the original app-server receipt ingress."""

    def __init__(self, *, hard_deadline: float, max_requests: int = 256,
                 clock: Callable[[], float] = monotonic, original_wire: OriginalReceiptIngress | None = None) -> None:
        if not _finite_time(hard_deadline) or type(max_requests) is not int or max_requests < 1:
            raise ValueError("request census needs a finite deadline and positive capacity")
        self._hard_deadline, self._max_requests = hard_deadline, max_requests
        self._clock = clock
        self._changed, self._settling = Condition(), Lock()
        self._scope: tuple[str, str] | None = None
        self._deadline: float | None = None
        self._stop_reason: str | None = None
        self._fault: str | None = None
        self._responses: dict[str, dict[str, int]] = {}
        self._latest_completion: float | None = None
        self._result: dict[str, Any] | None = None
        self._original_wire: OriginalReceiptIngress | None = None
        self._wire_roster: ClosedRequestRoster | None = None
        if original_wire is not None:
            self.bind_original_wire(original_wire)

    def bind_original(self, thread_id: str, turn_id: str) -> None:
        """Pin trusted original app-server identities, once they are known."""
        if not valid_usage_identifier(thread_id) or not valid_usage_identifier(turn_id):
            raise ValueError("original thread and turn are required")
        with self._changed:
            scope = thread_id, turn_id
            if self._scope not in (None, scope):
                raise ValueError("original thread and turn already bound")
            if self._original_wire is not None and self._original_wire.scope != scope:
                raise ValueError("original thread and turn differ from receipt ingress")
            self._scope = scope

    def bind_original_wire(self, ingress: OriginalReceiptIngress) -> None:
        """Attach the original receipt reader to an inert reservation after startup."""
        if type(ingress) is not OriginalReceiptIngress:
            raise ValueError("original receipt ingress is required")
        with self._changed:
            if self._original_wire is ingress:
                return
            if self._original_wire is not None or self._deadline is not None:
                raise ValueError("original receipt ingress already bound or sealed")
            if self._scope not in (None, ingress.scope):
                raise ValueError("original thread and turn differ from receipt ingress")
            self._original_wire = ingress

    def can_seal_original(self, thread_id: str, turn_id: str, *, hard_deadline: float) -> bool:
        """Check that the original turn still has an intact, open census."""
        with self._changed:
            scope = thread_id, turn_id
            wire = self._original_wire
            return (wire is not None and wire.scope == scope and wire.failure is None and self._scope in (None, scope)
                    and self._hard_deadline == hard_deadline and self._deadline is None
                    and self._fault is None and self._clock() < hard_deadline)

    def seal(self, cutoff: float) -> float:
        """Close new admissions and keep the first absolute cutoff."""
        if not _finite_time(cutoff):
            raise ValueError("request census cutoff must be finite")
        with self._changed:
            if self._deadline is None:
                self._deadline = min(cutoff, self._hard_deadline)
            return self._deadline

    @property
    def sealed_cutoff(self) -> float | None:
        with self._changed:
            return self._deadline

    def preempt(self, reason: str) -> None:
        """Record hard revocation or grace expiry without waiting for settlement."""
        if not valid_usage_identifier(reason):
            raise ValueError("request census stop reason is required")
        with self._changed:
            self._stop_locked(reason)

    def _stop_locked(self, reason: str) -> str | None:
        if self._result is None and self._stop_reason is None:
            if self._deadline is None:
                self._deadline = min(self._clock(), self._hard_deadline)
            self._stop_reason = reason
            self._changed.notify_all()
        return self._stop_reason

    def _expiry_reason(self) -> str:
        return "hard-deadline" if self._deadline in (None, self._hard_deadline) else "grace-expired"

    def import_closed_roster(self) -> bool:
        """Import once from the exact bound receiver, serialized with its wire observations."""
        with self._changed:
            if ((receiver := self._original_wire) is None or self._scope is None or self._deadline is None or self._fault is not None
                    or self._wire_roster is not None or self._stop_reason is not None or self._result is not None):
                return False
            now = self._clock()
            if now >= self._deadline:
                self._stop_locked("hard-deadline" if now >= self._hard_deadline else self._expiry_reason())
                return False
            if (roster := receiver.closed_roster()) is None:
                return False
            if receiver.scope != self._scope or receiver.deadline != self._deadline:
                self._fault = "original-receipt-binding"
                self._changed.notify_all()
                return False
            self._retain_roster(roster)
            return True

    def _retain_roster(self, roster: ClosedRequestRoster) -> None:
        completed = [receipt for receipt in roster.attempts if receipt.status == "completed"]
        self._responses = {receipt.response_id: dict(receipt.usage) for receipt in completed
                           if receipt.response_id is not None and receipt.usage is not None}
        self._latest_completion = max((receipt.observed_at for receipt in completed), default=None)
        self._wire_roster = roster
        self._changed.notify_all()

    def _roster_phase(self, roster: ClosedRequestRoster) -> str | None:
        if roster.hard_stop is not None:
            return roster.hard_stop
        if any(receipt.status == "conflicting-usage" for receipt in roster.attempts):
            return "response-counter-conflict"
        if roster.capacity_refused or roster.cutoff > self._max_requests:
            return "admission-capacity-exceeded"
        return "original-request-pending" if any(receipt.status == "pending" for receipt in roster.attempts) else None

    def _phase_locked(self) -> str | None:
        if (reason := self._stop_reason or self._fault) is not None:
            return reason
        if self._deadline is None:
            return "admission-open"
        wire = self._original_wire
        if self._clock() >= self._hard_deadline:
            return self._stop_locked("hard-deadline")
        if wire is not None and wire.failure is not None:
            return "original-receipt-conflict"
        if self._wire_roster is not None:
            return self._roster_phase(self._wire_roster)
        if self._clock() >= self._deadline:
            return self._stop_locked(self._expiry_reason())
        return _ROSTER_UNCONFIRMED if wire is not None else "original-turn-unconfirmed"

    def readiness(self) -> str | None:
        with self._changed:
            return self._phase_locked()

    def wait_until_ready(self, *, cutoff: float | None = None) -> str | None:
        """Wait for the sealed census, bounded by an optional earlier caller cutoff."""
        with self._changed:
            if self._deadline is None:
                raise RuntimeError("request admission must be sealed before waiting")
            deadline = self._deadline if cutoff is None else min(self._deadline, cutoff)
            while self._phase_locked() in _PENDING:
                if (remaining := deadline - self._clock()) <= 0:
                    break
                self._changed.wait(timeout=remaining)
            return self._phase_locked()

    def settle(
        self, rows: Sequence[Mapping[str, Any]], *, thread_id: str, turn_id: str,
        wire_counter: object, wire_status: str | None, wire_observed_at: float | None = None,
    ) -> dict[str, Any]:
        """Reconcile the archive and wire receipt, provisionally while admission or requests are open."""
        scope = thread_id, turn_id
        with self._settling:
            with self._changed:
                wire_ingress = self._original_wire
                if wire_ingress is None or self._scope != scope:
                    return incomplete_usage("original-turn-unconfirmed")
                if self._result is not None:
                    return deepcopy(self._result)
                reason = self._phase_locked()
                responses = self._responses.copy()
                if (roster := self._wire_roster) is not None:
                    wire_status, wire_observed_at = roster.terminal_status, roster.terminal_observed_at
                else:
                    wire_status, wire_observed_at = wire_ingress.terminal or (None, None)
            wire = cumulative_tokens(wire_counter, normalized=True)
            baseline = choose_usage(rows, thread_id, turn_id, wire_status, wire)
            if reason is None and not responses and (wire is None or any(wire.values()) or baseline["state"] != "complete"):
                reason = "request-census-empty"
            if reason is None:
                reason = self._verify(rows, scope, responses, wire, wire_status, wire_observed_at, baseline)
            return self._settle_responses(rows, scope, responses, reason, baseline["tokens"])

    def _settle_responses(
        self, rows: Sequence[Mapping[str, Any]], scope: tuple[str, str], responses: dict[str, dict[str, int]],
        reason: str | None, lower_bound: dict[str, int] | None,
    ) -> dict[str, Any]:
        while True:
            response_bound = _corroborated_response_bound(rows, scope, responses) if reason is not None else None
            with self._changed:
                if self._clock() >= self._hard_deadline:
                    self._stop_locked("hard-deadline")
                wire_failure = ("original-receipt-conflict" if self._original_wire is not None
                                and self._original_wire.failure is not None else None)
                reason = self._stop_reason or self._fault or wire_failure or reason
                final = reason not in _PENDING
                # The bound roster can arrive while archive scanning is in progress.
                if final and len(responses) != len(self._responses):
                    responses = self._responses.copy()
                    continue
                bound = strongest_usage_bound(lower_bound, response_bound)
                result = ({"state": "drained", "tokens": bound, "reason": None} if reason is None
                          else incomplete_usage(reason, bound))
                if final:
                    self._result = deepcopy(result)
                return result

    def _verify(
        self, rows: Sequence[Mapping[str, Any]], scope: tuple[str, str], responses: Mapping[str, dict[str, int]],
        wire: dict[str, int] | None, wire_status: str | None, wire_observed_at: float | None,
        baseline: Mapping[str, Any],
    ) -> str | None:
        try:
            terminal = trusted_terminal_event(rows, turn_id=scope[1])
        except NativeSessionBoundaryError:
            terminal = None
        if terminal is None or terminal["status"] != wire_status:
            return "archive-terminal-unconfirmed"
        total = _archive_totals(rows, scope, responses, terminal["record_index"])
        if isinstance(total, str):
            return total
        if not _finite_time(wire_observed_at) or wire != total or wire_observed_at > self._clock():
            return "wire-counter-unconfirmed"
        if self._deadline is not None and wire_observed_at >= self._deadline:
            return self._expiry_reason()
        if responses and (self._latest_completion is None or self._latest_completion > wire_observed_at):
            return "provider-completion-after-wire-terminal"
        if baseline["tokens"] != total or baseline["reason"] == "cumulative-counter-regressed":
            return "retained-counter-mismatch"
        return None
