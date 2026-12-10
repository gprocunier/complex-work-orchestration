"""Decode a closed request roster on an already bound original stdio connection."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
from math import isfinite
from time import monotonic
from types import MappingProxyType
from typing import Any

from cwo_core.protocol_frames import Notification, PreparationError, Response, is_protocol_text, request_id_key
from cwo_core.supervision.registered_pool_rollout import TOKEN_COMPONENTS, cumulative_tokens


RECEIPTS = "turn/requestAdmission/terminalReceipts"
_IDENTITY = {"workerId", "wireEpoch", "threadId", "rootTurnId"}
_START_IDS = {"threadStartRequestId", "turnStartRequestId"}
_BINDING = _IDENTITY | _START_IDS
_SEAL = _BINDING | {"sealRequestId", "cutoff", "capacityRefused", "hardStop"}
_CHUNK = _SEAL | {"firstSequence", "lastChunk", "attempts"}
_NO_USAGE = {"pending", "proven-unsent", "non-generating-warmup", "conflicting-usage"}
_HARD_STOP_REASONS = (None, "hard-deadline", "operator-kill", "containment", "grace-expired")


@dataclass(frozen=True, slots=True)
class AttemptReceipt:
    sequence: int
    status: str
    observed_at: float
    response_id: str | None = None
    usage: Mapping[str, int] | None = None


@dataclass(frozen=True, slots=True)
class ClosedRequestRoster:
    seal_request_id: int | str
    cutoff: int
    capacity_refused: bool
    hard_stop: str | None
    attempts: tuple[AttemptReceipt, ...]
    terminal_status: str
    terminal_observed_at: float
    seal_observed_at: float


class OriginalReceiptIngress:
    """Collect one root's classified frames and writer callback in serialized order."""

    def __init__(self, binding: Mapping[str, int | str], *, clock: Callable[[], float] = monotonic) -> None:
        if binding.keys() != _BINDING or any(not is_protocol_text(binding[key]) for key in _IDENTITY):
            raise PreparationError("receipt-binding")
        self._start_keys = {request_id_key(binding[key]) for key in _START_IDS}
        self._binding, self._clock = dict(binding), clock
        self._seal_id: int | str | None = None
        self._deadline: float | None = None
        self._sealed_on_wire = False
        self._ack_time: float | None = None
        self._seal_metadata: tuple[int, bool, str | None] | None = None
        self._chunk_seal_id: int | str | None = None
        self._attempts: dict[int | str, AttemptReceipt] = {}
        self._last_chunk = False
        self.terminal: tuple[str, float] | None = None
        self.failure: str | None = None

    def _require(self, condition: bool, reason: str) -> None:
        if self.failure is not None or not condition:
            self.failure = self.failure or reason
            raise PreparationError(self.failure)

    def expect_seal(self, request_id: int | str, *, deadline: float) -> None:
        """Reserve the host's independent seal RPC id before writing the request."""
        key = request_id_key(request_id)
        self._require(self._seal_id is None and key not in self._start_keys, "seal-request-id")
        self._require(type(deadline) in (int, float) and isfinite(deadline), "seal-deadline")
        self._seal_id, self._deadline = request_id, deadline

    def seal_written(self, request_id: int | str) -> None:
        """Record the transport's successful physical-write callback."""
        self._require(self._matches_seal(request_id) and not self._sealed_on_wire, "seal-write-id")
        self._sealed_on_wire = True

    def _matches_seal(self, request_id: object) -> bool:
        return self._seal_id is not None and type(request_id) is type(self._seal_id) and request_id == self._seal_id

    @property
    def scope(self) -> tuple[str, str]:
        return str(self._binding["threadId"]), str(self._binding["rootTurnId"])

    @property
    def deadline(self) -> float | None:
        return self._deadline

    def _observe_metadata(self, value: Any, *, ack: bool = False) -> None:
        self._require(type(value) is dict and value.keys() == (_SEAL if ack else _CHUNK), "receipt-fields")
        self._require(all(type(value[key]) is type(expected) and value[key] == expected
                          for key, expected in self._binding.items()), "receipt-binding")
        cutoff, capacity, hard_stop = value["cutoff"], value["capacityRefused"], value["hardStop"]
        self._require(type(cutoff) is int and 0 <= cutoff <= 256 and type(capacity) is bool, "receipt-cutoff")
        self._require(hard_stop in _HARD_STOP_REASONS, "receipt-hard-stop")
        seal_id = value["sealRequestId"]
        self._require((self._sealed_on_wire and self._matches_seal(seal_id)) or (not ack and seal_id is None),
                      "seal-ack-id" if ack else "receipt-seal-id")
        metadata = cutoff, capacity, hard_stop
        self._require(self._seal_metadata in (None, metadata)
                      and (ack or not self._attempts or seal_id == self._chunk_seal_id), "seal-receipt-conflict")
        self._seal_metadata = metadata

    def observe_ack(self, frame: Response) -> None:
        """Accept only a response routed to the seal RPC by the original reader."""
        observed_at = self._clock()
        self._require(self._ack_time is None and self._matches_seal(frame.request_id), "seal-ack-id")
        self._observe_metadata(json.loads(frame.frame_json).get("result"), ack=True)
        self._ack_time = observed_at

    def observe_notification(self, frame: Notification) -> None:
        if frame.method not in (RECEIPTS, "turn/completed"):
            return
        observed_at = self._clock()
        params = json.loads(frame.frame_json)["params"]
        if frame.method == RECEIPTS:
            self._observe_chunk(params, observed_at)
            return
        turn = params.get("turn")
        self._require(self.terminal is None and params.get("threadId") == self._binding["threadId"]
                      and type(turn) is dict and turn.get("id") == self._binding["rootTurnId"], "terminal-binding")
        status = turn.get("status")
        self._require(status in ("completed", "interrupted", "failed"), "terminal-status")
        self.terminal = status, observed_at

    def _observe_chunk(self, params: dict[str, Any], observed_at: float) -> None:
        self._require(self.terminal is None and not self._last_chunk, "receipt-after-end")
        self._observe_metadata(params)
        cutoff, start, last, rows = params["cutoff"], params["firstSequence"], params["lastChunk"], params["attempts"]
        self._require(type(start) is int and start == len(self._attempts) + 1 and type(last) is bool
                      and type(rows) is list and len(rows) <= 16 and (bool(rows) or cutoff == 0), "receipt-chunk")
        end = start - 1 + len(rows)
        self._require(end <= cutoff and last == (end == cutoff), "receipt-chunk")
        for sequence, row in enumerate(rows, start):
            receipt = self._attempt(row, sequence, observed_at)
            self._attempts[receipt.response_id or sequence] = receipt
        self._chunk_seal_id, self._last_chunk = params["sealRequestId"], last

    def _attempt(self, row: Any, sequence: int, observed_at: float) -> AttemptReceipt:
        self._require(type(row) is dict and type(row.get("sequence")) is int
                      and row["sequence"] == sequence and type(row.get("status")) is str, "receipt-row")
        status = row["status"]
        fields = {"sequence", "status"}
        if status in _NO_USAGE:
            self._require(row.keys() == fields, "receipt-row")
            return AttemptReceipt(sequence, status, observed_at)
        self._require(status == "completed" and row.keys() == fields | {"responseId", "usage"}, "receipt-row")
        response_id, usage = row["responseId"], row["usage"]
        self._require(is_protocol_text(response_id) and response_id not in self._attempts, "receipt-response-id")
        counter = cumulative_tokens(usage, normalized=True)
        self._require(counter is not None and usage.keys() == set(TOKEN_COMPONENTS), "receipt-counter")
        return AttemptReceipt(sequence, status, observed_at, response_id, MappingProxyType(counter))

    def closed_roster(self) -> ClosedRequestRoster | None:
        if (self.failure is not None or not self._last_chunk or not self._sealed_on_wire
                or self._seal_id is None or self._ack_time is None or self.terminal is None
                or self._deadline is None or self._clock() >= self._deadline):
            return None
        assert self._seal_metadata is not None
        return ClosedRequestRoster(self._seal_id, *self._seal_metadata, tuple(self._attempts.values()),
                                  *self.terminal, self._ack_time)
