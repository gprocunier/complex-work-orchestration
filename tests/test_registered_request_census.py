"""Exercise the retained request census without a worker process or provider."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from threading import Event, Thread
from time import monotonic
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.protocol_frames import PreparationError, classify_message, decode_protocol_frame  # noqa: E402
from cwo_core.supervision.original_wire_receipts import RECEIPTS, OriginalReceiptIngress  # noqa: E402
from cwo_core.supervision.registered_request_census import RegisteredRequestCensus  # noqa: E402
from cwo_core.supervision.registered_pool_rollout import choose_usage  # noqa: E402


THREAD = "thread-one"
TURN = "turn-one"
FIRST = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 1, "total": 14}
SECOND = {"input": 15, "cached_input": 0, "output": 4, "reasoning": 2, "total": 19}
COMBINED = {key: FIRST[key] + SECOND[key] for key in FIRST}


def durable(count: dict[str, int]) -> dict[str, int]:
    return dict(zip(("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens", "total_tokens"),
                    (count[key] for key in FIRST), strict=True))


def usage_row(response_id: str, usage: dict[str, int], total: dict[str, int]) -> dict:
    return {"type": "token_usage_record", "payload": {
        "thread_id": THREAD, "session_id": THREAD, "turn_id": TURN, "root_turn_id": TURN,
        "response_id": response_id, "usage": durable(usage),
        "turn_token_usage": durable(total), "thread_token_usage": durable(total),
    }}


def counter_row(total: dict[str, int], turn_id: str = TURN) -> dict:
    return {"type": "event_msg", "payload": {"type": "token_count", "turn_id": turn_id,
                                             "info": {"total_token_usage": durable(total)}}}


TERMINAL = {"type": "event_msg", "payload": {"type": "task_failed", "turn_id": TURN}}


BINDING = {"workerId": "worker-one", "wireEpoch": "pipe-one", "threadId": THREAD, "rootTurnId": TURN,
           "threadStartRequestId": 1, "turnStartRequestId": "turn-start"}
SEAL_ID = 3


def frame(message):
    return classify_message(decode_protocol_frame(json.dumps(message).encode()))


def metadata(cutoff, **changes):
    return dict(dict(BINDING, sealRequestId=SEAL_ID, cutoff=cutoff, capacityRefused=False, hardStop=None), **changes)


def ack(cutoff, *, request_id=SEAL_ID, **changes):
    return frame({"id": request_id, "result": metadata(cutoff, **changes)})


def chunk(cutoff, rows, *, start=1, last=True, **changes):
    return frame({"method": RECEIPTS, "emittedAtMs": 100000, "params": dict(
        metadata(cutoff, **changes), firstSequence=start, lastChunk=last, attempts=rows,
    )})


def completed(sequence, response_id="first", usage=FIRST):
    return {"sequence": sequence, "status": "completed", "responseId": response_id, "usage": usage}


def terminal(**changes):
    return frame({"method": "turn/completed", "emittedAtMs": 100001, "params": {
        "threadId": THREAD, "turn": dict({"id": TURN, "status": "failed"}, **changes),
    }})


class RegisteredRequestCensusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 4.0
        self.owner = self.make_owner()

    def make_owner(self, *, hard_deadline=20, max_requests=256, clock=None) -> RegisteredRequestCensus:
        clock = (lambda: self.now) if clock is None else clock
        ingress = OriginalReceiptIngress(BINDING, clock=clock)
        owner = RegisteredRequestCensus(hard_deadline=hard_deadline, max_requests=max_requests, clock=clock,
                                        original_wire=ingress)
        owner.bind_original(THREAD, TURN)
        return owner

    def close_roster(self, owner, *attempts, cutoff=8, status="failed", acknowledge=True,
                     observed_at=None, **flags):
        cutoff = owner.seal(cutoff)
        wire = owner._original_wire
        wire.expect_seal(SEAL_ID, deadline=cutoff)
        wire.seal_written(SEAL_ID)
        wire.observe_notification(chunk(len(attempts), list(attempts), **flags))
        receipt_time = self.now
        if observed_at is not None:
            self.now = observed_at
        try:
            wire.observe_notification(terminal(status=status))
        finally:
            self.now = receipt_time
        if acknowledge:
            wire.observe_ack(ack(len(attempts), **flags))
            return owner.import_closed_roster()
        return False

    def settle(self, rows: list[dict], *, owner: RegisteredRequestCensus | None = None,
               wire_counter: dict[str, int] | None = FIRST, turn_id: str = TURN) -> dict:
        return (owner or self.owner).settle(
            rows, thread_id=THREAD, turn_id=turn_id, wire_counter=wire_counter, wire_status=None,
        )

    def test_first_seal_keeps_its_absolute_cutoff(self) -> None:
        self.now = 5
        self.assertIsNone(self.owner.sealed_cutoff)
        self.assertEqual(self.owner.seal(8), 8)
        self.assertEqual(self.owner.seal(19), 8)
        self.assertEqual(self.owner.seal(3), 8)
        self.assertEqual(self.owner.sealed_cutoff, 8)
        self.assertTrue(self.close_roster(self.owner, completed(1, "response-one"),
                                         completed(2, "response-two", SECOND), observed_at=6))
        self.assertIsNone(self.owner.wait_until_ready())
        self.now = 9
        rows = [usage_row("response-one", FIRST, FIRST), usage_row("response-two", SECOND, COMBINED), TERMINAL]
        self.assertEqual(self.settle(rows, wire_counter=COMBINED),
                         {"state": "drained", "tokens": COMBINED, "reason": None})

    def test_known_no_generation_receipts_can_close_the_census(self) -> None:
        for outcome in ("proven-unsent", "non-generating-warmup"):
            with self.subTest(outcome=outcome):
                owner = self.make_owner()
                owner.seal(8)
                self.assertEqual(owner.readiness(), "request-roster-unconfirmed")
                self.assertEqual(owner.wait_until_ready(cutoff=self.now), "request-roster-unconfirmed")
                self.assertIsNotNone(owner.readiness())
                self.assertTrue(self.close_roster(owner, completed(1, "response-one"),
                                                 {"sequence": 2, "status": outcome}))
                self.assertIsNone(owner.readiness())
                self.assertIsNone(owner.readiness())
                rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
                self.assertEqual(self.settle(rows, owner=owner),
                                 {"state": "drained", "tokens": FIRST, "reason": None})

    def test_pending_attempt_preserves_corroborated_usage(self) -> None:
        self.assertTrue(self.close_roster(self.owner, completed(1, "response-one"),
                                         {"sequence": 2, "status": "pending"}))
        self.assertIsNotNone(self.owner.readiness())
        retained = usage_row("response-one", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        self.assertEqual(self.settle([retained], wire_counter=None),
                         {"state": "incomplete", "tokens": FIRST, "reason": "original-request-pending"})

    def test_no_generation_receipt_requires_the_original_binding_and_unused_sequence(self) -> None:
        unsent = {"sequence": 1, "status": "proven-unsent"}
        warmup = {"sequence": 1, "status": "non-generating-warmup"}
        for attempts, changes, reason in (
            ([unsent], {"wireEpoch": "foreign-wire"}, "receipt-binding"),
            ([unsent, warmup], {}, "receipt-row"),
            ([completed(1, "response-one"), warmup], {}, "receipt-row"),
        ):
            with self.subTest(reason=reason, attempts=attempts):
                owner = self.make_owner()
                with self.assertRaisesRegex(PreparationError, reason):
                    self.close_roster(owner, *attempts, **changes)
                self.assertFalse(owner.import_closed_roster())
                self.assertEqual(owner.readiness(), "original-receipt-conflict")

    def test_no_generation_only_census_cannot_prove_zero_usage(self) -> None:
        self.assertTrue(self.close_roster(self.owner, {"sequence": 1, "status": "non-generating-warmup"}))
        self.assertIsNone(self.owner.wait_until_ready())
        self.assertEqual(self.settle([TERMINAL], wire_counter=None),
                         {"state": "incomplete", "tokens": None, "reason": "request-census-empty"})

    def test_closed_non_generating_roster_accepts_explicit_zero_usage(self) -> None:
        zero = dict.fromkeys(FIRST, 0)
        terminal = {"type": "event_msg", "payload": dict(
            TERMINAL["payload"], info={"total_token_usage": durable(zero)},
        )}
        for statuses in ((), ("proven-unsent",), ("non-generating-warmup",)):
            with self.subTest(statuses=statuses):
                owner = self.make_owner()
                attempts = [{"sequence": sequence, "status": status} for sequence, status in enumerate(statuses, 1)]
                self.assertTrue(self.close_roster(owner, *attempts))
                self.assertEqual(self.settle([terminal], owner=owner, wire_counter=zero),
                                 {"state": "drained", "tokens": zero, "reason": None})

    def test_zero_usage_requires_corroboration_from_the_original_turn(self) -> None:
        zero = dict.fromkeys(FIRST, 0)
        terminal = {"type": "event_msg", "payload": dict(
            TERMINAL["payload"], info={"total_token_usage": durable(zero)},
        )}
        cases = (
            ("missing wire counter", [terminal], None, 5, TURN, "request-census-empty"),
            ("missing archive counter", [TERMINAL], zero, 5, TURN, "request-census-empty"),
            ("nonzero wire counter", [terminal], FIRST, 5, TURN, "request-census-empty"),
            ("unexpected response", [usage_row("unexpected", zero, zero), terminal], zero, 5, TURN,
             "response-census-mismatch"),
            ("different turn", [terminal], zero, 5, "other-turn", "original-turn-unconfirmed"),
            ("hard deadline", [terminal], zero, 20, TURN, "hard-deadline"),
        )
        for name, rows, wire, when, turn, reason in cases:
            with self.subTest(name=name):
                self.now = 4
                owner = self.make_owner()
                self.assertTrue(self.close_roster(owner))
                self.now = when
                result = self.settle(rows, owner=owner, wire_counter=wire, turn_id=turn)
                self.assertEqual((result["state"], result["reason"]), ("incomplete", reason))

    def test_no_generation_receipt_cannot_follow_wire_terminal_within_cutoff(self) -> None:
        self.owner.seal(8)
        wire = self.owner._original_wire
        wire.expect_seal(SEAL_ID, deadline=8)
        wire.seal_written(SEAL_ID)
        wire.observe_ack(ack(2))
        wire.observe_notification(chunk(2, [completed(1, "response-one")], last=False))
        wire.observe_notification(terminal())
        self.now = 5
        with self.assertRaisesRegex(PreparationError, "receipt-after-end"):
            wire.observe_notification(chunk(2, [{"sequence": 2, "status": "proven-unsent"}], start=2))
        self.assertFalse(self.owner.import_closed_roster())
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        self.assertEqual(self.settle(rows),
                         {"state": "incomplete", "tokens": FIRST, "reason": "original-receipt-conflict"})

    def test_no_generation_receipt_deadlines(self) -> None:
        for cutoff, now, reason in ((8, 8, "grace-expired"), (25, 20, "hard-deadline")):
            with self.subTest(cutoff=cutoff):
                self.now = 4
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"),
                                  {"sequence": 2, "status": "proven-unsent"}, cutoff=cutoff, acknowledge=False)
                self.now = now
                owner._original_wire.observe_ack(ack(2))
                self.assertFalse(owner.import_closed_roster())
                rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
                self.assertEqual(self.settle(rows, owner=owner),
                                 {"state": "incomplete", "tokens": FIRST, "reason": reason})

    def test_open_bound_and_inert_unbound_census_cannot_prove_exact_usage(self) -> None:
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        self.assertEqual(self.settle(rows)["reason"], "admission-open")
        reservation = RegisteredRequestCensus(hard_deadline=20, clock=lambda: self.now)
        self.assertFalse(reservation.can_seal_original(THREAD, TURN, hard_deadline=20))
        reservation.seal(8)
        self.assertEqual(reservation.wait_until_ready(), "original-turn-unconfirmed")
        self.assertEqual(self.settle(rows, owner=reservation),
                         {"state": "incomplete", "tokens": None, "reason": "original-turn-unconfirmed"})
        with self.assertRaisesRegex(ValueError, "already bound or sealed"):
            reservation.bind_original_wire(self.owner._original_wire)
        self.now = 8
        self.assertEqual(reservation.readiness(), "grace-expired")
        self.now = 4
        self.close_roster(self.owner, completed(1, "response-one"))
        self.assertEqual(self.settle(rows, turn_id="a-sibling-turn"),
                         {"state": "incomplete", "tokens": None, "reason": "original-turn-unconfirmed"})
        self.assertEqual(self.settle(rows)["state"], "drained")

    def test_reservation_pins_exactly_one_original_ingress(self) -> None:
        reservation = RegisteredRequestCensus(hard_deadline=20, clock=lambda: self.now)
        reservation.bind_original(THREAD, TURN)
        wrong_turn = OriginalReceiptIngress({**BINDING, "rootTurnId": "alien-turn"})
        with self.assertRaisesRegex(ValueError, "differ from receipt ingress"):
            reservation.bind_original_wire(wrong_turn)
        ingress = OriginalReceiptIngress(BINDING, clock=lambda: self.now)
        reservation.bind_original_wire(ingress)
        reservation.bind_original_wire(ingress)
        self.assertTrue(reservation.can_seal_original(THREAD, TURN, hard_deadline=20))
        with self.assertRaisesRegex(ValueError, "already bound or sealed"):
            reservation.bind_original_wire(self.owner._original_wire)
        with self.assertRaisesRegex(ValueError, "thread and turn already bound"):
            reservation.bind_original(THREAD, "another-turn")
        self.assertTrue(self.close_roster(reservation, completed(1, "response-one")))
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        self.assertEqual(reservation.settle(rows, thread_id=THREAD, turn_id=TURN, wire_counter=FIRST,
                                            wire_status="completed", wire_observed_at=99),
                         {"state": "drained", "tokens": FIRST, "reason": None})

    def test_duplicate_provider_completion_sequence_or_response_id_invalidates_exactness(self) -> None:
        for sequence, reason in ((1, "receipt-row"), (2, "receipt-response-id")):
            with self.subTest(sequence=sequence):
                owner = self.make_owner()
                with self.assertRaisesRegex(PreparationError, reason):
                    self.close_roster(owner, completed(1, "response-one"), completed(sequence, "response-one"))
                self.assertFalse(owner.import_closed_roster())
                self.assertEqual(self.settle([usage_row("response-one", FIRST, FIRST), TERMINAL], owner=owner)["reason"],
                                 "original-receipt-conflict")

    def test_invalid_provider_count_or_identifier_invalidates_exactness(self) -> None:
        for response_id, usage in (("", FIRST), ("response-one", {**FIRST, "input": True}),
                                   ("response-one", {**FIRST, "total": 15})):
            with self.subTest(response_id=response_id, usage=usage):
                owner = self.make_owner()
                with self.assertRaisesRegex(PreparationError, "receipt-response-id" if not response_id else "receipt-counter"):
                    self.close_roster(owner, completed(1, response_id, usage))
                self.assertFalse(owner.import_closed_roster())
                self.assertEqual(self.settle([usage_row("response-one", FIRST, FIRST), TERMINAL], owner=owner)["state"],
                                 "incomplete")

    def test_missing_duplicate_unknown_or_misattributed_durable_response(self) -> None:
        valid = usage_row("response-one", FIRST, FIRST)
        wrong_scope = usage_row("response-one", FIRST, FIRST)
        wrong_scope["payload"]["session_id"] = "sibling-session"
        sibling_turn = usage_row("response-one", FIRST, FIRST)
        sibling_turn["payload"].update(turn_id="sibling-turn", root_turn_id="sibling-turn")
        alias = usage_row("response-one", FIRST, FIRST)
        alias["payload"]["turnId"] = "sibling-turn"
        response_alias = usage_row("response-one", FIRST, FIRST)
        response_alias["payload"]["responseId"] = "sibling-response"
        for rows in ([], [valid, valid], [valid, usage_row("unknown", FIRST, FIRST)], [valid, wrong_scope],
                     [valid, sibling_turn], [alias], [response_alias]):
            with self.subTest(rows=rows):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                self.assertEqual(self.settle([*rows, TERMINAL], owner=owner),
                                 {"state": "incomplete", "tokens": FIRST, "reason": "response-census-mismatch"})

    def test_unknown_durable_response_requires_unambiguous_scope(self) -> None:
        valid = usage_row("response-one", FIRST, FIRST)
        prior = usage_row("prior-response", FIRST, FIRST)
        prior["payload"].update(turn_id="prior-turn", root_turn_id="prior-turn")
        for fields in ({}, {"thread_id": THREAD, "session_id": THREAD},
                       {"threadId": THREAD, "sessionId": THREAD, "turnId": "prior-turn", "rootTurnId": "prior-turn"},
                       {"thread_id": THREAD, "session_id": THREAD, "turn_id": "prior-turn", "root_turn_id": "other-turn"},
                       {"thread_id": THREAD, "session_id": THREAD, "turn_id": "prior-turn", "root_turn_id": "prior-turn",
                        "turnId": TURN}):
            with self.subTest(fields=fields):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                malformed = {"type": "token_usage_record", "payload": {"response_id": "unknown-response", **fields}}
                self.assertEqual(self.settle([prior, valid, malformed, TERMINAL], owner=owner),
                                 {"state": "incomplete", "tokens": FIRST, "reason": "response-census-mismatch"})
        self.close_roster(self.owner, completed(1, "response-one"))
        self.assertEqual(self.settle([prior, valid, TERMINAL]), {"state": "drained", "tokens": FIRST, "reason": None})

    def test_ambiguous_archived_usage_cannot_increase_the_lower_bound(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        ambiguous = usage_row("unknown-response", SECOND, COMBINED)
        ambiguous["payload"]["turnId"] = "sibling-turn"
        rows = [usage_row("response-one", FIRST, FIRST), ambiguous, TERMINAL]
        self.assertEqual(self.settle(rows),
                         {"state": "incomplete", "tokens": FIRST, "reason": "response-census-mismatch"})

    def test_rollout_totals_and_wire_terminal_must_both_agree(self) -> None:
        for rows, wire_status, wire_counter, reason in (
            ([usage_row("response-one", FIRST, SECOND), TERMINAL], "failed", FIRST, "rollout-counter-mismatch"),
            ([usage_row("response-one", SECOND, SECOND), TERMINAL], "failed", FIRST, "response-counter-mismatch"),
            ([usage_row("response-one", FIRST, FIRST), TERMINAL], "completed", FIRST, "archive-terminal-unconfirmed"),
            ([usage_row("response-one", FIRST, FIRST), TERMINAL, TERMINAL], "failed", FIRST, "archive-terminal-unconfirmed"),
            ([usage_row("response-one", FIRST, FIRST)], "failed", FIRST, "archive-terminal-unconfirmed"),
            ([usage_row("response-one", FIRST, FIRST), TERMINAL], "failed", None, "wire-counter-unconfirmed"),
        ):
            with self.subTest(reason=reason):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"), status=wire_status)
                self.assertEqual(self.settle(rows, owner=owner, wire_counter=wire_counter)["reason"],
                                 reason)

    def test_stronger_durable_lower_bound_survives_a_matching_census(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        row = {"type": "event_msg", "payload": {"type": "token_count", "turn_id": TURN,
                                                   "info": {"total_token_usage": durable(SECOND)}}}
        self.assertEqual(self.settle([usage_row("response-one", FIRST, FIRST), row, TERMINAL]),
                         {"state": "incomplete", "tokens": SECOND, "reason": "retained-counter-mismatch"})

    def test_earlier_archived_counter_cannot_exceed_a_final_token_component(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"), completed(2, "response-two", SECOND))
        earlier = {**FIRST, "input": 5, "output": 9}
        rows = [
            usage_row("response-one", FIRST, FIRST),
            {"type": "event_msg", "payload": {"type": "token_count", "turn_id": TURN,
                                               "info": {"total_token_usage": durable(earlier)}}},
            usage_row("response-two", SECOND, COMBINED),
            TERMINAL,
        ]
        self.assertEqual(self.settle(rows, wire_counter=COMBINED),
                         {"state": "incomplete", "tokens": COMBINED, "reason": "retained-counter-mismatch"})

    def test_earlier_archived_component_regression_cannot_prove_drain(self) -> None:
        regressed = {**COMBINED, "cached_input": FIRST["cached_input"] - 1}
        total = {key: COMBINED[key] + count for key, count in FIRST.items()}
        for middle, turn_id, reason in (
            (regressed, TURN, "retained-counter-mismatch"),
            (COMBINED, TURN, None),
            (regressed, "sibling-turn", None),
        ):
            with self.subTest(middle=middle, turn_id=turn_id):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"), completed(2, "response-two", SECOND),
                                  completed(3, "response-three"))
                rows = [
                    {"type": "event_msg", "payload": {"type": "task_started", "turn_id": TURN}},
                    usage_row("response-one", FIRST, FIRST),
                    counter_row(FIRST),
                    usage_row("response-two", SECOND, COMBINED),
                    counter_row(middle, turn_id),
                    usage_row("response-three", FIRST, total),
                    counter_row(total),
                    TERMINAL,
                ]
                self.assertEqual(self.settle(rows, owner=owner, wire_counter=total),
                                 {"state": "incomplete" if reason else "drained", "tokens": total, "reason": reason})

    def test_noncanonical_original_turn_counter_cannot_prove_drain(self) -> None:
        for scope, reason in (
            ({"turn_id": TURN, "turnId": "sibling-turn"}, "retained-counter-mismatch"),
            ({"turn_id": "sibling-turn", "turnId": TURN}, "retained-counter-mismatch"),
            ({"turnId": TURN}, "retained-counter-mismatch"),
            ({"turn_id": "sibling-turn", "turnId": "sibling-turn"}, None),
        ):
            with self.subTest(scope=scope):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                suspect = {"type": "event_msg", "payload": {
                    "type": "token_count", **scope, "info": {"total_token_usage": durable(SECOND)},
                }}
                rows = [usage_row("response-one", FIRST, FIRST), suspect, TERMINAL]
                self.assertEqual(self.settle(rows, owner=owner),
                                 {"state": "incomplete" if reason else "drained", "tokens": FIRST, "reason": reason})

    def test_archived_counter_after_final_response_must_agree_with_the_census(self) -> None:
        for latest in (FIRST, {**COMBINED, "cached_input": 1}, COMBINED, None):
            with self.subTest(latest=latest):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"), completed(2, "response-two", SECOND))
                rows = [
                    {"type": "event_msg", "payload": {"type": "task_started", "turn_id": TURN}},
                    usage_row("response-one", FIRST, FIRST),
                    {"type": "event_msg", "payload": {"type": "token_count", "turn_id": TURN,
                                                       "info": {"total_token_usage": durable(FIRST)}}},
                    usage_row("response-two", SECOND, COMBINED),
                ]
                if latest is not None:
                    rows.append({"type": "event_msg", "payload": {"type": "token_count",
                                                                   "info": {"total_token_usage": durable(latest)}}})
                rows.append(TERMINAL)
                matches = latest is None or latest == COMBINED
                result = self.settle(rows, owner=owner, wire_counter=COMBINED)
                self.assertEqual(result["state"], "drained" if matches else "incomplete")
                self.assertEqual(result["reason"], None if matches else "retained-counter-mismatch")
                self.assertEqual(result["tokens"]["total"], COMBINED["total"])

    def test_malformed_latest_archived_counter_cannot_prove_drain(self) -> None:
        valid = {"type": "event_msg", "payload": {"type": "token_count", "turn_id": TURN,
                                                   "info": {"total_token_usage": durable(FIRST)}}}
        for info, state, reason in ((None, "drained", None), ({}, "incomplete", "retained-counter-mismatch"),
                                    ({"total_token_usage": {**durable(FIRST), "total_tokens": True}},
                                     "incomplete", "retained-counter-mismatch")):
            with self.subTest(info=info):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                latest = {"type": "event_msg", "payload": {"type": "token_count", "turn_id": TURN, "info": info}}
                rows = [usage_row("response-one", FIRST, FIRST), valid, latest, TERMINAL]
                self.assertEqual(self.settle(rows, owner=owner), {"state": state, "tokens": FIRST, "reason": reason})

    def test_provider_usage_row_must_precede_the_archived_terminal(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        rows = [TERMINAL, usage_row("response-one", FIRST, FIRST)]
        self.assertEqual(self.settle(rows),
                         {"state": "incomplete", "tokens": FIRST, "reason": "archive-response-after-terminal"})

    def test_provider_completion_cannot_follow_the_wire_terminal(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"), observed_at=3)
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        self.assertEqual(self.settle(rows),
                         {"state": "incomplete", "tokens": FIRST, "reason": "provider-completion-after-wire-terminal"})

    def test_first_settlement_cannot_cross_the_hard_deadline_during_verification(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]

        def reach_deadline(*args: object) -> dict:
            self.now = 20
            return choose_usage(*args)

        with patch("cwo_core.supervision.registered_request_census.choose_usage", side_effect=reach_deadline):
            self.assertEqual(self.settle(rows), {"state": "incomplete", "tokens": FIRST, "reason": "hard-deadline"})

    def test_hard_limit_and_late_evidence(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"), cutoff=30, acknowledge=False)
        self.assertEqual(self.owner.sealed_cutoff, 20)
        self.now = 22
        self.owner._original_wire.observe_ack(ack(1))
        self.assertFalse(self.owner.import_closed_roster())
        self.assertEqual(self.settle([usage_row("response-one", FIRST, FIRST), TERMINAL])["reason"], "hard-deadline")
        self.now = 4
        owner = self.make_owner()
        self.close_roster(owner, completed(1, "response-one"), acknowledge=False)
        self.now = 9
        owner._original_wire.observe_ack(ack(1))
        self.assertFalse(owner.import_closed_roster())
        self.assertEqual(owner.wait_until_ready(), "grace-expired")
        self.assertEqual(self.settle([], owner=owner),
                         {"state": "incomplete", "tokens": FIRST, "reason": "grace-expired"})

    def test_stop_preserves_corroborated_response_usage_without_cumulative_or_wire_counter(self) -> None:
        for reason in ("grace-expired", "hard-stop"):
            with self.subTest(reason=reason):
                self.now = 4
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                self.now = 8
                owner.preempt(reason)
                retained = usage_row("response-one", FIRST, FIRST)
                del retained["payload"]["thread_token_usage"]
                self.assertEqual(self.settle([retained], owner=owner, wire_counter=None),
                                 {"state": "incomplete", "tokens": FIRST, "reason": reason})

    def test_unmatched_or_ambiguous_response_cannot_supply_a_bound(self) -> None:
        retained = usage_row("response-one", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        sibling = {**retained, "payload": {**retained["payload"], "turn_id": "sibling", "root_turn_id": "sibling"}}
        mismatch = {**retained, "payload": {**retained["payload"], "usage": durable(SECOND)}}
        alias = {"type": "token_usage_record", "payload": {"responseId": "response-one"}}
        for rows in ([], [sibling], [mismatch], [retained, retained], [retained, sibling], [retained, alias]):
            with self.subTest(rows=rows):
                owner = self.make_owner()
                self.close_roster(owner, completed(1, "response-one"))
                owner.preempt("hard-stop")
                self.assertEqual(self.settle(rows, owner=owner, wire_counter=None),
                                 {"state": "incomplete", "tokens": None, "reason": "hard-stop"})

    def test_incomplete_bound_adds_only_distinct_corroborated_responses(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"), completed(2, "response-two", SECOND),
                          completed(3, "response-without-record", SECOND))
        self.owner.preempt("hard-stop")
        retained = [usage_row("response-one", FIRST, FIRST), usage_row("response-two", SECOND, COMBINED)]
        for row in retained:
            del row["payload"]["thread_token_usage"]
        self.assertEqual(self.settle(retained), {"state": "incomplete", "tokens": COMBINED, "reason": "hard-stop"})

    def test_repeated_response_keeps_only_verified_bounds_for_drain_and_hard_stop(self) -> None:
        doubled = {key: value * 2 for key, value in FIRST.items()}
        inflated = {key: doubled[key] + SECOND[key] for key in FIRST}
        rows = [usage_row("response-one", FIRST, FIRST), counter_row(FIRST),
                usage_row("response-one", FIRST, doubled), counter_row(doubled),
                usage_row("response-two", SECOND, inflated), counter_row(inflated), TERMINAL]
        for preempted in (False, True):
            for corroborated, bound in ((False, FIRST), (True, SECOND)):
                with self.subTest(preempted=preempted, corroborated=corroborated):
                    owner = self.make_owner()
                    attempts = [completed(1, "response-one")]
                    if corroborated:
                        attempts.append(completed(2, "response-two", SECOND))
                    self.close_roster(owner, *attempts)
                    if preempted:
                        owner.preempt("hard-stop")
                    reason = "hard-stop" if preempted else "response-census-mismatch"
                    expected = {"state": "incomplete", "tokens": bound, "reason": reason}
                    self.assertEqual(self.settle(rows, owner=owner, wire_counter=inflated), expected)
                    self.assertEqual(self.settle(rows, owner=owner, wire_counter=inflated), expected)

    def test_misattributed_response_repeat_cannot_inflate_the_lower_bound(self) -> None:
        doubled = {key: value * 2 for key, value in FIRST.items()}
        cases = (
            ("conflicting turn alias", None, {"turnId": "sibling"}),
            ("replacement response alias", "response_id", {"responseId": "response-one"}),
            ("replacement turn alias", "turn_id", {"turnId": TURN}),
        )
        for case, replaced, aliases in cases:
            original = usage_row("response-one", FIRST, FIRST)
            replay = usage_row("response-one", FIRST, doubled)
            if replaced is not None:
                del replay["payload"][replaced]
            replay["payload"].update(aliases)
            rows = [original, replay, counter_row(doubled), TERMINAL]
            for preempted in (False, True):
                with self.subTest(case=case, preempted=preempted):
                    owner = self.make_owner()
                    self.assertTrue(self.close_roster(owner, completed(1, "response-one")))
                    if preempted:
                        owner.preempt("hard-stop")
                    reason = "hard-stop" if preempted else "response-census-mismatch"
                    self.assertEqual(self.settle(rows, owner=owner, wire_counter=doubled),
                                     {"state": "incomplete", "tokens": FIRST, "reason": reason})

    def test_wire_terminal_must_be_observed_and_not_from_the_future(self) -> None:
        self.owner.seal(8)
        wire = self.owner._original_wire
        wire.expect_seal(SEAL_ID, deadline=8)
        wire.seal_written(SEAL_ID)
        wire.observe_ack(ack(1))
        wire.observe_notification(chunk(1, [completed(1, "response-one")]))
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        self.assertFalse(self.owner.import_closed_roster())
        self.assertEqual(self.settle(rows)["reason"], "request-roster-unconfirmed")
        self.now = 6
        wire.observe_notification(terminal())
        self.now = 5
        self.assertTrue(self.owner.import_closed_roster())
        self.assertEqual(self.settle(rows)["reason"], "wire-counter-unconfirmed")

    def test_sealing_after_the_first_cutoff_does_not_adopt_a_late_completion(self) -> None:
        wire = self.owner._original_wire
        wire.observe_notification(chunk(1, [completed(1, "response-one")], sealRequestId=None))
        wire.observe_notification(terminal())
        self.assertEqual(self.owner.seal(3.5), 3.5)
        wire.expect_seal(SEAL_ID, deadline=3.5)
        wire.seal_written(SEAL_ID)
        wire.observe_ack(ack(1))
        self.assertFalse(self.owner.import_closed_roster())
        self.assertEqual(self.owner.wait_until_ready(), "grace-expired")
        retained = usage_row("response-one", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        self.assertEqual(self.settle([retained, TERMINAL], wire_counter=None),
                         {"state": "incomplete", "tokens": None, "reason": "grace-expired"})

    def test_empty_census_is_incomplete_without_waiting_for_grace(self) -> None:
        self.assertTrue(self.close_roster(self.owner))
        self.assertIsNone(self.owner.wait_until_ready())
        self.assertEqual(self.settle([]), {"state": "incomplete", "tokens": FIRST, "reason": "request-census-empty"})

    def test_hard_preemption_wakes_waiter_with_original_cutoff(self) -> None:
        now = monotonic()
        owner = self.make_owner(hard_deadline=now + 20, clock=monotonic)
        self.assertEqual(owner.seal(now + 10), now + 10)
        started = Event()
        result: list[str | None] = []
        wait_for_notification = owner._changed.wait

        def observe_wait(*, timeout):
            started.set()
            return wait_for_notification(timeout=timeout)

        thread = Thread(target=lambda: result.append(owner.wait_until_ready()), daemon=True)
        with patch.object(owner._changed, "wait", side_effect=observe_wait):
            thread.start()
            self.assertTrue(started.wait(1))
            owner.preempt("operator-cancelled")
            owner.preempt("hard-deadline")
            thread.join(1)
        self.assertEqual(result, ["operator-cancelled"])
        self.assertEqual(owner.seal(now + 11), now + 10)
        self.assertEqual(self.settle([], owner=owner),
                         {"state": "incomplete", "tokens": FIRST, "reason": "operator-cancelled"})

    def test_preemption_wins_during_archive_reconciliation(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        rows = [usage_row("response-one", FIRST, FIRST), TERMINAL]
        reading = Event()
        release = Event()
        stopped = Event()
        result: list[dict] = []

        def blocked_read(*args: object) -> dict:
            reading.set()
            release.wait(2)
            return choose_usage(*args)

        def preempt() -> None:
            self.owner.preempt("containment-failure")
            stopped.set()

        with patch("cwo_core.supervision.registered_request_census.choose_usage", side_effect=blocked_read):
            settling = Thread(target=lambda: result.append(self.settle(rows)), daemon=True)
            stopping = Thread(target=preempt, daemon=True)
            settling.start()
            try:
                self.assertTrue(reading.wait(1))
                stopping.start()
                self.assertTrue(stopped.wait(1))
            finally:
                release.set()
                settling.join(1)
        self.assertEqual(result, [{"state": "incomplete", "tokens": FIRST, "reason": "containment-failure"}])

    def test_preemption_preserves_roster_imported_during_archive_reconciliation(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"), completed(2, "response-two", SECOND),
                          acknowledge=False)
        self.assertFalse(self.owner.import_closed_roster())
        retained = usage_row("response-two", SECOND, COMBINED)
        del retained["payload"]["thread_token_usage"]
        rows = [usage_row("response-one", FIRST, FIRST), retained]

        def import_then_preempt(*args: object) -> dict:
            self.owner._original_wire.observe_ack(ack(2))
            self.assertTrue(self.owner.import_closed_roster())
            self.owner.preempt("hard-stop")
            return choose_usage(*args)

        with patch("cwo_core.supervision.registered_request_census.choose_usage", side_effect=import_then_preempt):
            result = self.settle(rows, wire_counter=None)
        expected = {"state": "incomplete", "tokens": COMBINED, "reason": "hard-stop"}
        self.assertEqual(result, expected)
        self.assertEqual(self.settle(rows, wire_counter=None), expected)

    def test_roster_over_host_capacity_cannot_prove_exact_usage(self) -> None:
        owner = self.make_owner(max_requests=1)
        self.close_roster(owner, completed(1, "response-one"), {"sequence": 2, "status": "proven-unsent"})
        self.assertEqual(self.settle([usage_row("response-one", FIRST, FIRST), TERMINAL], owner=owner)["reason"],
                         "admission-capacity-exceeded")

    def test_capacity_refusal_preserves_usage_of_a_corroborated_admission(self) -> None:
        owner = self.make_owner(max_requests=1)
        self.close_roster(owner, completed(1, "response-one"), capacityRefused=True)
        retained = usage_row("response-one", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        self.assertEqual(self.settle([retained], owner=owner, wire_counter=None),
                         {"state": "incomplete", "tokens": FIRST, "reason": "admission-capacity-exceeded"})

    def test_conflicting_receipt_after_capacity_refusal_invalidates_response_bound(self) -> None:
        for wire_counter in (None, FIRST):
            with self.subTest(wire_counter=wire_counter):
                owner = self.make_owner(max_requests=2)
                with self.assertRaisesRegex(PreparationError, "receipt-response-id"):
                    self.close_roster(owner, completed(1, "response-one"), completed(2, "response-one", SECOND),
                                      capacityRefused=True)
                self.assertFalse(owner.import_closed_roster())
                retained = usage_row("response-one", FIRST, FIRST)
                del retained["payload"]["thread_token_usage"]
                self.assertEqual(self.settle([retained], owner=owner, wire_counter=wire_counter),
                                 {"state": "incomplete", "tokens": wire_counter, "reason": "original-receipt-conflict"})

    def test_final_result_is_idempotent_and_detached(self) -> None:
        self.close_roster(self.owner, completed(1, "response-one"))
        published = self.settle([usage_row("response-one", FIRST, FIRST), TERMINAL])
        published["tokens"]["total"] = 999
        self.now = 25
        self.owner.preempt("hard-deadline")
        self.assertEqual(self.settle([], wire_counter=None),
                         {"state": "drained", "tokens": FIRST, "reason": None})
