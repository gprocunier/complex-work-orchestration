"""Replay private receipt frames and original completion offline."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.protocol_frames import PreparationError  # noqa: E402
from cwo_core.supervision.original_wire_receipts import OriginalReceiptIngress  # noqa: E402
from cwo_core.supervision.registered_request_census import RegisteredRequestCensus  # noqa: E402
from tests.test_registered_request_census import (  # noqa: E402
    BINDING, FIRST, SEAL_ID, TERMINAL, THREAD, TURN, ack, chunk, completed, terminal, usage_row,
)


DEADLINE = 12


class OriginalWireReceiptTests(unittest.TestCase):
    def setUp(self):
        self.now = 4.0

    def ingress(self, *, reserve=True):
        ingress = OriginalReceiptIngress(BINDING, clock=lambda: self.now)
        if reserve:
            ingress.expect_seal(SEAL_ID, deadline=DEADLINE)
        return ingress

    def census(self, ingress, *, deadline=DEADLINE):
        census = RegisteredRequestCensus(hard_deadline=20, clock=lambda: self.now, original_wire=ingress)
        census.bind_original(THREAD, TURN)
        census.seal(deadline)
        return census

    def settle(self, census, rows, wire_counter=None):
        return census.settle(rows, thread_id=THREAD, turn_id=TURN, wire_counter=wire_counter,
                             wire_status=None, wire_observed_at=None)

    def test_physical_write_ack_and_later_original_terminal_gate_the_roster(self):
        ingress = self.ingress()
        self.assertIsNone(ingress.closed_roster())
        ingress.seal_written(SEAL_ID)
        self.assertIsNone(ingress.closed_roster())
        ingress.observe_ack(ack(3))
        self.now = 5
        ingress.observe_notification(chunk(3, [completed(1)], last=False))
        self.now = 6
        ingress.observe_notification(chunk(3, [{"sequence": 2, "status": "proven-unsent"},
                                               {"sequence": 3, "status": "non-generating-warmup"}], start=2))
        self.assertIsNone(ingress.closed_roster())
        self.now = 7
        ingress.observe_notification(terminal())
        self.assertEqual(ingress.terminal, ("failed", 7))
        roster = ingress.closed_roster()
        self.assertEqual((roster.cutoff, roster.seal_observed_at), (3, 4))
        self.assertEqual([row.observed_at for row in roster.attempts], [5, 6, 6])

    def test_zero_cutoff_can_close_after_original_terminal(self):
        ingress = self.ingress(reserve=False)
        ingress.observe_notification(chunk(0, [], sealRequestId=None))
        self.now = 5
        ingress.observe_notification(terminal())
        ingress.expect_seal(SEAL_ID, deadline=DEADLINE)
        ingress.seal_written(SEAL_ID)
        self.assertIsNone(ingress.closed_roster())
        self.now = 6
        ingress.observe_ack(ack(0))
        roster = ingress.closed_roster()
        self.assertEqual((roster.cutoff, roster.attempts, roster.seal_request_id), (0, (), SEAL_ID))
        self.assertEqual((roster.terminal_observed_at, roster.seal_observed_at), (5, 6))
        self.now = DEADLINE
        self.assertIsNone(ingress.closed_roster())

    def test_ack_can_arrive_before_or_between_chunks_from_a_null_snapshot(self):
        for ack_index in (0, 1):
            with self.subTest(ack_index=ack_index):
                ingress = self.ingress()
                ingress.seal_written(SEAL_ID)
                actions = [
                    (ingress.observe_notification, chunk(2, [completed(1)], last=False, sealRequestId=None)),
                    (ingress.observe_notification, chunk(2, [completed(2, "second")], start=2, sealRequestId=None)),
                    (ingress.observe_notification, terminal()),
                ]
                actions.insert(ack_index, (ingress.observe_ack, ack(2)))
                for observe, message in actions:
                    self.assertIsNone(ingress.closed_roster())
                    observe(message)
                self.assertEqual(len(ingress.closed_roster().attempts), 2)

    def test_rejects_wrong_binding_typed_rpc_id_and_original_terminal(self):
        for key in BINDING:
            with self.subTest(key=key):
                value = True if key == "threadStartRequestId" else "unexpected"
                with self.assertRaisesRegex(PreparationError, "receipt-binding"):
                    self.ingress().observe_notification(chunk(0, [], **{key: value}))
                with self.assertRaisesRegex(PreparationError, "receipt-binding"):
                    self.ingress().observe_ack(ack(0, **{key: value}))
        for mismatch in (ack(0, request_id="3"), ack(0, sealRequestId=4)):
            ingress = self.ingress()
            ingress.seal_written(SEAL_ID)
            with self.assertRaisesRegex(PreparationError, "seal-ack-id"):
                ingress.observe_ack(mismatch)
        with self.assertRaisesRegex(PreparationError, "seal-ack-id"):
            self.ingress().observe_ack(ack(0))
        with self.assertRaisesRegex(PreparationError, "seal-write-id"):
            self.ingress().seal_written("3")
        with self.assertRaisesRegex(PreparationError, "seal-request-id"):
            self.ingress(reserve=False).expect_seal(1, deadline=DEADLINE)
        with self.assertRaisesRegex(PreparationError, "terminal-binding"):
            self.ingress().observe_notification(terminal(id="incorrect"))

    def test_never_repairs_preterminal_gaps_from_late_frames(self):
        ingress = self.ingress()
        ingress.seal_written(SEAL_ID)
        ingress.observe_ack(ack(2))
        ingress.observe_notification(chunk(2, [completed(1)], last=False))
        ingress.observe_notification(terminal())
        self.assertIsNone(ingress.closed_roster())
        with self.assertRaisesRegex(PreparationError, "receipt-after-end"):
            ingress.observe_notification(chunk(2, [completed(2, "second")], start=2))
        self.assertIsNone(ingress.closed_roster())

    def test_rejects_conflicting_header_and_bad_chunk_bounds(self):
        for bad in (chunk(1, [completed(1)], last=False), chunk(1, [], last=False),
                    chunk(0, [], start=True), chunk(0, [], last=1), chunk(0, [], start=2),
                    chunk(17, [completed(i, str(i)) for i in range(1, 18)])):
            ingress = self.ingress()
            ingress.seal_written(SEAL_ID)
            with self.subTest(bad=bad.frame_json[:128]), self.assertRaisesRegex(PreparationError, "receipt-chunk"):
                ingress.observe_notification(bad)
        for bad_ack in (ack(2), ack(1, hardStop="operator-kill"), ack(1, capacityRefused=True)):
            ingress = self.ingress()
            ingress.seal_written(SEAL_ID)
            ingress.observe_notification(chunk(1, [completed(1)]))
            with self.assertRaisesRegex(PreparationError, "seal-receipt-conflict"):
                ingress.observe_ack(bad_ack)
        ingress = self.ingress()
        ingress.observe_notification(chunk(2, [completed(1)], last=False, sealRequestId=None))
        ingress.seal_written(SEAL_ID)
        with self.assertRaisesRegex(PreparationError, "seal-receipt-conflict"):
            ingress.observe_notification(chunk(2, [completed(2, "second")], start=2))
        for bad_cutoff in (True, -1, 257):
            with self.assertRaisesRegex(PreparationError, "receipt-cutoff"):
                self.ingress().observe_ack(ack(bad_cutoff))
        for bad_stop in (True, 1, "unknown-stop", []):
            with self.assertRaisesRegex(PreparationError, "receipt-hard-stop"):
                self.ingress().observe_ack(ack(0, hardStop=bad_stop))

    def test_rejects_duplicate_responses_sequences_and_inconsistent_usage(self):
        for rows, reason in (
            ([completed(1), completed(2)], "receipt-response-id"),
            ([completed(1), completed(1, "second")], "receipt-row"),
            ([dict(completed(1), usage=dict(FIRST, total=0))], "receipt-counter"),
            ([dict(completed(1), usage=dict(FIRST, extra=0))], "receipt-counter"),
            ([dict(completed(1), status="pending")], "receipt-row"),
        ):
            ingress = self.ingress()
            ingress.seal_written(SEAL_ID)
            with self.subTest(reason=reason), self.assertRaisesRegex(PreparationError, reason):
                ingress.observe_notification(chunk(len(rows), rows))

    def test_full_roster_with_parser_bounds_and_explicit_unsettled_statuses(self):
        ingress = self.ingress()
        ingress.seal_written(SEAL_ID)
        ingress.observe_ack(ack(256, capacityRefused=True, hardStop="operator-kill"))
        for start in range(1, 257, 16):
            rows = [completed(i, f"{i:03d}" * 85 + "x") for i in range(start, start + 16)]
            if start == 241:
                rows[-2:] = [{"sequence": 255, "status": "pending"}, {"sequence": 256, "status": "conflicting-usage"}]
            ingress.observe_notification(chunk(256, rows, start=start, last=start == 241,
                                               capacityRefused=True, hardStop="operator-kill"))
        ingress.observe_notification(terminal())
        roster = ingress.closed_roster()
        self.assertEqual([row.sequence for row in roster.attempts], list(range(1, 257)))
        self.assertEqual([row.status for row in roster.attempts[-2:]], ["pending", "conflicting-usage"])
        self.assertTrue(roster.capacity_refused)
        self.assertEqual(roster.hard_stop, "operator-kill")

    def test_late_ack_import_reconciles_using_original_preterminal_receipt_time(self):
        ingress = self.ingress()
        census = self.census(ingress)
        rows = [usage_row("first", FIRST, FIRST), TERMINAL]
        ingress.seal_written(SEAL_ID)
        self.now = 5
        ingress.observe_notification(chunk(1, [completed(1)], sealRequestId=None))
        self.now = 6
        ingress.observe_notification(terminal())
        self.assertFalse(census.import_closed_roster())
        self.assertIsNotNone(census.readiness())
        self.assertEqual(self.settle(census, rows, FIRST),
                         {"state": "incomplete", "tokens": FIRST, "reason": "request-roster-unconfirmed"})
        self.now = 10
        ingress.observe_ack(ack(1))
        self.assertTrue(census.import_closed_roster())
        self.assertFalse(census.import_closed_roster())
        self.assertIsNone(census.readiness())
        self.assertEqual(self.settle(census, rows, FIRST), {"state": "drained", "tokens": FIRST, "reason": None})

    def test_ack_alone_and_confirmed_empty_roster_cannot_prove_drain(self):
        ingress = self.ingress()
        census = self.census(ingress)
        ingress.seal_written(SEAL_ID)
        ingress.observe_ack(ack(0))
        self.assertFalse(census.import_closed_roster())
        self.assertEqual(self.settle(census, [TERMINAL])["reason"], "request-roster-unconfirmed")
        ingress.observe_notification(chunk(0, []))
        ingress.observe_notification(terminal())
        self.assertTrue(census.import_closed_roster())
        self.assertIsNotNone(census.readiness())
        self.assertEqual(self.settle(census, [TERMINAL]),
                         {"state": "incomplete", "tokens": None, "reason": "request-census-empty"})

    def test_unsettled_attempts_and_stop_flags_preserve_distinct_corroborated_usage(self):
        retained = usage_row("first", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        cases = (("pending", {}, "original-request-pending"),
                 ("conflicting-usage", {}, "response-counter-conflict"),
                 ("proven-unsent", {"capacityRefused": True}, "admission-capacity-exceeded"),
                 ("proven-unsent", {"hardStop": "containment"}, "containment"))
        for status, flags, reason in cases:
            with self.subTest(reason=reason):
                ingress = self.ingress()
                census = self.census(ingress)
                ingress.observe_notification(chunk(2, [completed(1), {"sequence": 2, "status": status}],
                                                   sealRequestId=None, **flags))
                ingress.observe_notification(terminal())
                ingress.seal_written(SEAL_ID)
                ingress.observe_ack(ack(2, **flags))
                self.assertTrue(census.import_closed_roster())
                self.assertIsNotNone(census.readiness())
                self.assertEqual(self.settle(census, [retained, TERMINAL]),
                                 {"state": "incomplete", "tokens": FIRST, "reason": reason})

    def test_import_requires_same_seal_deadline_and_original_scope(self):
        ingress = self.ingress()
        census = self.census(ingress, deadline=DEADLINE - 1)
        with self.assertRaisesRegex(ValueError, "differ from receipt ingress"):
            RegisteredRequestCensus(hard_deadline=20, original_wire=ingress).bind_original(THREAD, "peer")
        ingress.seal_written(SEAL_ID)
        ingress.observe_ack(ack(1))
        ingress.observe_notification(chunk(1, [completed(1)]))
        ingress.observe_notification(terminal())
        self.assertFalse(census.import_closed_roster())
        self.assertEqual(census.readiness(), "original-receipt-binding")

    def test_pending_roster_checks_for_grace_expiry_after_the_hard_deadline_check(self):
        clock = iter((DEADLINE - 0.01, DEADLINE)).__next__
        census = RegisteredRequestCensus(hard_deadline=20, clock=clock, original_wire=self.ingress())
        census.bind_original(THREAD, TURN)
        census.seal(DEADLINE)
        self.assertEqual(census.readiness(), "grace-expired")

    def test_hard_expiry_keeps_prior_lower_bound_but_cannot_accept_late_import(self):
        retained = usage_row("first", FIRST, FIRST)
        del retained["payload"]["thread_token_usage"]
        for import_before_expiry in (False, True):
            with self.subTest(import_before_expiry=import_before_expiry):
                self.now = 4
                ingress = self.ingress(reserve=False)
                ingress.expect_seal(SEAL_ID, deadline=20)
                census = self.census(ingress, deadline=20)
                ingress.observe_notification(chunk(1, [completed(1)], sealRequestId=None))
                ingress.observe_notification(terminal())
                ingress.seal_written(SEAL_ID)
                if import_before_expiry:
                    ingress.observe_ack(ack(1))
                    self.assertTrue(census.import_closed_roster())
                self.now = 20
                if not import_before_expiry:
                    ingress.observe_ack(ack(1))
                    self.assertFalse(census.import_closed_roster())
                self.assertIsNotNone(census.readiness())
                self.assertEqual(self.settle(census, [retained, TERMINAL]), {
                    "state": "incomplete", "tokens": FIRST if import_before_expiry else None, "reason": "hard-deadline",
                })
