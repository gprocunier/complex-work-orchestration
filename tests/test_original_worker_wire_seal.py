"""Exercise the original worker reader and seal writer without a provider or launcher."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Condition, Event, Thread, Timer, get_ident
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tests import test_registered_pool_qualification as qualification
from tests.test_registered_request_census import FIRST, RegisteredRequestCensus, usage_row
from cwo_core.supervision.transport.app_server import AppServer


SEAL = "turn/requestAdmission/seal"
RECEIPTS = "turn/requestAdmission/terminalReceipts"
SCOPE = {"threadId": "thread", "turnId": "turn"}
TERMINAL = {"method": "turn/completed", "params": {**SCOPE, "turn": {"id": "turn", "status": "completed"}}}
BINDING = {"workerId": "worker", "wireEpoch": "b" * 64, "threadId": "thread", "rootTurnId": "turn",
           "threadStartRequestId": 2, "turnStartRequestId": 3}


class OriginalWorkerWireSealTests(unittest.TestCase):
    def wire_fixture(self, *, enabled=True):
        fixture = qualification.PatchCallbackTests()
        self.addCleanup(fixture.doCleanups)
        coordinator, worker, owner, request = fixture._ordinary_stop_fixture(defer_wire=True)
        fixture._acknowledge_stop_writer(worker, request)
        wire = worker.wire
        destination = fixture._bind_writer_reply_pipe(wire)
        os.set_blocking(wire.process.stdin.descriptor, False)
        reader, writer = os.pipe()
        stdout = os.fdopen(reader, "r", encoding="utf-8")
        self.addCleanup(stdout.close)
        self.source = writer
        wire.process.stdout = stdout
        wire._sent, wire._replies, wire._responses, wire._response_ids = {}, {}, {}, set()
        wire._wire_turn, wire._reader_error, wire._request_id = None, None, 3
        if enabled:
            wire._bind_original_admission_epoch(wire.connection_epoch_sha256)
        available = worker.parent.bind_withdrawal_eligibility(coordinator)
        self.assertEqual(available is not None, enabled)
        active = frozenset({worker.child_id})
        if available is not None:
            self.assertEqual(available(active), frozenset())
        # These are the inert fixture's original startup sends. Drive both responses through the owned reader.
        wire._sent.update({"thread/start": (2, "thread-frame"), "turn/start": (3, "turn-frame")})
        thread = Thread(target=wire._read_stdout, daemon=True)
        thread.start()

        def stop_reader():
            wire._retiring.set()
            os.close(writer)
            thread.join(2)
            self.assertFalse(thread.is_alive())

        self.addCleanup(stop_reader)
        self.send({"id": 2, "result": {"thread": {"id": "thread"}}},
                  {"id": 3, "result": {"turn": {"id": "turn", "status": "inProgress", "items": []}}})
        self.observe(wire, lambda: 3 in wire._responses)
        if available is not None:
            self.assertEqual(available(active), active)
        else:
            with self.assertRaisesRegex(qualification.OrdinaryWithdrawalUnavailable, "request-seal-unavailable"):
                worker.parent._ordinary_stop_controller(coordinator, worker, owner)
        stop = worker.parent._ordinary_stop_controller(coordinator, worker, owner) if enabled else None
        coordinator.pool_callbacks["monotonic_ns"] = monotonic_ns
        coordinator._protected_fault = False

        def begin_seal(cutoff):
            owner.census.seal(cutoff)
            wire.begin_request_admission_seal(cutoff)

        owner.begin_seal.side_effect = begin_seal
        owner.poll_seal.side_effect = wire.poll_request_admission_seal
        return fixture, stop, worker, owner, request, destination

    def send(self, *messages):
        for message in messages:
            os.write(self.source, (json.dumps(message) + "\n").encode())

    def observe(self, wire, ready):
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(lambda: ready() or wire.transport_failure is not None, timeout=2))
            self.assertIsNone(wire.transport_failure)

    def start_seal(self, stop, worker, owner):
        decision = stop.decide(grace_seconds=5)
        self.assertEqual(stop.apply(decision, worker, owner), decision.cutoff)
        self.assertIsNone(stop.poll_acknowledgement())
        return decision

    @staticmethod
    def ack(**changes):
        return {"id": 4, "result": {**BINDING, "sealRequestId": 4,
                "cutoff": 0, "capacityRefused": False, "hardStop": None, **changes}}

    @staticmethod
    def reset_writer_for_refusal(fixture, worker):
        wire = worker.wire
        item = wire._items["thread", "turn", "call"]
        fixture._reset_stop_writer_effect(worker)
        wire._items.clear()
        wire._pending = None
        wire.qualified_tool_evidence.calls.clear()
        wire.requests.completed_items.clear()
        wire._request_ids = set()
        worker.write = Mock(side_effect=AssertionError("closed writer must stay closed"))
        return item

    def test_original_callback_and_terminal_can_precede_the_private_ack(self):
        fixture, stop, worker, owner, request, destination = self.wire_fixture()
        wire = worker.wire
        item = self.reset_writer_for_refusal(fixture, worker)
        decision = stop.decide(grace_seconds=5)
        stop.apply(decision, worker, owner)
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertEqual(json.loads(os.read(destination, 4096)), {"id": 4, "method": SEAL, "params": BINDING})
        self.send({"method": "item/started", "params": {**SCOPE, "item": item}}, request)
        self.observe(wire, lambda: wire._ordinary_refusal_thread is not None)
        wire._ordinary_refusal_thread.join(2)
        refusal = json.loads(os.read(destination, 4096))
        self.assertFalse(refusal["result"]["success"])
        item = dict(item, status="failed", **refusal["result"])
        attempt = {"sequence": 1, "status": "completed", "responseId": "first", "usage": FIRST}
        chunk = {**self.ack(cutoff=1)["result"], "sealRequestId": None, "firstSequence": 1,
                 "lastChunk": True, "attempts": [attempt]}
        fixture._observe_wire_usage(wire, FIRST)
        self.send({"method": "item/completed", "params": {**SCOPE, "item": item}},
                  {"method": RECEIPTS, "params": chunk}, TERMINAL)
        self.observe(wire, lambda: wire.original_receipt_ingress.terminal is not None)
        self.assertEqual(wire.terminal, "completed")
        self.assertIsNone(wire.original_receipt_ingress.closed_roster())
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertFalse(stop.applied)
        self.assertIsNone(worker.poll())
        self.assertEqual(owner.census.readiness(), "request-roster-unconfirmed")
        self.send(self.ack(cutoff=1))
        self.observe(wire, lambda: wire._original_admission.acknowledged)
        self.assertIsNone(owner.census.readiness())
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertTrue(stop.applied)
        worker._verify_result = Mock(return_value={"terminal": "completed"})
        self.assertEqual(worker.poll(), {"terminal": "completed"})
        self.assertIs(wire.lifetime.provider_network, owner)
        owner.revoke.assert_not_called()
        roster = wire.original_receipt_ingress.closed_roster()
        self.assertEqual((roster.seal_request_id, roster.cutoff, roster.terminal_status), (4, 1, "completed"))
        self.assertLess(roster.attempts[0].observed_at, roster.terminal_observed_at)
        self.assertLess(roster.terminal_observed_at, roster.seal_observed_at)
        self.assertFalse(owner.census.import_closed_roster())
        archived_response = usage_row("first", FIRST, FIRST)
        archived_response["payload"].update(thread_id="thread", session_id="thread", turn_id="turn", root_turn_id="turn")
        archive = [archived_response, {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn"}}]
        usage = owner.census.settle(archive, thread_id="thread", turn_id="turn", wire_counter=wire.ordinary_stop_wire_counter,
                                   wire_status=wire.terminal, wire_observed_at=wire.terminal_observed_at)
        self.assertEqual(usage, {"state": "drained", "tokens": FIRST, "reason": None})
        self.assertNotIn(4, wire._responses)
        worker.write.assert_not_called()
        with self.assertRaises(BlockingIOError):
            os.read(destination, 4096)

    def test_reader_imports_at_terminal_after_an_early_scheduler_ack(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        wire = worker.wire
        self.start_seal(stop, worker, owner)
        self.send(self.ack(cutoff=1))
        self.observe(wire, lambda: wire._original_admission.acknowledged)
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertTrue(stop.applied)
        self.assertEqual(owner.census.readiness(), "request-roster-unconfirmed")
        attempt = {"sequence": 1, "status": "completed", "responseId": "first", "usage": FIRST}
        chunk = {**self.ack(cutoff=1)["result"], "firstSequence": 1, "lastChunk": True, "attempts": [attempt]}
        self.send({"method": RECEIPTS, "params": chunk}, TERMINAL)
        self.observe(wire, lambda: wire.original_receipt_ingress.terminal is not None)
        self.assertIsNone(owner.census.readiness())
        self.assertFalse(owner.census.import_closed_roster())
        owner.revoke.assert_not_called()

    def test_conflicting_seal_response_after_import_blocks_exact_archive_usage(self):
        fixture, stop, worker, owner, _, _ = self.wire_fixture()
        wire = worker.wire
        _, rows = self.send_closed_roster(fixture, stop, worker, owner)
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertTrue(stop.applied)
        self.send(self.ack(cutoff=0))
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(lambda: wire.transport_failure is not None, timeout=2))
        self.assertIn("response-binding", str(wire.transport_failure))
        worker._capture_usage(rows)
        worker._archived, worker._drain_archive_rows = {"method": "contained-spool-retention"}, rows
        worker._capture_drained_usage()
        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "incomplete", "tokens": FIRST, "reason": "original-wire-unconfirmed",
        })

    def send_closed_roster(self, fixture, stop, worker, owner):
        decision = self.start_seal(stop, worker, owner)
        fixture._observe_wire_usage(worker.wire, FIRST)
        attempt = {"sequence": 1, "status": "completed", "responseId": "first", "usage": FIRST}
        chunk = {**self.ack(cutoff=1)["result"], "firstSequence": 1, "lastChunk": True, "attempts": [attempt]}
        self.send(self.ack(cutoff=1), {"method": RECEIPTS, "params": chunk}, TERMINAL)
        self.observe(worker.wire, lambda: owner.census.readiness() is None)
        response = usage_row("first", FIRST, FIRST)
        response["payload"].update(thread_id="thread", session_id="thread", turn_id="turn", root_turn_id="turn")
        return decision, [response, {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn"}}]

    def test_scheduler_keeps_a_terminal_with_missing_roster_pending_to_cutoff(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        wire = worker.wire
        decision = stop.decide(grace_seconds=5)
        stop.apply(decision, worker, owner)
        coordinator = stop.coordinator
        self.assertFalse(coordinator._poll_ordinary_acknowledgements())
        self.send(self.ack(cutoff=1), TERMINAL)
        self.observe(wire, lambda: wire.original_receipt_ingress.terminal is not None)
        self.assertFalse(coordinator._poll_ordinary_acknowledgements())
        self.assertTrue(stop.applied)
        self.assertIsNone(worker.poll())
        self.assertEqual(owner.census.readiness(), "request-roster-unconfirmed")
        self.assertIsNotNone(owner.census.readiness())
        owner.revoke.assert_not_called()

        def interrupt(child_id):
            self.assertEqual(child_id, worker.child_id)
            owner.revoke.assert_called_once_with()
            return True

        coordinator._interrupt_expired_withdrawal = Mock(side_effect=interrupt)
        cutoff_ns = coordinator._ordinary_grace[worker.child_id][0]
        coordinator.pool_callbacks["monotonic_ns"] = lambda: cutoff_ns
        with patch.object(qualification.adapter._runtime, "monotonic", return_value=decision.cutoff):
            coordinator._expire_ordinary_grace()
        self.assertEqual(owner.census.readiness(), "grace-expired")
        self.assertFalse(owner.census.import_closed_roster())
        coordinator._interrupt_expired_withdrawal.assert_called_once_with(worker.child_id)
        self.assertIs(wire.lifetime.provider_network, owner)

    def test_earlier_reap_cutoff_revokes_a_wire_roster_still_pending(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        wire = worker.wire
        self.start_seal(stop, worker, owner)
        self.send(self.ack(cutoff=1), TERMINAL)
        self.observe(wire, lambda: wire.original_receipt_ingress.terminal is not None)
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertTrue(stop.applied)
        self.assertIsNone(worker.poll())
        stop.prepare_reap(monotonic())
        owner.revoke.assert_called_once_with()
        self.assertEqual(owner.census.readiness(), "hard-stop")

    def test_grace_revokes_original_provider_while_peer_callback_is_blocked(self):
        _, stop, worker, owner, _, _ = self.wire_fixture()
        coordinator = stop.coordinator
        coordinator.child_ids = (worker.child_id, "peer")
        coordinator._state = {"status": "running"}
        coordinator._leases = dict.fromkeys(coordinator.child_ids)
        coordinator._verify_state_watermark = Mock()
        coordinator._runtime_capability_errors = Mock(return_value=[])
        coordinator._next_lifecycle_child = Mock(return_value=("peer", False, 0))
        coordinator._status_after_action = Mock(return_value="running")
        coordinator._refresh_state = coordinator._decision_for = Mock()
        coordinator._reasons = []
        coordinator._slack_warning_active = False
        entered, release, revoked = Event(), Event(), Event()
        owner.revoke.side_effect = revoked.set
        coordinator._interrupt_expired_withdrawal = Mock(return_value=True)

        def block_peer(child_id, *, poll):
            self.assertEqual((child_id, poll), ("peer", False))
            entered.set()
            self.assertTrue(release.wait(3))

        coordinator._invoke_child = block_peer
        decision = stop.decide(grace_seconds=0.25)
        stop.apply(decision, worker, owner)
        with ThreadPoolExecutor(max_workers=1) as pool:
            step = pool.submit(coordinator._step_once)
            try:
                self.assertTrue(entered.wait(1))
                self.assertTrue(revoked.wait(1), "peer callback delayed original broker revocation")
                self.assertFalse(step.done())
                coordinator._interrupt_expired_withdrawal.assert_not_called()
            finally:
                release.set()
            step.result(timeout=1)
        self.assertEqual(owner.census.readiness(), "grace-expired")
        coordinator._expire_ordinary_grace()
        coordinator._interrupt_expired_withdrawal.assert_called_once_with(worker.child_id)
        owner.revoke.assert_called_once_with()

    def test_grace_revokes_while_original_writer_refusal_is_in_flight(self):
        self.check_revocation_during_original_writer_refusal(hard=False)

    def test_hard_stop_revokes_both_providers_while_original_writer_refusal_is_in_flight(self):
        self.check_revocation_during_original_writer_refusal(hard=True)

    def check_revocation_during_original_writer_refusal(self, *, hard):
        fixture, stop, worker, owner, request, destination = self.wire_fixture()
        item = self.reset_writer_for_refusal(fixture, worker)
        wire = worker.wire
        writer = wire.process.stdin
        original_write = os.write
        entered, release, selected_revoked, peer_revoked = Event(), Event(), Event(), Event()
        attempts = []
        owner.revoke.side_effect = selected_revoked.set
        revocations = ((worker, owner, owner.revoke),)
        if hard:
            peer = SimpleNamespace(child_id="peer", wire=None, _resources_closed=False, _active_ordinary_stop=None,
                                   _hard_stop_reason=None)
            peer_owner = Mock()
            peer_owner.revoke.side_effect = peer_revoked.set
            worker.parent.workers[peer.child_id] = peer
            worker.limits._latch_protected_stop = worker.limits._close = Mock()
            revocations += ((peer, peer_owner, peer_owner.revoke),)

        def pause_refusal(fd, data):
            if fd == writer.descriptor and b'"success":false' in data:
                attempts.append(json.loads(data))
                entered.set()
                self.assertTrue(release.wait(3), "The refusal write was not released")
                raise BlockingIOError
            return original_write(fd, data)

        decision = stop.decide(grace_seconds=5 if hard else 0.25)
        stop.apply(decision, worker, owner)
        self.assertFalse(stop.coordinator._poll_ordinary_acknowledgements())
        self.assertEqual(json.loads(os.read(destination, 4096))["method"], SEAL)
        with patch.object(os, "write", side_effect=pause_refusal), ThreadPoolExecutor(max_workers=1) as pool:
            hard_stop = None
            try:
                self.send({"method": "item/started", "params": {**SCOPE, "item": item}}, request)
                self.assertTrue(entered.wait(1), "The original refusal did not reach its write")
                self.assertTrue(writer._lock.locked())
                self.send(self.ack())
                if hard:
                    hard_stop = pool.submit(worker.parent._stop_protected_cohort, revocations)
                self.assertTrue(selected_revoked.wait(1), "Pending wire I/O delayed selected provider revocation")
                if hard:
                    self.assertTrue(peer_revoked.wait(1), "Pending wire I/O delayed peer provider revocation")
                self.assertFalse(wire._has_original_admission_ack(decision.cutoff))
            finally:
                release.set()
            if hard_stop is not None:
                hard_stop.result(timeout=1)
                peer_owner.revoke.assert_called_once_with()
            self.observe(wire, lambda: wire._has_original_admission_ack(decision.cutoff))
            wire._ordinary_refusal_thread.join(1)
            self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        stop._grace_timer.join(1)
        self.assertEqual([attempt["id"] for attempt in attempts], [request["id"]])
        with self.assertRaises(BlockingIOError):
            os.read(destination, 4096)
        worker.write.assert_not_called()
        self.assertEqual(owner.census.readiness(), "hard-stop" if hard else "grace-expired")
        owner.revoke.assert_called_once_with()

    def test_grace_timer_failure_reaches_scheduler_after_revocation_retry(self):
        _, stop, worker, owner, _, _ = self.wire_fixture()
        attempted = Event()
        failure = OSError("inert provider revocation failure")
        coordinator = stop.coordinator
        coordinator._interrupt_expired_withdrawal = Mock(return_value=True)

        def revoke():
            if owner.revoke.call_count == 1:
                attempted.set()
                raise failure

        owner.revoke.side_effect = revoke
        decision = stop.decide(grace_seconds=0.25)
        with patch("threading.excepthook") as unhandled:
            stop.apply(decision, worker, owner)
            self.assertTrue(attempted.wait(1))
            with self.assertRaises(BaseExceptionGroup) as caught:
                coordinator._expire_ordinary_grace()
            unhandled.assert_not_called()
        self.assertEqual(caught.exception.exceptions, (failure,))
        self.assertEqual(owner.revoke.call_count, 2)
        self.assertEqual(owner.census.readiness(), "grace-expired")
        coordinator._interrupt_expired_withdrawal.assert_called_once_with(worker.child_id)

    def test_hard_stop_during_timer_startup_cancels_the_cutoff(self):
        _, stop, worker, owner, _, _ = self.wire_fixture()
        start = Timer.start

        def cancel_before_start(timer):
            stop.preempt()
            start(timer)

        with (patch.object(Timer, "start", autospec=True, side_effect=cancel_before_start),
              self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError,
                                     "original-admission-seal-binding")):
            stop.apply(stop.decide(), worker, owner)
        stop._grace_timer.join(1)
        self.assertFalse(stop._grace_timer.is_alive())
        self.assertEqual(owner.census.readiness(), "hard-stop")
        owner.revoke.assert_called_once_with()

    def test_failed_census_fence_during_grace_cannot_report_exact_usage(self):
        fixture, stop, worker, owner, _, _ = self.wire_fixture()
        decision, rows = self.send_closed_roster(fixture, stop, worker, owner)
        self.assertFalse(stop.applied)
        failure = OSError("inert census fence failure")
        with (patch.object(owner.census, "preempt", side_effect=failure),
              patch.object(qualification.adapter._runtime, "monotonic", return_value=decision.cutoff)):
            stop._revoke_at_cutoff(decision.cutoff)
        self.assertEqual(stop._grace_failures, [failure])
        owner.revoke.assert_called_once_with()
        worker._capture_usage(rows)
        worker._archived, worker._drain_archive_rows = {"method": "contained-spool-retention"}, rows
        worker._capture_drained_usage()
        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "incomplete", "tokens": FIRST, "reason": "grace-expired",
        })

    def test_retained_original_broker_cannot_be_replaced_by_another_wire_census(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        replacement = Mock(census=owner.census)
        worker._ordinary_stop = None
        with self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError, "original-request-owner-required"):
            worker.parent._ordinary_stop_controller(stop.coordinator, worker, replacement)
        with (patch.object(worker.wire.lifetime, "provider_network", replacement),
              self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError, "original-admission-census-binding")):
            worker.parent._ordinary_stop_controller(stop.coordinator, worker, replacement)
        self.assertIs(worker.wire.lifetime.provider_network, owner)
        replacement.revoke.assert_not_called()
        owner.census = RegisteredRequestCensus(hard_deadline=worker.limits.deadline)
        with self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError, "original-admission-census-binding"):
            worker.parent._ordinary_stop_controller(stop.coordinator, worker, owner)
        owner.revoke.assert_not_called()

    def test_hard_revoke_bypasses_reader_and_writer_locks(self):
        _, stop, worker, owner, _, destination = self.wire_fixture()
        wire = worker.wire
        decision = stop.decide(grace_seconds=5)
        revoked = Event()
        owner.revoke.side_effect = revoked.set
        stop.apply(decision, worker, owner)
        with ThreadPoolExecutor(max_workers=1) as executor:
            with wire._condition, wire.requests.lock, wire.process.stdin._lock:
                self.assertIsNone(executor.submit(stop.poll_acknowledgement).result(1))
                executor.submit(stop.preempt).result(1)
                self.assertTrue(revoked.is_set())
        self.assertIsNone(stop.poll_acknowledgement())
        owner.revoke.assert_called_once_with()
        with self.assertRaises(BlockingIOError):
            os.read(destination, 4096)

    def test_hard_revoke_does_not_wait_for_an_in_progress_pipe_attempt(self):
        _, stop, worker, owner, _, destination = self.wire_fixture()
        wire = worker.wire
        decision = stop.decide(grace_seconds=5)
        stop.apply(decision, worker, owner)
        reached, release, revoked = Event(), Event(), Event()
        owner.revoke.side_effect = revoked.set
        original_write, descriptor = os.write, wire.process.stdin.descriptor

        def pause_write(fd, data):
            if fd == descriptor:
                reached.set()
                if not release.wait(3):
                    raise AssertionError("The pipe attempt was not released")
                raise BlockingIOError
            return original_write(fd, data)

        with patch.object(os, "write", side_effect=pause_write), ThreadPoolExecutor(max_workers=2) as executor:
            poll = executor.submit(stop.poll_acknowledgement)
            try:
                self.assertTrue(reached.wait(1))
                executor.submit(stop.preempt).result(1)
                self.assertTrue(revoked.is_set())
            finally:
                release.set()
            self.assertIsNone(poll.result(1))
        self.assertIsNone(stop.poll_acknowledgement())
        self.assertNotIn(SEAL, wire._sent)
        with self.assertRaises(BlockingIOError):
            os.read(destination, 4096)

    @staticmethod
    def fill_pipe(descriptor):
        count = 0
        while True:
            try:
                count += os.write(descriptor, b"x" * 4096)
            except BlockingIOError:
                return count

    def test_backpressure_retries_the_same_reserved_unwritten_frame(self):
        _, stop, worker, owner, _, destination = self.wire_fixture()
        wire = worker.wire
        size = self.fill_pipe(wire.process.stdin.descriptor)
        decision = self.start_seal(stop, worker, owner)
        self.assertEqual(wire._request_id, 4)
        self.assertNotIn(SEAL, wire._sent)
        self.assertEqual(len(os.read(destination, size)), size)
        self.assertIsNone(stop.poll_acknowledgement())
        self.assertEqual(json.loads(os.read(destination, 4096)), {"id": 4, "method": SEAL, "params": BINDING})
        self.assertEqual(wire._request_id, 4)
        self.send(self.ack())
        self.observe(wire, lambda: wire._original_admission.acknowledged)
        self.assertEqual(stop.poll_acknowledgement(), decision.cutoff)

    def test_premature_ack_cannot_satisfy_a_reserved_unwritten_frame(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        wire = worker.wire
        self.fill_pipe(wire.process.stdin.descriptor)
        self.start_seal(stop, worker, owner)
        self.send(self.ack())
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(lambda: wire.transport_failure is not None, timeout=2))
        self.assertIn("response-before-physical-write", str(wire.transport_failure))
        self.assertIsNone(stop.poll_acknowledgement())
        self.assertNotIn(SEAL, wire._sent)

    def test_premature_seal_receipt_cannot_prove_drain_after_write_retry(self):
        fixture, stop, worker, owner, _, destination = self.wire_fixture()
        wire = worker.wire
        size = self.fill_pipe(wire.process.stdin.descriptor)
        self.start_seal(stop, worker, owner)
        self.assertEqual(wire._original_admission.request_id, 4)
        self.assertNotIn(SEAL, wire._sent)
        fixture._observe_wire_usage(wire, FIRST)
        attempt = {"sequence": 1, "status": "completed", "responseId": "first", "usage": FIRST}
        chunk = {**self.ack(cutoff=1)["result"], "firstSequence": 1, "lastChunk": True, "attempts": [attempt]}
        self.send({"method": RECEIPTS, "params": chunk}, TERMINAL)
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(
                lambda: wire.transport_failure is not None or wire.original_receipt_ingress.terminal is not None, timeout=2))

        self.assertEqual(len(os.read(destination, size)), size)
        self.assertIsNone(stop.poll_acknowledgement())
        self.send(self.ack(cutoff=1))
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(
                lambda: wire.transport_failure is not None or owner.census.readiness() is None, timeout=2))

        response = usage_row("first", FIRST, FIRST)
        response["payload"].update(thread_id="thread", session_id="thread", turn_id="turn", root_turn_id="turn")
        rows = [response, {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn"}}]
        worker._capture_usage(rows)
        worker._archived, worker._drain_archive_rows = {"method": "contained-spool-retention"}, rows
        worker._capture_drained_usage()
        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "incomplete", "tokens": FIRST, "reason": "original-wire-unconfirmed",
        })
        self.assertEqual(str(wire.transport_failure), "receipt-seal-id")
        self.assertNotIn(SEAL, wire._sent)

    def test_receipt_after_kernel_write_waits_for_the_original_write_marker(self):
        _, stop, worker, owner, _, destination = self.wire_fixture()
        wire = worker.wire
        written, release, reader_waiting = Event(), Event(), Event()
        original_write, descriptor = os.write, wire.process.stdin.descriptor
        original_read = AppServer._read_stdout_message
        receipt_reader = None

        class ReceiptCondition(Condition):
            def __enter__(self):
                if get_ident() == receipt_reader:
                    reader_waiting.set()
                return super().__enter__()

        def parse_receipt(server, raw, bounded):
            nonlocal receipt_reader
            message = original_read(server, raw, bounded)
            if server is wire and message is not None and message.get("method") == RECEIPTS:
                receipt_reader = get_ident()
            return message

        def hold_write_marker(fd, data):
            count = original_write(fd, data)
            if fd == descriptor:
                written.set()
                self.assertTrue(release.wait(3), "The completed kernel write was not released")
            return count

        wire._condition = ReceiptCondition()
        decision = stop.decide(grace_seconds=5)
        stop.apply(decision, worker, owner)
        attempt = {"sequence": 1, "status": "completed", "responseId": "first", "usage": FIRST}
        chunk = {**self.ack(cutoff=1)["result"], "firstSequence": 1, "lastChunk": True, "attempts": [attempt]}
        with (patch.object(AppServer, "_read_stdout_message", side_effect=parse_receipt),
              patch.object(os, "write", side_effect=hold_write_marker), ThreadPoolExecutor(max_workers=1) as pool):
            poll = pool.submit(stop.poll_acknowledgement)
            try:
                self.assertTrue(written.wait(1), "The seal never entered the physical pipe")
                self.assertEqual(json.loads(os.read(destination, 4096))["method"], SEAL)
                self.send({"method": RECEIPTS, "params": chunk}, TERMINAL)
                self.assertTrue(reader_waiting.wait(1), "The original reader did not reach the write condition")
                self.assertNotIn(SEAL, wire._sent)
                self.assertIsNone(wire.original_receipt_ingress.terminal)
            finally:
                release.set()
            self.assertIsNone(poll.result(1))
        self.send(self.ack(cutoff=1))
        self.observe(wire, lambda: owner.census.readiness() is None)

    def test_wrong_original_ack_fails_closed(self):
        _, stop, worker, owner, _, _destination = self.wire_fixture()
        wire = worker.wire
        self.start_seal(stop, worker, owner)
        self.send(self.ack(wireEpoch="foreign"))
        with wire._condition:
            self.assertTrue(wire._condition.wait_for(lambda: wire.transport_failure is not None, timeout=2))
        self.assertEqual(str(wire.transport_failure), "receipt-binding")
        self.assertIsNone(stop.poll_acknowledgement())

    def test_stock_wire_does_not_offer_or_send_the_private_rpc(self):
        _, _, worker, _, _, destination = self.wire_fixture(enabled=False)
        wire = worker.wire
        self.assertIsNone(wire.original_receipt_ingress)
        with self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError, "rpc-unavailable"):
            wire.request(SEAL, BINDING)
        with self.assertRaisesRegex(qualification.adapter.PoolQualificationAdapterError, "original-admission-seal-binding"):
            wire.begin_request_admission_seal(monotonic() + 5)
        self.assertIsNone(wire.poll_request_admission_seal())
        with self.assertRaises(BlockingIOError):
            os.read(destination, 4096)
