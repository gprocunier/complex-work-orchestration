"""Exercise the ordinary worker findings boundary with offline observations."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from threading import RLock
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.native_tool_isolation import contained_findings_tool_policy, contained_findings_tool_surface
from cwo_core.supervision import registered_pool as pool
from cwo_core.worker_findings import FINDINGS_REPORT, verify_findings_receipt


_THREAD = "thread-sample"
_TURN = "turn-sample"
_SELECTION = ("gpt-6-luna", "high", "default")
_ROOT = Path("/private-worker-checkout")
_TRANSCRIPT_ROW = {"call_id": "call-sample", "command": "rg -n example README.md", "exit_code": 0,
                   "output_sha256": sha256(b"An example.\n").hexdigest(), "excerpt": "An example.\n"}
_WIRE_PROOF = {"call_id": "call-sample", "tool": "exec_command", "request_id": 7,
               "request_sha256": "1" * 64, "reply_sha256": "2" * 64, "completion_sha256": "3" * 64}


def _report(**changes):
    evidence = {key: value for key, value in _TRANSCRIPT_ROW.items() if key != "exit_code"}
    return json.dumps({"version": 1, "findings": [
        {"claim": "The readme contains an example.", "confidence": "high", "evidence": [evidence | changes]},
    ]})


class RegisteredFindingsSettlementTests(unittest.TestCase):
    def _worker(self, *, final=None, durable=None, calibration=False, cap=1):
        parent = SimpleNamespace(calibration_only=calibration, _ordinary=SimpleNamespace(selection=_SELECTION),
                                 limits=SimpleNamespace(remaining=lambda: 1, charge_findings_tool=Mock(),
                                                        ack_findings_tool=Mock(), _provisional_withdrawal=None))
        task = {"output_mode": FINDINGS_REPORT, "command_count_cap": cap, "write_path": None, "expected_utf8": None}
        worker = pool._PoolWorker(parent, {"child_id": "worker-sample", "write_paths": []}, task, _ROOT, None, 1)
        worker.thread_id, worker.turn_id = _THREAD, _TURN
        worker._turn_ready.set()
        worker.require_effect = Mock()
        report = _report() if final is None else final
        worker.wire = SimpleNamespace(requests=SimpleNamespace(lock=RLock()), marker=report, terminal="completed",
                                      transport_failure=None, findings_tool_count=1,
                                      connection_epoch_sha256="d" * 64,
                                      findings_transcript=Mock(return_value=[dict(_TRANSCRIPT_ROW)]),
                                      findings_wire_proofs=Mock(return_value=[dict(_WIRE_PROOF)]),
                                      _require_pending=Mock(), _require_findings_ack=Mock(),
                                      close=Mock(return_value={"all_contained": True, "resources_closed": True}))
        rows = [
            {"type": "session_meta", "payload": {"cwd": str(_ROOT), "history_mode": "legacy"}},
            {"type": "turn_context", "payload": {"turn_id": _TURN, "model": _SELECTION[0], "effort": _SELECTION[1]}},
        ]
        terminal = {"type": "event_msg", "payload": {"turn_id": _TURN, "type": "task_complete",
                                                     "last_agent_message": report if durable is None else durable}}
        boundary = {"source_identity_sha256": "a" * 64, "boundary_sha256": "e" * 64}
        worker._capture_active_rollout = Mock(return_value=(boundary, [*rows, terminal]))
        worker._capture_pending_rollout = Mock(return_value=(boundary, rows))
        return worker

    def test_backed_receipt_remains_bound_after_worker_close(self):
        worker = self._worker()
        control = pool._WorkerControl(worker, {"state_file": "example-state"})
        self.assertEqual(control.check()["decision"], "complete")
        worker._archived = {"response_sha256": "b" * 64}
        self.assertTrue(worker.close(1))
        worker.wire.findings_transcript.return_value.clear()
        observation = pool._PoolParent._settlement(worker)
        receipt = observation["findings_receipt"]
        self.assertTrue(observation["wire_settled"])
        self.assertEqual(receipt["finding_statuses"], ["backed"])
        self.assertEqual(receipt["transcript"], [_TRANSCRIPT_ROW])
        self.assertEqual(observation["findings_origin"]["turn_id"], _TURN)
        self.assertEqual(observation["findings_origin"]["wire_proofs"], [_WIRE_PROOF])
        self.assertEqual(receipt["report_bytes_sha256"], sha256(_report().encode("utf-8")).hexdigest())
        evidence = control.evidence("example-state")
        self.assertEqual(evidence["usage"]["tool_calls"], 1)
        self.assertEqual(evidence["usage"]["mutations"], 0)
        self.assertFalse(evidence["protected_fault"])
        verify_findings_receipt(receipt, command_budget=1)

    def test_forged_evidence_is_refused_without_exposing_report_text(self):
        worker = self._worker(final=_report(excerpt="Unsupported evidence."))
        self.assertEqual(pool._WorkerControl(worker, {}).check()["decision"], "interrupt")
        observation = pool._PoolParent._settlement(worker)
        self.assertFalse(observation["task_completed"])
        self.assertNotIn("findings_receipt", observation)
        self.assertIn("does not match an observed command", observation["findings_refusal"])
        self.assertNotIn("Unsupported evidence.", json.dumps(observation))

    def test_report_requires_identical_original_wire_and_durable_messages(self):
        worker = self._worker(durable="{}")
        self.assertFalse(worker.poll()["task_completed"])
        self.assertIn("original app-server message", worker._result["findings_refusal"])
        worker.wire.findings_transcript.assert_not_called()

    def test_pool_does_not_confirm_a_mismatched_trusted_turn_context(self):
        worker = self._worker()
        worker._model_selection = {"role": "luna", "model": _SELECTION[0], "effort": _SELECTION[1],
                                   "source": "default", "verification_status": "listed"}
        _, rows = worker._capture_active_rollout.return_value
        rows[1]["payload"]["model"] = "gpt-6.1-terra"
        with self.assertRaisesRegex(pool.NativeSessionBoundaryError, "model and effort attestation"):
            worker.poll()
        self.assertFalse(pool._PoolParent._settlement(worker)["model_selection_confirmed"])

    def test_unsettled_command_transcript_refuses_report(self):
        worker = self._worker()
        worker.wire.findings_transcript.side_effect = pool.PoolQualificationAdapterError("unsettled command")
        self.assertFalse(worker.poll()["task_completed"])
        self.assertIn("transcript could not be verified", worker._result["findings_refusal"])

    def test_screened_command_refuses_report_without_exposing_details(self):
        worker = self._worker()
        worker.wire.findings_transcript.side_effect = pool.PoolQualificationAdapterError(
            "pool-qualification-adapter-findings-command-output-screening")
        self.assertFalse(worker.poll()["task_completed"])
        self.assertEqual(worker._result["findings_refusal"], "An original findings command output failed screening.")

    def test_command_hooks_pin_current_turn_and_accepted_reply(self):
        worker = self._worker()
        pending = SimpleNamespace(request_id=7, request_sha256="c" * 64)
        worker.begin_findings_tool(pending)
        worker.wire._require_pending.assert_called_with(pending)
        worker.limits.charge_findings_tool.assert_called_once_with("worker-sample", _THREAD, _TURN, 7, "c" * 64)
        worker.wire._require_findings_ack.side_effect = pool.PoolQualificationAdapterError("uncommitted")
        with self.assertRaisesRegex(pool.PoolQualificationAdapterError, "uncommitted"):
            worker.ack_findings_tool(pending)
        worker.limits.ack_findings_tool.assert_not_called()
        worker.wire._require_findings_ack.side_effect = None
        worker.ack_findings_tool(pending)
        worker.limits.ack_findings_tool.assert_called_once_with("worker-sample", _THREAD, _TURN, 7)

    def test_findings_scope_refuses_writer_and_calibration_command_effects(self):
        worker = self._worker(calibration=True)
        self.assertEqual(worker._writer_selection(), (None, None))
        self.assertEqual(worker._findings_options(), {"findings_command_cap": 1})
        with self.assertRaisesRegex(pool.PoolQualificationAdapterError, "findings-writer-closed"):
            worker.write(None)
        with self.assertRaisesRegex(pool.PoolQualificationAdapterError, "original-findings-turn-required"):
            worker.begin_findings_tool(None)
        worker.limits.charge_findings_tool.assert_not_called()
        worker.child["write_paths"] = ["unexpected.txt"]
        with self.assertRaisesRegex(pool.PoolQualificationAdapterError, "findings-worker-scope-refused"):
            worker._findings_options()

    def test_calibration_preserves_the_productive_preflight_binding(self):
        parent = object.__new__(pool._PoolParent)
        child = "worker-sample"
        signed_prompt = "Inspect the readme."
        calibration_prompt = "Request the original calibration callback."
        parent.children = {child: {}}
        parent.tasks = {child: {"output_mode": FINDINGS_REPORT, "prompt": calibration_prompt}}
        parent._ordinary = SimpleNamespace(children={child: SimpleNamespace(prompt=signed_prompt, worktree=_ROOT)})
        row = {"child_id": child, "prompt": signed_prompt, "worktree": str(_ROOT),
               "tool_policy": contained_findings_tool_policy(), "tool_surface": contained_findings_tool_surface()}
        parent.authority = {"mode": pool.CALIBRATION_POOL_MODE, "preflight_template": {"children": [row]}}
        parent._validate_policy()
        row["prompt"] = calibration_prompt
        with self.assertRaisesRegex(pool.PoolQualificationAdapterError, "preflight-contained-policy-drift"):
            parent._validate_policy()
