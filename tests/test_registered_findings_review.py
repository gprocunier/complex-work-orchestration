"""Offline, isolated findings delivery and exact review through the host audit."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import registered_findings_review as review
from cwo_core import host_records, requirement_baseline
from cwo_core.native_pool_admission import canonical_admission_sha256
from cwo_core.native_pool_contracts import canonical_sha256
from cwo_core.supervision import registered_pool_approval as approval
from cwo_core.worker_findings import validate_findings_report


_BEAD = "project-findings"
_BASELINE = "sha256:" + "a" * 64
_DATABASE = "b" * 64
_ARCHIVE = {"request_id": 3, "request_sha256": "c" * 64, "response_sha256": "d" * 64}
_WIRE_PROOF = {"call_id": "call-sample", "tool": "exec_command", "request_id": 7,
               "request_sha256": "1" * 64, "reply_sha256": "2" * 64, "completion_sha256": "3" * 64}


def _receipt():
    row = {"call_id": "call-sample", "command": "rg example README.md", "exit_code": 0,
           "output_sha256": sha256(b"An example.\n").hexdigest(), "excerpt": "An example.\n"}
    evidence = [{key: value for key, value in row.items() if key != "exit_code"}]
    report = {"version": 1, "findings": [{"claim": "An example exists.", "confidence": "high", "evidence": evidence}]}
    return validate_findings_report(json.dumps(report), [row], command_budget=1)


class FindingsReviewTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        self.project = scratch / "project"
        self.project.mkdir()
        self.store = host_records.HostRecordStore.for_tests(scratch / "host")
        self.pool_state = approval.pool_state(self.store)
        self.pool_state.mkdir(mode=0o700)
        self.task = {"id": _BEAD, "status": "in_progress", "assignee": "original-claim", "comments": [
            {"text": requirement_baseline.reference_line(_BEAD, 1, _BASELINE)},
        ]}
        self.close_calls = []
        self.should_close = True
        self.enterContext(patch("registered_contained_pool_host.project_root", return_value=self.project))
        self.enterContext(patch.object(review, "protected_controller_store", return_value=self.store))
        self.enterContext(patch.object(review.manual_delivery, "project_beads", return_value=(_DATABASE, self._run_beads)))
        self.lead = self.enterContext(patch.object(review.manual_delivery, "delivery_session", return_value="lead-session"))
        self.hand = self.enterContext(patch.object(review.manual_delivery, "reviewer_session", side_effect=ValueError("foreground terminal required")))

    def _run_beads(self, args):
        if args[0] == "show":
            return json.dumps([self.task])
        if args[:2] == ["dep", "list"]:
            return "[]"
        if args[0] == "close":
            self.close_calls.append(args)
            if self.should_close:
                self.task.update(status="closed", close_reason=args[2])
            return ""
        self.fail(f"Unexpected Beads call: {args}")

    def _delivery(self, *, mode="lead", pool_id="approved-pool", release=True, interrupt_after_release=False,
                  receipt=None):
        self.task.update(status="in_progress", assignee="original-claim")
        root = self.pool_state / pool_id
        root.mkdir(mode=0o700)
        raw = b'{"expiry":"old signed assignment"}'
        approval_file = root / approval.APPROVAL_FILE
        approval_file.write_bytes(raw)
        approval_file.chmod(0o600)
        receipt = _receipt() if receipt is None else receipt
        child = SimpleNamespace(findings_report=True, bead_id=_BEAD, worker_id="worker-1",
                                baseline_sha256=_BASELINE, review_mode=mode, command_count_cap=receipt["command_budget"],
                                findings_follow_up=None)
        approved = SimpleNamespace(root=root, project=self.project, pool_id=pool_id, _raw=raw,
                                   children={child.worker_id: child}, binding_sha256="e" * 64, require_current=Mock())
        post = canonical_admission_sha256(self.task)
        path = root / review._artifact_name(_BEAD)

        def release_claim(bead, *, expected_pre_show_sha256):
            self.assertEqual((bead, expected_pre_show_sha256), (_BEAD, post))
            self.assertTrue(path.is_file())
            events = [event["event_type"] for event in self.store.audit_events() if event.get("findings_pool_id") == pool_id]
            self.assertEqual(events, ["findings_review_prepared"])
            if not release:
                raise ValueError("original claim release unconfirmed")
            self.task["assignee"] = None
            if interrupt_after_release:
                raise InterruptedError("interrupted after exact claim release")

        adapter = SimpleNamespace(show_exact=lambda _: dict(self.task), release_owned_for_review=release_claim)
        admission = SimpleNamespace(claim_adapter=adapter, receipt={"reservation_sha256": "f" * 64,
                                    "claims": [{"bead_id": _BEAD, "post_show_sha256": post}]})
        origin = {"thread_id": "thread-sample", "turn_id": "turn-sample", "connection_epoch_sha256": "1" * 64,
                  "terminal_boundary_sha256": "2" * 64, "rollout_source_identity_sha256": "3" * 64,
                  "archive_sha256": canonical_sha256(_ARCHIVE), "wire_proofs": [
                      dict(_WIRE_PROOF, call_id=row["call_id"], request_id=_WIRE_PROOF["request_id"] + index)
                      for index, row in enumerate(receipt["transcript"])]}
        worker = {"task_completed": True, "wire_settled": True, "archive": _ARCHIVE,
                  "findings_origin": origin, "findings_receipt": receipt}
        result = {"transaction_id": "transaction-sample", "plan_sha256": "4" * 64, "journal_last_event_sha256": "5" * 64,
                  "launch_result": {"dispatch_receipt": {"dispatch_sha256": "6" * 64}},
                  "qualification_accounting": {"effect_journal_last_event_sha256": "7" * 64},
                  "validation": {"accepted": True, "qualification_settlement": {"outcome": "verified"},
                                 "worker_observations": {child.worker_id: worker}}}
        handoff = {"released": []}
        review.handoff_findings(approved, admission, result, handoff)
        approved.require_current.side_effect = ValueError("original approval expired")
        return path, handoff

    def test_pending_readback_and_exact_lead_acceptance_are_idempotent(self):
        _, handoff = self._delivery()
        self.assertEqual(self.task["status"], "in_progress")
        self.assertIsNone(self.task["assignee"])
        self.assertEqual(handoff["released"], [_BEAD])
        loaded = review.review_findings(self.project, "approved-pool", _BEAD)
        self.assertEqual(loaded["state"], "pending-acceptance")
        self.assertEqual(loaded["review"]["receipt"], _receipt())
        self.assertEqual(loaded["review"]["origin"]["thread_id"], "thread-sample")
        self.assertEqual(loaded["review"]["origin"]["wire_proofs"], [_WIRE_PROOF])
        self.assertEqual(loaded["review"]["origin"]["effect_journal_last_event_sha256"], "7" * 64)
        self.assertEqual(loaded["review"]["origin"]["journal_last_event_sha256"], "5" * 64)
        self.assertEqual(loaded["review_sha256"], handoff["findings"][0]["review_sha256"])
        with self.assertRaisesRegex(ValueError, "acceptance digest differs"):
            review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256="0" * 64)
        self.assertFalse(self.close_calls)
        first = review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=loaded["review_sha256"])
        self.assertEqual(first["state"], "closed")
        self.assertEqual(review.review_findings(self.project, "approved-pool", _BEAD,
                                               accept_sha256=loaded["review_sha256"]), first)
        self.assertEqual(review.review_findings(self.project, "approved-pool", _BEAD)["closure_event"], first["closure_event"])
        self.assertEqual(len(self.close_calls), 1)
        self.hand.assert_not_called()

    def test_unconfirmed_release_leaves_private_receipt_inert(self):
        with self.assertRaisesRegex(ValueError, "release unconfirmed"):
            self._delivery(release=False)
        self.assertEqual([row["event_type"] for row in self.store.audit_events()], ["findings_review_prepared"])
        with self.assertRaisesRegex(ValueError, "release could not be confirmed"):
            review.review_findings(self.project, "approved-pool", _BEAD)

    def test_material_false_claim_refuses_report_and_records_escalation(self):
        original = _receipt()
        report = original["report"]
        report["findings"][0]["claim"] = "The example does not exist."
        contradicted = validate_findings_report(approval.encode(report), original["transcript"], command_budget=1)
        _, handoff = self._delivery(receipt=contradicted)
        digest = handoff["findings"][0]["review_sha256"]
        preview = review.review_findings(self.project, "approved-pool", _BEAD)
        self.assertTrue(preview["quality"]["meets_backed_target"])
        self.assertNotIn("assessment_event", preview)
        assessment = Path(self.enterContext(TemporaryDirectory())) / "assessment.json"
        assessment.write_text('{"material_false_claims": [1]}', encoding="utf-8")
        with redirect_stdout(StringIO()) as output:
            status = review.main(["--pool-id", "approved-pool", "--bead", _BEAD, "--accept-sha256", digest,
                                  "--assessment", str(assessment)])
        self.assertEqual(status, 1)
        result = json.loads(output.getvalue())
        self.assertEqual((result["state"], result["disposition"]), ("refused", "escalate"))
        self.assertEqual(result["quality"]["material_false_claims"], [1])
        self.assertEqual(result["quality"]["backed_facts"], 0)
        self.assertIsNone(result["follow_up"])
        self.assertEqual(self.task["status"], "in_progress")
        self.assertFalse(self.close_calls)
        self.assertEqual(review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest), result)
        with self.assertRaisesRegex(ValueError, "assessment was already recorded"):
            review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest, assessment={})
        event = self.store.audit_events()[-1]
        self.assertEqual(event["event_type"], "findings_review_refused")
        self.assertEqual(event["event_hash"], result["assessment_event"])
        self.assertEqual(event["findings_disposition"], "escalate")

    def test_below_target_and_missing_items_propose_an_exact_follow_up(self):
        original = _receipt()
        report = original["report"]
        report["findings"].append({"claim": "The flag defaults to true.", "confidence": "low", "evidence": []})
        receipt = validate_findings_report(approval.encode(report), original["transcript"], command_budget=1)
        _, handoff = self._delivery(receipt=receipt)
        digest = handoff["findings"][0]["review_sha256"]
        preview = review.review_findings(self.project, "approved-pool", _BEAD)
        unbacked = {"kind": "unbacked", "finding_number": 2, "item": "The flag defaults to true."}
        self.assertEqual(preview["quality"]["backed_fraction"], 0.5)
        self.assertEqual(preview["quality"]["backed_target_percent"], 85)
        self.assertFalse(preview["quality"]["meets_backed_target"])
        self.assertEqual(preview["follow_up"]["findings_follow_up"]["items"], [unbacked])
        preliminary = preview["follow_up"]["findings_follow_up"]
        review.require_current_dispatch_review(self.store.audit_events(), _DATABASE, preliminary,
                                               pending_event=preview["pending_event"], decision_event=None)
        result = review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest,
                                        assessment={"missing_items": ["Which release introduced the flag?"]})
        self.assertEqual(result["state"], "closed")
        self.assertFalse(result["quality"]["meets_backed_target"])
        proposal = result["follow_up"]["findings_follow_up"]
        self.assertEqual(proposal["original_review_sha256"], digest)
        self.assertEqual(proposal["items"], [unbacked, {"kind": "missing", "item": "Which release introduced the flag?"}])
        readback = review.review_findings(self.project, "approved-pool", _BEAD)
        self.assertEqual(readback["quality"], result["quality"])
        self.assertEqual(readback["follow_up"], result["follow_up"])
        with self.assertRaisesRegex(ValueError, "review decision changed"):
            review.require_current_dispatch_review(self.store.audit_events(), _DATABASE, preliminary,
                                                   pending_event=preview["pending_event"], decision_event=None)
        review.require_current_dispatch_review(self.store.audit_events(), _DATABASE, proposal,
                                               pending_event=result["pending_event"], decision_event=result["acceptance_event"])
        event = self.store.require_audit_event("findings_review_accepted", findings_review_sha256=digest)
        assessment = self.pool_state / "approved-pool" / f"findings-assessment-{event['findings_assessment_sha256']}.json"
        assessment.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "differs from its host audit receipt"):
            review.review_findings(self.project, "approved-pool", _BEAD)

    def test_host_attached_report_can_expand_past_the_legacy_artifact_bound(self):
        output = "example report line.\n" * 35
        rows = [{"call_id": f"call-{index}", "command": f"cat report-{index}.txt", "exit_code": 0,
                 "output": output, "excerpt": output[:512], "output_sha256": sha256(output.encode()).hexdigest()}
                for index in range(1, 13)]
        references = [{"sequence": index, "quote": "example"} for index in range(1, 9)]
        report = {"version": 2, "findings": [
            {"claim": "Found value.", "confidence": "medium", "evidence": references} for _ in range(32)]}
        receipt = validate_findings_report(approval.encode(report), rows, command_budget=12)
        self.assertEqual(receipt["finding_statuses"], ["backed"] * 32)
        path, handoff = self._delivery(receipt=receipt)
        self.assertGreater(path.stat().st_size, 128 * 1024)
        self.assertEqual(handoff["released"], [_BEAD])
        loaded = review.review_findings(self.project, "approved-pool", _BEAD)
        self.assertEqual(loaded["review"]["receipt"], receipt)

    def test_exact_pending_recovers_once_after_interrupted_release(self):
        with self.assertRaisesRegex(InterruptedError, "after exact claim release"):
            self._delivery(interrupt_after_release=True)
        prepared, = self.store.audit_events()
        self.assertIsNone(self.task["assignee"])
        self.task["heartbeat_at"] = "lease-still-held"
        with self.assertRaisesRegex(ValueError, "release could not be confirmed"):
            review.review_findings(self.project, "approved-pool", _BEAD)
        del self.task["heartbeat_at"]
        self.task["description"] = "Changed after release."
        with self.assertRaisesRegex(ValueError, "release could not be confirmed"):
            review.review_findings(self.project, "approved-pool", _BEAD)
        del self.task["description"]
        resumed = review.review_findings(self.project, "approved-pool", _BEAD)
        self.assertEqual(resumed["state"], "pending-acceptance")
        self.assertEqual(resumed["review_sha256"], prepared["findings_review_sha256"])
        self.assertEqual(review.review_findings(self.project, "approved-pool", _BEAD), resumed)
        _, pending = self.store.audit_events()
        self.assertEqual(pending["findings_prepared_event"], prepared["event_hash"])
        self.assertEqual(resumed["pending_event"], pending["event_hash"])
        self.assertFalse(self.close_calls)

    def test_release_readback_accepts_stock_comment_projection(self):
        self.task.update(assignee=None, comment_count=1)
        count_only = {"id": _BEAD, "status": "in_progress", "comment_count": 1, "comments_omitted": True}
        retained = review._Review({"bead_id": _BEAD, "baseline_sha256": _BASELINE,
                                   "release_projection_sha256": canonical_admission_sha256(count_only)}, "unused")
        run = Mock(side_effect=self._run_beads)
        review._require_release_readback(retained, run)
        run.assert_called_once_with(["show", "--json", "--include-comments", "--", _BEAD])
        self.task["description"] = "Changed after release."
        with self.assertRaisesRegex(ValueError, "release could not be confirmed"):
            review._require_release_readback(retained, run)
        del self.task["description"]
        self.task["comments"][0]["text"] = requirement_baseline.reference_line(_BEAD, 1, "sha256:" + "9" * 64)
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            review._require_release_readback(retained, run)

    def test_substituted_receipt_is_refused_even_if_hash_is_recomputed(self):
        path, _ = self._delivery()
        artifact = json.loads(path.read_bytes())
        artifact["origin"]["turn_id"] = "different-turn"
        raw = approval.encode(artifact)
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "differs from its host audit receipt"):
            review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=sha256(raw).hexdigest())
        self.assertFalse(self.close_calls)

    def test_hand_mode_requires_existing_foreground_review(self):
        _, handoff = self._delivery(mode="hand")
        digest = handoff["findings"][0]["review_sha256"]
        with self.assertRaisesRegex(ValueError, "foreground terminal required"):
            review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest)
        self.assertFalse(self.close_calls)
        self.hand.side_effect = None
        self.hand.return_value = ("uid:2400", ("hand-session",))
        self.assertEqual(review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest)["state"], "closed")
        self.lead.assert_not_called()

    def test_newer_delivery_and_changed_baseline_refuse_old_review(self):
        _, first = self._delivery()
        _, second = self._delivery(pool_id="newer-pool")
        with self.assertRaisesRegex(ValueError, "newer findings delivery"):
            review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=first["findings"][0]["review_sha256"])
        self.task["comments"].append({"text": requirement_baseline.reference_line(_BEAD, 2, "sha256:" + "9" * 64)})
        with self.assertRaisesRegex(ValueError, "baseline changed"):
            review.review_findings(self.project, "newer-pool", _BEAD, accept_sha256=second["findings"][0]["review_sha256"])
        self.assertFalse(self.close_calls)

    def test_unconfirmed_close_is_never_reissued_automatically(self):
        _, handoff = self._delivery()
        self.should_close = False
        digest = handoff["findings"][0]["review_sha256"]
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "closure is unconfirmed"):
                review.review_findings(self.project, "approved-pool", _BEAD, accept_sha256=digest)
        self.assertEqual(len(self.close_calls), 1)
