"""Exercise AI evaluator acceptance through the stock CWO CLI."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import cwo  # noqa: E402
from cwo_core import beads, evaluator_delivery, host_records, manual_delivery, telemetry  # noqa: E402
from tests import test_manual_acceptance as fixtures  # noqa: E402
from tests import test_process_identity as process_fixtures  # noqa: E402


class EvaluatorAcceptanceTests(fixtures.ManualDeliveryFixture):
    DATABASE_ID = "d" * 64

    def setUp(self) -> None:
        super().setUp()
        self.deliver_as(None)
        self.policy_path = self.store.state_root / "evaluation-acceptance.json"
        self.decisions = self.store.state_root / "evaluation-decisions"
        self.decisions.mkdir(mode=0o700)
        self.decision_path = self.decisions / "review.json"
        self.policy = {"schema_version": 1, "projects": [{
            "project": str(self.repo.resolve()),
            "database_sha256": self.DATABASE_ID,
            "delivering_family": "openai",
            "evaluators": [{"model": "claude-opus-5-5", "family": "anthropic"}],
        }]}
        self.decision = {
            "bead_id": "proj-abc",
            "project": str(self.repo.resolve()),
            "database_sha256": self.DATABASE_ID,
            "delivery_event": self.delivery_events()[-1]["event_hash"],
            "candidate_sha256": self.digest,
            "baseline_sha256": self.chain["digest"],
            "decision": "accept",
            "review_note": "Reviewed the candidate against all requirements.",
            "reviewer_model": "claude-opus-5-5",
            "reviewer_family": "anthropic",
            "reviewed_at": "2026-12-01T15:01:00+00:00",
        }
        self.write_json(self.decision_path, self.decision)

    def deliver_as(self, family: str | None) -> None:
        with patch.object(evaluator_delivery, "observe_delivery_family", return_value=family):
            self.deliver()

    @staticmethod
    def write_json(path: Path, data: dict) -> None:
        path.touch(mode=0o600)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def invoke(self, args: list[str]) -> tuple[int, str, str]:
        stdout, stderr = StringIO(), StringIO()
        code = 0
        with (
            patch.object(manual_delivery, "project_beads", return_value=(self.DATABASE_ID, self.bd)),
            patch.object(sys, "argv", sys.argv.copy()),
            host_records.using_test_store(self.store),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            try:
                cwo.main(args)
            except SystemExit as error:
                code = error.code
        return code, stdout.getvalue(), stderr.getvalue()

    def evaluate(self, *, as_json: bool = True) -> tuple[int, str, str]:
        args = ["accept-evaluator-delivery", *self.inputs, "--evaluator-decision", str(self.decision_path)]
        if as_json:
            args.append("--json")
        with patch.object(manual_delivery, "reviewer_session", side_effect=AssertionError("hand review guard called")):
            return self.invoke(args)

    def last_evaluator_acceptance(self) -> dict:
        return self.store.require_audit_event(manual_delivery.EVALUATOR_ACCEPTED,
                                              evaluator_delivery_event=self.delivery_events()[-1]["event_hash"])

    def assert_evaluation_refused(self, expected_error: str) -> None:
        before = self.store.audit_events()
        effects = self.effects.copy()
        code, output, errors = self.evaluate()
        self.assertEqual(code, 1, errors)
        self.assertIn(expected_error, errors)
        self.assertEqual(output, "")
        self.assertEqual(self.bead["status"], "in_progress")
        self.assertEqual(self.effects, effects)
        self.assertEqual(self.store.audit_events(), before)

    def test_acceptance_records_a_distinct_evaluator_receipt_and_label(self) -> None:
        self.write_json(self.policy_path, self.policy)
        code, output, errors = self.evaluate()
        self.assertEqual(code, 0, errors)
        result = json.loads(output)
        self.assertTrue(result["closed"])
        self.assertEqual(result["acceptance_mode"], "AI evaluator acceptance")
        self.assertEqual(self.bead["status"], "closed")
        self.assertIn("AI evaluator acceptance", self.bead["close_reason"])
        self.assertEqual([args[0] for args in self.effects], ["comment", "close"])
        delivery, confirmation, acceptance, intent, closure = self.store.audit_events()
        self.assertEqual(delivery["event_type"], "manual_delivery_recorded")
        self.assertEqual(acceptance["event_type"], "evaluator_delivery_accepted")
        self.assertEqual(closure["event_type"], "evaluator_delivery_closed")
        self.assertEqual(result["acceptance_event"], acceptance["event_hash"])
        self.assertEqual(result["closure_event"], closure["event_hash"])
        self.assertEqual(acceptance["evaluator_delivery_event"], delivery["event_hash"])
        self.assertEqual(closure["evaluator_acceptance_event"], acceptance["event_hash"])
        self.assertEqual(confirmation["event_type"], manual_delivery.COMMENT_CONFIRMED)
        self.assertEqual(confirmation["manual_delivery_event"], delivery["event_hash"])
        self.assertEqual(intent["event_type"], manual_delivery.CLOSE_INTENT)
        self.assertEqual(intent["delivery_acceptance_event"], acceptance["event_hash"])
        self.assertEqual(closure["previous_event_hash"], intent["event_hash"])
        for field in ("candidate_sha256", "baseline_sha256"):
            with self.subTest(field=field):
                self.assertEqual(acceptance[field], self.decision[field])
                self.assertEqual(closure[field], self.decision[field])
        self.assertEqual(acceptance["evaluator_model"], self.decision["reviewer_model"])
        self.assertEqual(acceptance["evaluator_family"], self.decision["reviewer_family"])
        self.assertEqual(acceptance["evaluator_delivering_family"], "openai")
        self.assertEqual(acceptance["evaluator_delivering_family_source"], "operator-configured")
        self.assertEqual(acceptance["evaluator_reviewed_at"], self.decision["reviewed_at"])
        self.assertEqual(acceptance["evaluator_review_note"], self.decision["review_note"])
        digest = hashlib.sha256(self.decision_path.read_bytes()).hexdigest()
        self.assertEqual(acceptance["evaluator_decision_sha256"], digest)
        self.assertEqual(closure["evaluator_decision_sha256"], digest)

        code, output, errors = self.evaluate(as_json=False)
        self.assertEqual(code, 0, errors)
        self.assertIn("AI evaluator acceptance", output)
        self.assertEqual([args[0] for args in self.effects], ["comment", "close"])
        self.assertEqual(self.store.audit_events(), [delivery, confirmation, acceptance, intent, closure])

    def test_missing_opt_in_refuses_a_valid_decision(self) -> None:
        self.assert_evaluation_refused("disabled")

    def test_opt_in_requires_the_exact_beads_database(self) -> None:
        self.policy["projects"][0]["database_sha256"] = "e" * 64
        self.write_json(self.policy_path, self.policy)
        self.assert_evaluation_refused("disabled")

    def test_requires_the_exact_bead_candidate_and_baseline(self) -> None:
        self.write_json(self.policy_path, self.policy)
        for field, value in (("bead_id", "proj-wrong"),
                             ("candidate_sha256", "sha256:" + "1" * 64),
                             ("baseline_sha256", "sha256:" + "2" * 64)):
            with self.subTest(field=field):
                self.write_json(self.decision_path, {**self.decision, field: value})
                self.assert_evaluation_refused("match")

    def test_decision_requires_the_exact_project_and_beads_database(self) -> None:
        self.write_json(self.policy_path, self.policy)
        for field, value in (("project", str(self.tmp.resolve())), ("database_sha256", "e" * 64)):
            with self.subTest(field=field):
                self.write_json(self.decision_path, {**self.decision, field: value})
                self.assert_evaluation_refused("match")

    def test_requires_every_decision_field(self) -> None:
        self.write_json(self.policy_path, self.policy)
        for field in self.decision:
            with self.subTest(field=field):
                self.write_json(self.decision_path, {key: value for key, value in self.decision.items() if key != field})
                self.assert_evaluation_refused("fields")

    def test_reject_decision_cannot_close_the_bead(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.write_json(self.decision_path, {**self.decision, "decision": "reject"})
        self.assert_evaluation_refused("accept")

    def test_allowlisted_same_family_evaluator_is_refused(self) -> None:
        self.policy["projects"][0]["delivering_family"] = "anthropic"
        self.write_json(self.policy_path, self.policy)
        self.assert_evaluation_refused("different family")

    def test_acceptance_records_the_observed_delivery_wrapper_family(self) -> None:
        self.deliver_as("openai")
        delivery = self.delivery_events()[-1]
        self.assertEqual(delivery["delivery_wrapper_family"], "openai")
        self.write_json(self.decision_path, {**self.decision, "delivery_event": delivery["event_hash"]})
        self.write_json(self.policy_path, self.policy)
        code, _output, errors = self.evaluate()
        self.assertEqual(code, 0, errors)
        acceptance = self.last_evaluator_acceptance()
        self.assertEqual(acceptance["evaluator_delivering_family"], "openai")
        self.assertEqual(acceptance["evaluator_delivering_family_source"], "observed-delivery-wrapper")

    def test_policy_cannot_override_the_observed_delivery_wrapper_family(self) -> None:
        self.deliver_as("openai")
        delivery = self.delivery_events()[-1]
        self.policy["projects"][0]["delivering_family"] = "anthropic"
        self.decision.update(delivery_event=delivery["event_hash"], reviewer_model="codex-reviewer", reviewer_family="openai")
        self.policy["projects"][0]["evaluators"] = [{"model": "codex-reviewer", "family": "openai"}]
        self.write_json(self.decision_path, self.decision)
        self.write_json(self.policy_path, self.policy)
        self.assert_evaluation_refused("observed delivery wrapper family")

    def test_unlisted_evaluator_is_refused(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.write_json(self.decision_path, {**self.decision, "reviewer_model": "another-anthropic-model"})
        self.assert_evaluation_refused("allowlisted")

    def test_review_time_requires_a_timezone(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.write_json(self.decision_path, {**self.decision, "reviewed_at": "2026-12-01T15:01:00"})
        self.assert_evaluation_refused("timezone")

    def test_policy_and_decision_files_must_be_owner_only(self) -> None:
        self.write_json(self.policy_path, self.policy)
        for path in (self.policy_path, self.decision_path):
            with self.subTest(path=path.name):
                path.chmod(0o644)
                self.assert_evaluation_refused("private")
                path.chmod(0o600)

    def test_valid_decision_outside_protected_directory_is_refused(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.decision_path = self.tmp / "review.json"
        self.write_json(self.decision_path, self.decision)
        self.assert_evaluation_refused("evaluation-decisions")

    def test_current_candidate_must_still_match(self) -> None:
        self.write_json(self.policy_path, self.policy)
        (self.repo / "src" / "tool.py").write_text("changed after review\n", encoding="utf-8")
        self.assert_evaluation_refused("candidate")

    def test_open_prerequisites_still_block_closure(self) -> None:
        self.write_json(self.policy_path, self.policy)
        for target, relation, error in ((self.blockers, "blocks", "blocker"),
                                        (self.children, "parent-child", "child")):
            with self.subTest(relation=relation):
                target.append({"id": "proj-dependency", "status": "open", "dependency_type": relation})
                self.assert_evaluation_refused(error)
                target.clear()

    def test_hand_cli_still_refuses_agent_ancestry_when_evaluation_is_enabled(self) -> None:
        self.write_json(self.policy_path, self.policy)
        with (
            patch.object(sys.stdin, "isatty", return_value=True),
            patch.object(manual_delivery.os, "tcgetpgrp", return_value=42),
            patch.object(manual_delivery.os, "getpgrp", return_value=42),
            patch.object(manual_delivery, "_process_chain", return_value=(("shell", False), ("claude", True))),
        ):
            code, _output, errors = self.invoke([
                "accept-delivery", *self.inputs, "--reviewed-candidate", self.digest, "--note", "Reviewed.",
            ])
        self.assertEqual(code, 1, errors)
        self.assertIn("an agent session cannot accept a delivery by hand", errors)
        self.assertEqual([event["event_type"] for event in self.store.audit_events()],
                         [manual_delivery.RECORDED, manual_delivery.COMMENT_CONFIRMED])
        self.assertEqual([args[0] for args in self.effects], ["comment"])

    def close_times_out(self, args: list[str]) -> str:
        if args[0] == "close":
            raise SystemExit("fixture close timed out")
        return self.original_bd(args)

    def test_changed_delivery_after_evaluator_acceptance_refuses_close(self) -> None:
        self.write_json(self.policy_path, self.policy)
        with self.change_delivery_during_close_checks():
            code, _output, errors = self.evaluate()
        self.assertEqual(code, 1, errors)
        self.assertIn("delivery changed after acceptance", errors)
        self.assertEqual([args[0] for args in self.effects], ["comment", "comment"])
        self.assertEqual(self.bead["status"], "in_progress")
        self.assert_changed_delivery_audited(manual_delivery.EVALUATOR_ACCEPTED, "before-close")

    def test_pending_comment_readback_prevents_evaluator_accepting_older_delivery(self) -> None:
        self.write_json(self.policy_path, self.policy)
        comments = []
        bd = self.bd

        def invisible_comment(args):
            if args[0] == "comment":
                comments.append(args)
                return ""
            return bd(args)

        with patch.object(self, "bd", side_effect=invisible_comment):
            with self.assertRaisesRegex(ValueError, "delivery comment is unconfirmed"):
                self.deliver_as(None)
        self.assert_evaluation_refused("delivery comment is unconfirmed")
        self.assertEqual(len(comments), 1)
        bd(comments[0])
        code, _output, errors = self.evaluate()
        self.assertEqual(code, 1, errors)
        self.assertIn("does not match the latest posted delivery", errors)
        self.assertEqual(self.store.audit_events()[-1]["event_type"], manual_delivery.COMMENT_CONFIRMED)
        self.assertEqual([args[0] for args in self.effects], ["comment", "comment"])

    def test_close_readback_does_not_confirm_a_changed_delivery(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.deliver_as(None)
        replacement = self.bead["comments"].pop()
        bd = self.bd

        def changed_readback(args):
            result = bd(args)
            if args[0] == "close":
                self.bead["comments"].append(replacement)
            return result

        with patch.object(self, "bd", side_effect=changed_readback):
            code, _output, errors = self.evaluate()
        self.assertEqual(code, 1, errors)
        self.assertIn("delivery changed after acceptance", errors)
        self.assertEqual([args[0] for args in self.effects], ["comment", "comment", "close"])
        self.assert_changed_delivery_audited(manual_delivery.EVALUATOR_ACCEPTED, "readback")

    def test_hand_acceptance_claim_cannot_be_consumed_as_evaluator_acceptance(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.original_bd = self.bd
        with patch.object(self, "bd", side_effect=self.close_times_out) as transport:
            code, _output, errors = self.accept()
            self.assertEqual(code, 1, errors)
            self.assertIn("closure is unconfirmed", errors)
            transport.reset_mock()
            self.assert_evaluation_refused("different acceptance route")
            self.assertFalse(any(call.args[0][0] == "close" for call in transport.call_args_list))
        self.assertEqual([event["event_type"] for event in self.store.audit_events()],
                         [manual_delivery.RECORDED, manual_delivery.COMMENT_CONFIRMED,
                          manual_delivery.ACCEPTED, manual_delivery.CLOSE_INTENT])

    def test_evaluator_acceptance_claim_cannot_be_consumed_as_hand_acceptance(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.original_bd = self.bd
        with patch.object(self, "bd", side_effect=self.close_times_out) as transport:
            code, _output, errors = self.evaluate()
            self.assertEqual(code, 1, errors)
            self.assertIn("closure is unconfirmed", errors)
            transport.reset_mock()
            code, _output, errors = self.accept()
            self.assertEqual(code, 1, errors)
            self.assertIn("different acceptance route", errors)
            self.assertFalse(any(call.args[0][0] == "close" for call in transport.call_args_list))
        self.assertEqual(self.bead["status"], "in_progress")
        self.assertEqual([event["event_type"] for event in self.store.audit_events()],
                         [manual_delivery.RECORDED, manual_delivery.COMMENT_CONFIRMED,
                          manual_delivery.EVALUATOR_ACCEPTED, manual_delivery.CLOSE_INTENT])

    def test_evaluator_acceptance_retry_requires_the_same_decision_bytes(self) -> None:
        self.write_json(self.policy_path, self.policy)
        self.original_bd = self.bd
        with patch.object(self, "bd", side_effect=self.close_times_out) as transport:
            code, _output, errors = self.evaluate()
            self.assertEqual(code, 1, errors)
            self.assertIn("closure is unconfirmed", errors)
            transport.reset_mock()
            self.decision_path.write_bytes(self.decision_path.read_bytes() + b"\n")
            self.assert_evaluation_refused("different evaluator decision")
            self.assertFalse(any(call.args[0][0] == "close" for call in transport.call_args_list))
        self.assertEqual([event["event_type"] for event in self.store.audit_events()],
                         [manual_delivery.RECORDED, manual_delivery.COMMENT_CONFIRMED,
                          manual_delivery.EVALUATOR_ACCEPTED, manual_delivery.CLOSE_INTENT])

    def test_decision_cannot_be_replayed_after_reopening_and_redelivering(self) -> None:
        self.write_json(self.policy_path, self.policy)
        code, _output, errors = self.evaluate()
        self.assertEqual(code, 0, errors)
        first_delivery = self.store.audit_events()[0]

        self.bead["status"] = "in_progress"
        self.bead.pop("close_reason")
        self.deliver_as(None)
        next_delivery = self.delivery_events()[-1]
        self.assertEqual(next_delivery["event_type"], "manual_delivery_recorded")
        self.assertNotEqual(first_delivery["event_hash"], next_delivery["event_hash"])
        for field in ("candidate_sha256", "baseline_sha256"):
            self.assertEqual(first_delivery[field], next_delivery[field])

        self.assert_evaluation_refused("does not match the latest posted delivery")
        self.decision_path.write_bytes(self.decision_path.read_bytes() + b"\n")
        self.assert_evaluation_refused("does not match the latest posted delivery")
        self.assertEqual([args[0] for args in self.effects], ["comment", "close", "comment"])

        self.write_json(self.decision_path, {**self.decision, "delivery_event": next_delivery["event_hash"]})
        code, _output, errors = self.evaluate()
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.last_evaluator_acceptance()["evaluator_delivery_event"], next_delivery["event_hash"])

    def continuation_projection(self, args: list[str]) -> str:
        epic = {"id": "proj-epic", "title": "Evaluator acceptance", "issue_type": "epic", "status": "open"}
        delivery = {**self.bead, "title": "Publish reviewed candidate", "parent": "proj-epic", "issue_type": "task"}
        following = {
            "id": "proj-following", "title": "Consume reviewed candidate", "parent": "proj-epic", "issue_type": "task",
            "status": "open", "dependencies": [{"depends_on_id": delivery["id"], "type": "blocks"}],
        }
        operation = args[0]
        if operation == "show":
            projection = {issue["id"]: issue for issue in (epic, delivery, following)}
            return json.dumps([projection[issue_id] for issue_id in args[args.index("--") + 1:]])
        parent = args[args.index("--parent") + 1]
        if operation == "ready":
            return json.dumps([following] if parent == epic["id"] and delivery["status"] == "closed" else [])
        if operation == "list":
            return json.dumps([delivery, following] if parent == epic["id"] else [])
        self.fail(f"unexpected continuation Beads operation {args}")

    def continuation(self) -> dict:
        binding = beads.ProjectBeads(self.repo, self.repo, self.DATABASE_ID, self.continuation_projection)
        with patch.object(beads, "bind_project_beads", return_value=binding):
            code, output, errors = self.invoke(["continue", "--epic", "proj-epic", "--format", "json"])
        self.assertEqual(code, 0, errors)
        return json.loads(output)

    def test_stock_continuation_unblocks_and_labels_the_evaluator_closed_dependency(self) -> None:
        self.write_json(self.policy_path, self.policy)
        before = self.continuation()
        self.assertIsNone(before["recommended_next_issue"])
        self.assertIn("proj-following", {issue["id"] for issue in before["blocked_issues"]})
        code, _output, errors = self.evaluate()
        self.assertEqual(code, 0, errors)
        after = self.continuation()
        self.assertEqual(after["recommended_next_issue"]["id"], "proj-following")
        self.assertIn("AI evaluator acceptance", after["status_summary"]["completed_and_verified"])

    def test_telemetry_preserves_only_evaluator_fields_for_the_matching_event_type(self) -> None:
        accepted = (
            "evaluator_delivery_event", "evaluator_decision_sha256", "evaluator_model", "evaluator_family",
            "evaluator_reviewed_at", "evaluator_review_note", "evaluator_delivering_family",
            "evaluator_delivering_family_source",
        )
        closed = ("evaluator_acceptance_event", "evaluator_decision_sha256")
        all_fields = {field: field for field in (*accepted, *closed, "delivery_wrapper_family")}
        for kind, fields in (
            ("evaluator_delivery_accepted", accepted),
            ("evaluator_delivery_closed", closed),
            ("registered_tool_library_accepted", ("evaluator_acceptance_event",)),
            ("registered_tool_build_ready", ()),
            ("manual_delivery_recorded", ("delivery_wrapper_family",)),
            ("manual_delivery_accepted", ()),
            ("manual_delivery_closed", ()),
        ):
            with self.subTest(kind=kind):
                projected = telemetry.sanitize_audit_event({"event_type": kind, **all_fields})
                self.assertEqual(
                    {key: projected[key] for key in all_fields if key in projected},
                    {key: all_fields[key] for key in fields},
                )


class DeliveryWrapperEvidenceTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "pidfd_open"), "Python pidfd support required")
    def test_only_the_bound_live_wrapper_executable_supplies_family_evidence(self) -> None:
        proc = process_fixtures.FakeKernel()
        pid = process_fixtures.PID
        session = f"boot-1/{proc.namespace}/{pid}/100"
        original_readlink = proc.readlink

        def readlink(relative: str) -> str:
            return str(os.getpid()) if relative == "self" else original_readlink(relative)

        with patch.object(evaluator_delivery, "ProcAdapter", return_value=proc), patch.object(proc, "readlink", readlink):
            for executable, family in (("/usr/bin/codex", "openai"), ("/usr/bin/claude", "anthropic"),
                                       ("/usr/bin/bash", None)):
                with self.subTest(executable=executable):
                    proc.procs[pid].exe = executable
                    self.assertEqual(evaluator_delivery.observe_delivery_family(session), family)
            proc.replace(pid)
            self.assertIsNone(evaluator_delivery.observe_delivery_family(session))
        self.assertFalse(proc.handles)
