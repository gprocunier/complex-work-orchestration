"""Follow the installed ordinary pool and hand acceptance flow on a disposable project."""

from contextlib import ExitStack, chdir, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from tests.ordinary_pool_test_helpers import _pool_test_directory
from tests.test_ordinary_pool_hosted_e2e import _HostedPoolFixture, _LAUNCHER

import candidate_identity as candidate_cli
import cwo
import registered_host_tool
from cwo_core import beads, manual_delivery
from cwo_core.native_pool_admission import BeadsClaimAdapter, NativePoolAdmissionError
from cwo_core.supervision.registered_findings_commands import MAX_TOOL_BYTES


_LEAD = "fixture-lead-process"
_REVIEWER = "fixture-independent-reviewer-process"
_NEW_OUTPUT = "def format_result(value):\n    return f'Result: {value}'\n"


class _ApplicationCreateFixture(_HostedPoolFixture):
    source = _NEW_OUTPUT

    def _assignments(self, size, model):
        args, items = super()._assignments(size, model)
        for row, item in zip(args["assignments"], items):
            if "output_text" in row:
                row.pop("output_text")
                path = Path(row["output_path"]).with_suffix(".py").as_posix()
                row.update(new_output=True, output_path=path)
                item["raw"]["metadata"]["cwo_ready_set_admission"]["declared_write_paths"] = [path]
        return args, items

    def _inert_appserver(self):
        path = super()._inert_appserver()
        program = path.read_text()
        anchor = '        else:\n            assert not boundary\n'
        assert program.count(anchor) == 1
        path.write_text(program.replace(anchor, f'{anchor}            arguments["content"] = {self.source!r}\n'))
        return path


def _command(project, command, *args):
    output, errors = StringIO(), StringIO()
    with (chdir(project), patch.object(sys, "argv", sys.argv[:]), redirect_stdout(output), redirect_stderr(errors)):
        try:
            code = command(list(args))
        except SystemExit as exit:
            code = exit.code
    return code, output.getvalue(), errors.getvalue()


@unittest.skipUnless(_LAUNCHER.is_file(), "Bubblewrap is required for the registered hosted pool witness")
class OrdinaryPoolDeliveryTests(unittest.TestCase):
    def _beads_for_delivery(self, fixture, command, *args, **kwargs):
        prefix = ["bd", "--db", str(fixture.database.database)]
        if len(command) < 4 or list(command[:3]) != prefix or command[3] not in {"comment", "dep", "close"}:
            return fixture.database.run(command, *args, **kwargs)
        self.assertEqual(Path(kwargs["cwd"]), fixture.project)
        operation, *arguments = command[3:]
        issues = fixture.database.commands.issues
        if operation == "comment":
            separator, bead, comment = arguments
            self.assertEqual(separator, "--")
            issues[bead]["comments"].append({"text": comment})
        elif operation == "close":
            reason_flag, reason, separator, bead = arguments
            self.assertEqual((reason_flag, separator), ("--reason", "--"))
            self.assertEqual(issues[bead]["status"], "in_progress")
            if issues[bead].get("assignee"):
                return subprocess.CompletedProcess(command, 1, "", "Beads requires the current assignee to close")
            issues[bead].update(status="closed", close_reason=reason)
        else:
            verb, format_flag, type_flag, kind, direction_flag, direction, separator, bead = arguments
            self.assertIn(bead, issues)
            self.assertIn((kind, direction), {("blocks", "down"), ("parent-child", "up")})
            self.assertEqual((verb, format_flag, type_flag, direction_flag, separator),
                             ("list", "--json", "--type", "--direction", "--"))
        return subprocess.CompletedProcess(command, 0, "[]" if operation == "dep" else "", "")

    def _integrate(self, fixture, child, validation, expected):
        host = validation["worker_observations"][child["worker_id"]]["host"]
        self.assertEqual(host["worktree"], child["worktree"])
        self.assertTrue(host["cleanup_confirmed"])
        receipt, = [row["observation"] for row in host["observations"] if row["stage"] == "writer-output"]
        relative = child["write_path"]
        target = fixture.project / relative
        output = (Path(child["worktree"]) / relative).read_bytes()
        self.assertEqual(receipt["path"], relative)
        self.assertEqual(receipt["content_sha256"], sha256(output).hexdigest())
        if child.get("new_output"):
            self.assertFalse(target.exists())
            self.assertNotIn("patch_preimage_sha256", receipt)
            self.assertNotIn("diff_sha256", receipt)
            self.assertRegex(receipt["request_sha256"], "^[0-9a-f]{64}$")
        else:
            self.assertEqual(receipt["patch_preimage_sha256"], sha256(target.read_bytes()).hexdigest())
        self.assertEqual(output, expected)
        target.write_bytes(output)
        return target

    def _deliver(self, fixture, child, base, baseline_path):
        bead_id = child["bead_id"]
        candidate = fixture.root / f"{bead_id}-candidate.json"
        code, raw, errors = _command(fixture.project, candidate_cli.main, "record", "--baseline", str(baseline_path),
                                     "--base-commit", base, "--scope", child["write_path"], "--output", str(candidate), "--json")
        self.assertEqual(code, 0, (raw, errors))
        record = json.loads(raw)
        database, run = manual_delivery.project_beads(fixture.project)
        self.assertEqual(database, fixture.scope["database"]["sha256"])
        run(["comment", "--", bead_id, record["reference_line"]])
        inputs = ["--bead", bead_id, "--baseline", str(baseline_path), "--candidate", str(candidate)]
        with patch.object(manual_delivery, "delivery_session", return_value=_LEAD):
            code, raw, errors = _command(fixture.project, cwo.main, "close-bead", *inputs,
                                         "--disposition", "pending-acceptance", "--why", "Review the integrated worker changes.")
        self.assertIn(code, (0, None), (raw, errors))
        self.assertEqual(fixture.database.commands.issues[bead_id]["status"], "in_progress")
        return record, ["accept-delivery", *inputs, "--reviewed-candidate", record["digest"],
                        "--note", "Verified the approved replacement and its requirement baseline.", "--json"]

    def _accept(self, fixture, arguments, process):
        with patch.object(manual_delivery, "reviewer_session", return_value=("uid:1000", (process,))):
            return _command(fixture.project, cwo.main, *arguments)

    def _assert_review_and_close(self, fixture, child, record, arguments, path, expected):
        bead_id = child["bead_id"]
        self.assertEqual(path.read_bytes(), expected)
        before = fixture.store.audit_events()
        code, _, errors = self._accept(fixture, arguments, _LEAD)
        self.assertEqual(code, 1)
        self.assertIn("delivering session", errors)
        try:
            path.write_bytes(b"A different candidate after review.\n")
            code, _, errors = self._accept(fixture, arguments, _REVIEWER)
            self.assertEqual(code, 1)
            self.assertIn("candidate or baseline refused", errors)
            self.assertEqual(fixture.store.audit_events(), before)
            self.assertEqual(fixture.database.commands.issues[bead_id]["status"], "in_progress")
        finally:
            path.write_bytes(expected)
        code, raw, errors = self._accept(fixture, arguments, _REVIEWER)
        self.assertEqual(code, 0, errors)
        result = json.loads(raw)
        self.assertTrue(result["closed"])
        self.assertEqual(result["candidate_sha256"], record["digest"])
        self.assertEqual(result["baseline_sha256"], child["baseline_sha256"])
        self.assertEqual(fixture.database.commands.issues[bead_id]["status"], "closed")
        audit = [event for event in fixture.store.audit_events() if event.get("bead_id") == bead_id]
        delivery, confirmation, acceptance, intent, closure = audit
        self.assertEqual([event["event_type"] for event in audit],
                         [manual_delivery.RECORDED, manual_delivery.COMMENT_CONFIRMED, manual_delivery.ACCEPTED,
                          manual_delivery.CLOSE_INTENT, manual_delivery.CLOSED])
        self.assertEqual(confirmation["manual_delivery_event"], delivery["event_hash"])
        self.assertEqual(acceptance["manual_review_session"], _REVIEWER)
        self.assertEqual(acceptance["manual_delivery_event"], delivery["event_hash"])
        self.assertEqual(intent["delivery_acceptance_event"], acceptance["event_hash"])
        self.assertEqual(closure["manual_acceptance_event"], result["acceptance_event"])
        self.assertEqual(closure["previous_event_hash"], intent["event_hash"])
        self.assertEqual(closure["event_hash"], result["closure_event"])

    def test_signed_terra_patches_reach_exact_independent_hand_acceptance(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1, 2), sparse_admission=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=fixture.project, text=True).strip()
            code, raw, _, failure = fixture.submit_with_callback_timings()
            self.assertEqual(code, 0, failure)
            report = json.loads(raw)
            self.assertTrue(report["accepted"], failure)
            self.assertCountEqual(report["manual_review_handoff"]["released"],
                                  [child["bead_id"] for child in fixture.scope["children"]], failure)
            self.assertEqual(report["request_pool_id"], fixture.request["pool_id"], failure)
            self.assertEqual(report["worker_selection"], {"model": "gpt-6.1-terra", "effort": "medium",
                                                          "service_tier": "default"}, failure)
            self.assertEqual(report["validation"]["qualification_settlement"]["outcome"], "verified", failure)
            self.assertFalse(fixture.store.audit_file.exists())
            delivered = []
            for slot, child in enumerate(fixture.scope["children"], 1):
                expected = fixture.patches[slot][2]
                path = self._integrate(fixture, child, report["validation"], expected)
                delivered.append((slot, child, path, expected))

            def delivery_bd(command, *args, **kwargs):
                return self._beads_for_delivery(fixture, command, *args, **kwargs)

            with patch.object(beads.subprocess, "run", delivery_bd):
                for slot, child, path, expected in delivered:
                    with self.subTest(bead=child["bead_id"]):
                        baseline_path = fixture.project / fixture.args["assignments"][slot - 1]["baseline"]
                        record, arguments = self._deliver(fixture, child, base, baseline_path)
                        self._assert_review_and_close(fixture, child, record, arguments, path, expected)

    def test_signed_terra_create_and_edit_reach_independent_acceptance(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _ApplicationCreateFixture(scratch, 2, stack, patch_slots=(1,), sparse_admission=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=fixture.project, text=True).strip()
            edit, fresh = fixture.scope["children"]
            self.assertTrue(fresh["new_output"])
            self.assertEqual(fresh["output_mode"], "whole-file")
            self.assertIn(f"(1 to {MAX_TOOL_BYTES:,} bytes)", fresh["prompt"])
            self.assertFalse({"tool_handoff", "tool_run", "patch_preimage_sha256"} & fresh.keys())
            self.assertFalse((Path(edit["worktree"]) / fresh["write_path"]).exists())
            self.assertFalse((Path(fresh["worktree"]) / fresh["write_path"]).exists())
            with self.assertRaisesRegex(ValueError, "Approve the original build and run together"):
                registered_host_tool.execute_pair(fixture.project, fixture.scope["pool_id"])

            code, raw, _, failure = fixture.submit_with_callback_timings()
            self.assertEqual(code, 0, failure)
            report = json.loads(raw)
            self.assertTrue(report["accepted"], failure)
            self.assertCountEqual(report["manual_review_handoff"]["released"], [edit["bead_id"], fresh["bead_id"]])
            self.assertNotIn("tool_build_sha256", report["manual_review_handoff"])
            expected = _NEW_OUTPUT.encode()
            path = self._integrate(fixture, fresh, report["validation"], expected)

            def delivery_bd(command, *args, **kwargs):
                return self._beads_for_delivery(fixture, command, *args, **kwargs)

            with patch.object(beads.subprocess, "run", delivery_bd):
                baseline_path = fixture.project / fixture.args["assignments"][1]["baseline"]
                record, arguments = self._deliver(fixture, fresh, base, baseline_path)
                self._assert_review_and_close(fixture, fresh, record, arguments, path, expected)

    def test_signed_single_worker_create_refuses_a_competing_file_before_claims(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _ApplicationCreateFixture(scratch, 1, stack, model="gpt-6.1-terra", sparse_admission=True)
            child, = fixture.scope["children"]
            target = Path(child["worktree"]) / child["write_path"]
            target.write_text("Existing competing contents.\n")
            status, _, errors = fixture.submit()
            self.assertEqual(status, 2)
            self.assertIn("already present", errors)
            self.assertEqual(target.read_text(), "Existing competing contents.\n")
            self.assertEqual(fixture.database.commands.claim_order, [])

    def test_ordinary_python_creation_keeps_the_ordinary_output_screen(self):
        source = "# café\nif ready and selected is None and not release_pin:\n    selected = values[1]\n"
        with _pool_test_directory() as scratch, ExitStack() as stack:
            stack.enter_context(patch.object(_ApplicationCreateFixture, "source", source))
            fixture = _ApplicationCreateFixture(scratch, 1, stack, model="gpt-6.1-terra", sparse_admission=True)
            child, = fixture.scope["children"]
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ""), raw)
            report = json.loads(raw)
            self.assertFalse(report["accepted"])
            observations = report["validation"]["worker_observations"][child["worker_id"]]["host"]["observations"]
            stages = {row["stage"]: row["observation"] for row in observations}
            self.assertEqual(stages["transport-failed"]["reason"], "output-screening")
            self.assertNotIn("writer-output", stages)
            self.assertFalse((Path(child["worktree"]) / child["write_path"]).exists())

    def test_partial_handoff_preserves_output_and_reports_unconfirmed_bead(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 3, stack)
            attempted = []
            release = BeadsClaimAdapter.release_owned_for_review

            def fail_second(adapter, bead_id, **kwargs):
                attempted.append(bead_id)
                if len(attempted) == 2:
                    raise NativePoolAdmissionError("fixture handoff timed out")
                release(adapter, bead_id, **kwargs)

            with patch.object(BeadsClaimAdapter, "release_owned_for_review", fail_second):
                code, raw, _, failure = fixture.submit_with_callback_timings()
            self.assertEqual(code, 2, failure)
            self.assertEqual(len(attempted), 2, failure)
            released, unconfirmed = attempted
            report = json.loads(raw)
            self.assertEqual(report["state"], "ACCEPTED", failure)
            self.assertFalse(report["accepted"], failure)
            self.assertEqual(report["validation"]["qualification_settlement"]["outcome"], "verified", failure)
            self.assertEqual(report["manual_review_handoff"], {"released": [released], "unconfirmed": unconfirmed,
                                                              "error": "fixture handoff timed out"}, failure)
