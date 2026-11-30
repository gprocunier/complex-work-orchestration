from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.findings_follow_up import (
    render_findings_follow_up_task,
    plan_findings_follow_up,
    validate_follow_up_approval,
)


class FindingsFollowUpPlanningTests(unittest.TestCase):
    gaps = [
        {"kind": "unbacked", "finding_number": 2, "item": "The older client uses a separate default."},
        {"kind": "missing", "item": "Check the configured timeout."},
    ]

    def proposal(self, *, gaps=None, prior=None, reason=None, material_false_claims=None):
        pool, bead, digest = ("initial", "inventory.1", "a" * 64) if prior is None else (
            "follow-up", "inventory.2", "b" * 64,
        )
        return plan_findings_follow_up(
            {"gaps": self.gaps if gaps is None else gaps, "material_false_claims": material_false_claims or []},
            pool_id=pool, bead_id=bead, review_sha256=digest, prior_follow_up=prior, second_reason=reason,
        )

    def test_narrow_proposal_contains_exact_gaps_and_original_review(self):
        result = self.proposal()
        approval = result["findings_follow_up"]
        self.assertEqual(approval["items"], self.gaps)
        self.assertEqual(approval["original_review_sha256"], "a" * 64)
        self.assertEqual(approval["source_review_sha256"], "a" * 64)
        self.assertEqual(approval["attempt"], 1)
        self.assertEqual(result["tool_plan"]["decision"], "single")
        assignment, = result["tool_plan"]["assignments"]
        self.assertEqual(assignment["output_mode"], "findings-report")
        scope = render_findings_follow_up_task(result["task"], approval)
        self.assertIn(self.gaps[0]["item"], scope)
        self.assertIn(self.gaps[1]["item"], scope)
        self.assertIn("Verify whether each unbacked claim is true", scope)

    def test_second_needs_a_recorded_reason_and_only_covers_remaining_gaps(self):
        first = self.proposal()["findings_follow_up"]
        self.assertIsNone(self.proposal(prior=first))
        second = self.proposal(gaps=self.gaps[1:], prior=first, reason="The fixture is now available.")["findings_follow_up"]
        self.assertEqual(second["attempt"], 2)
        self.assertEqual(second["items"], self.gaps[1:])
        self.assertEqual(second["original_review_sha256"], "a" * 64)
        self.assertEqual(second["source_review_sha256"], "b" * 64)
        self.assertEqual(second["second_reason"], "The fixture is now available.")
        self.assertIsNone(self.proposal(prior=second, reason="Try once more."))

    def test_completeness_gap_proposes_a_build_and_run(self):
        gaps = [*self.gaps, {"kind": "completeness", "item": "List every version with this setting."}]
        result = self.proposal(gaps=gaps)
        build, run = result["tool_plan"]["assignments"]
        self.assertEqual((build["lane"], build["output_mode"]), ("tool-build", "whole-file"))
        self.assertEqual(run["depends_on_lanes"], ["tool-build"])
        self.assertTrue(result["tool_plan"]["handoff_required"])
        self.assertEqual(result["findings_follow_up"]["items"], gaps)

    def test_refused_and_gap_free_reports_do_not_propose_work(self):
        self.assertIsNone(self.proposal(material_false_claims=[1]))
        self.assertIsNone(self.proposal(gaps=[]))

    def test_approval_rederives_exact_items_and_task_from_the_protected_review(self):
        result = self.proposal()
        binding = result["findings_follow_up"]
        review = Mock(return_value={"follow_up": result, "pending_event": "c" * 64, "acceptance_event": "d" * 64})
        witness = validate_follow_up_approval(ROOT, binding, bead_id="inventory.2", task=result["task"],
                                              output_mode="findings-report", read_review=review)
        review.assert_called_once_with(ROOT, "initial", "inventory.1", follow_up_reason=None)
        self.assertEqual(witness["pending_event"], "c" * 64)
        self.assertEqual(witness["decision_event"], "d" * 64)
        with self.assertRaisesRegex(ValueError, "exact"):
            validate_follow_up_approval(ROOT, {**binding, "items": self.gaps[:1]}, bead_id="inventory.2",
                                        task=result["task"], output_mode="findings-report", read_review=review)
        with self.assertRaisesRegex(ValueError, "exact"):
            validate_follow_up_approval(ROOT, binding, bead_id="inventory.2", task="Investigate everything.",
                                        output_mode="findings-report", read_review=review)
