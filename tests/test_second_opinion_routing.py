"""Second-opinion planning with installed policy and offline executors."""

import unittest

from cwo_core.model_identities import resolve_model
from cwo_core.routing import classify_work


class SecondOpinionRoutingTests(unittest.TestCase):
    def panel(self, task, **options):
        return classify_work(task, **options)["critic_route"]["second_opinion_panel"]

    def test_implicit_second_opinion_selects_an_outside_family_and_astra(self):
        panel = self.panel("Get a second opinion on this decision.")
        self.assertEqual(panel["consequence"], "ordinary")
        self.assertEqual(panel["independent_family_count"], 1)
        self.assertFalse(panel["second_pass_required"])
        members = {row["executor"]: row for row in panel["members"]}
        self.assertEqual(members["codex_astra_architecture_critic"]["model"], resolve_model("astra"))
        self.assertFalse(members["codex_astra_architecture_critic"]["independent"])
        self.assertTrue(members["claude_architecture_critic"]["approval_required"])

    def test_consequential_change_uses_both_outside_families(self):
        for task, expected in (
            ("Change approval handling.", {"anthropic", "google"}),
            ("Escalate this change to approval handling.", {"anthropic", "google", "openai"}),
        ):
            with self.subTest(task=task):
                panel = self.panel(task)
                self.assertEqual(panel["consequence"], "consequential")
                self.assertEqual({row["provider_family"] for row in panel["members"]}, expected)
                self.assertEqual(panel["independent_family_count"], 2)

    def test_explicit_pro_adds_consequential_depth_without_adding_independence(self):
        panel = self.panel("Ask ChatGPT 6 Pro to review our approval handling.")
        members = {row["executor"]: row for row in panel["members"]}
        pro = members["chatgpt_pro_browser_master_reviewer"]
        self.assertTrue(pro["approval_required"])
        self.assertFalse(pro["independent"])
        self.assertNotIn("codex_astra_architecture_critic", members)
        self.assertEqual(panel["independent_family_count"], 2)

    def test_release_panel_counts_openai_once_and_requires_a_named_second_pass(self):
        route = classify_work("Get a second opinion on a disputed high-severity finding.",
                              external_ok=True, share_boundary="redacted-packet")
        panel = route["critic_route"]["second_opinion_panel"]
        self.assertEqual(panel["consequence"], "release-blocking")
        self.assertTrue(panel["second_pass_required"])
        self.assertEqual(panel["second_pass_job"], "settle-disputed-finding")
        self.assertTrue(panel["second_pass_approval_required"])
        self.assertTrue(panel["complete"])
        self.assertEqual(panel["independent_family_count"], 2)
        self.assertEqual(len(panel["members"]), 4)
        approvals = {member["provider_family"] for member in panel["members"] if member["approval_required"]}
        self.assertEqual(approvals, {"anthropic", "google", "openai"})
        self.assertFalse(panel["dispatch_authorized"])
        self.assertFalse(route["operative_route"]["dispatch_authorized"])

    def test_provider_exclusion_leaves_an_ordinary_alternative(self):
        panel = self.panel("Get a second opinion without Claude.")
        self.assertEqual(panel["independent_family_count"], 1)
        self.assertEqual({row["provider_family"] for row in panel["members"]}, {"google", "openai"})

    def test_excluded_release_reviewer_leaves_panel_incomplete(self):
        panel = self.panel("Review a release blocker without ChatGPT 6 Pro.")
        self.assertEqual(panel["independent_family_count"], 2)
        self.assertFalse(panel["complete"])
        self.assertEqual(panel["second_pass_job"], "audit-synthesis-for-lost-objections")

    def test_routine_tool_work_requires_no_panel(self):
        route = classify_work("Parse the command output.")
        self.assertNotIn("second_opinion_panel", route["critic_route"])
