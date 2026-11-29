import unittest

from cwo_core import beads_ready_set, native_tool_isolation as tools
from tests.test_beads_ready_set import ready_item


class ContainedPoolPolicyTests(unittest.TestCase):
    def test_readiness_recognizes_the_exact_writer_pair_without_granting_authority(self):
        policy = tools.contained_pool_tool_policy()
        surface = tools.contained_pool_tool_surface()
        for candidate_policy, candidate_surface, expected in (
            (policy, surface, set()),
            ({**policy, "permitted_tools": [tools.CONTAINED_POOL_WRITER, "exec_command"]},
             surface, {"invalid-tool-policy", "invalid-tool-surface"}),
            (policy, {**surface, "source": "changed"}, {"invalid-tool-policy", "invalid-tool-surface"}),
        ):
            with self.subTest(policy=candidate_policy, surface=candidate_surface):
                item = ready_item("writer", write_paths=["src/result.txt"], metadata_overrides={
                    "tool_policy": candidate_policy, "tool_surface": candidate_surface,
                    "required_tools": candidate_policy["permitted_tools"],
                    "tool_surface_id": candidate_surface["surface_sha256"],
                })
                result = beads_ready_set.build_ready_set_evidence([item], epic_id="epic", requested_workers=1)
                reasons = {row["code"] for row in result["excluded_ready_issues"][0]["reasons"]}
                self.assertEqual(reasons & {"invalid-tool-policy", "invalid-tool-surface"}, expected)
                self.assertIn("capability-receipt-not-applicable", reasons)
                self.assertFalse(result["dispatch_authorized"])

    def test_rendered_contained_policy_grants_no_ordinary_validation_authority(self):
        policy = tools.contained_pool_tool_policy()
        surface = tools.contained_pool_tool_surface()
        self.assertEqual(policy["permitted_tools"], ["cwo_finite.write_selected_fixture"])
        self.assertFalse(surface["server_allowlist_supported"])
        self.assertIsNone(surface["effective_allowlist"])
        self.assertIsNone(surface["allowlist_parameter"])
        self.assertRegex(";".join(tools.validate_tool_policy(policy)), "unproven-permitted-tool-expansion")
        self.assertRegex(";".join(tools.validate_tool_surface_snapshot(surface, policy)), "unproven-permitted-tool-expansion")
