from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.coach import coach_orchestration_prompt  # noqa: E402
from cwo_core.model_identities import resolve_model  # noqa: E402
from cwo_core.work_sizing import DIMENSIONS  # noqa: E402
from tests.test_prompt_coach import validate_schema_instance  # noqa: E402


TASK = "Fix the row total rounding in app.py and run the unit tests."


def sizing_source(text: str = TASK, path: str = "app.py") -> dict:
    quantiles = {
        "tool_calls_p50": 4, "tool_calls_p90": 10,
        "runtime_seconds_p50": 60, "runtime_seconds_p90": 180,
    }
    return {
        "estimate_type": "cwo-native-work-estimate",
        "version": 1,
        "estimate_contract_version": 2,
        "work_kind": "code",
        "work_unit_id": "rounding",
        "bead_id": "test-rounding",
        "requested_model": resolve_model("sol"),
        "primary_outcome": text,
        "expected_artifacts": [path],
        "expert_profiles": [],
        "frozen_decisions": [],
        "unresolved_decisions": [],
        "subsystems": ["row-totals"],
        "write_paths": [path],
        "context_manifest": [],
        "acceptance_checks": ["Run the row total regression tests."],
        "estimates": {**quantiles, "context_tokens_p90": 1800},
        "scores": dict.fromkeys(DIMENSIONS, 0),
        "semantic_estimate": {
            "estimated_diff_p50": 12, "estimated_diff_p90": 40,
            "behavioral_changes": 1, "state_machine_changes": 0, "schema_changes": 0,
            "self_hosting_risk": 0, "live_control_risk": 0, "contract_surfaces": 0,
            "cli_surfaces": 0, "policy_surfaces": 0, "telemetry_surfaces": 0,
            "expected_regressions": 1, "test_construction_complexity": 1,
            "command_complexity": 0, "nested_quote_layers": 0, "expected_context_reads": 3,
            "expected_mutations": 1, "read_to_mutation_ratio": 3,
        },
        "pm_estimate": dict(quantiles),
        "domain_expert_estimate": dict(quantiles),
    }


class DirectLeadPlanningTests(unittest.TestCase):
    def test_work_fits_the_lead_without_waiving_review_or_changing_worker_authority(self) -> None:
        text = TASK + " An independent reviewer must verify the finished candidate."
        usual = coach_orchestration_prompt(text, file_paths=["app.py"])
        result = coach_orchestration_prompt(text, file_paths=["app.py"], lead_work_estimate=sizing_source(text))
        plan = result["implementation_plan"]
        self.assertEqual(plan["mode"], "direct-lead")
        self.assertEqual(plan["write_paths"], ["app.py"])
        self.assertIn("single", plan["reason"])
        self.assertRegex(plan["work_estimate_sha256"], r"^[0-9a-f]{64}$")
        prompt = result["paste_ready_prompt"]
        self.assertIn("Create or update one Beads task", prompt)
        self.assertIn("Implement the scoped change in this session", prompt)
        self.assertIn("independent reviewer", prompt)
        self.assertIn("pending-acceptance", prompt)
        self.assertIn("accept-delivery", prompt)
        self.assertIn(plan["reason"], prompt)
        self.assertFalse(result["execution_availability"]["dispatch_authorized"])
        self.assertEqual(result["operative_route"]["stop_reason"], usual["operative_route"]["stop_reason"])
        self.assertEqual(result["route"]["hard_stops"], usual["route"]["hard_stops"])
        self.assertEqual(result["peer_review_route"], usual["peer_review_route"])
        self.assertNotIn("workerbee_parallelism", {row["id"] for row in result["interactive_questions"]})
        self.assertNotIn("beads_context_depth", {row["id"] for row in result["interactive_questions"]})
        schema = json.loads((ROOT / "schemas" / "prompt-coach-result.schema.json").read_text())
        validate_schema_instance(result, schema)

    def test_scope_sizing_and_isolation_problems_keep_the_ordinary_plan(self) -> None:
        for source, paths in (
            (sizing_source(), ["another.py"]),
            (sizing_source(), ["app.py", "another.py"]),
            (sizing_source(path="policy/routing-policy.yaml"), ["policy/routing-policy.yaml"]),
            (sizing_source("Different requirement"), ["app.py"]),
            ({**sizing_source(), "unresolved_decisions": ["Unknown result contract"]}, ["app.py"]),
            ({**sizing_source(), "estimates": {**sizing_source()["estimates"], "runtime_seconds_p90": 481}}, ["app.py"]),
            ({**sizing_source(), "estimate_contract_version": True}, ["app.py"]),
        ):
            with self.subTest(source=source, paths=paths):
                result = coach_orchestration_prompt(TASK, file_paths=paths, lead_work_estimate=source)
                self.assertEqual(result["implementation_plan"]["mode"], "standard")
                self.assertNotIn("Implement the scoped change in this session", result["paste_ready_prompt"])

    def test_policy_and_explicit_worker_requests_keep_the_ordinary_plan(self) -> None:
        for text, options in (
            (TASK + " Also inspect sign in.", {}),
            (TASK + " Inspect signing.", {"text_segments": [TASK + " Inspect sign ", "in", "g."]}),
            (TASK + " Use two workers to implement the changes.", {}),
            (TASK + " Run the implementation in an isolated worktree.", {}),
            (TASK + " Ask ChatGPT Pro to review the final master plan.", {}),
            (TASK, {"allow_disclosure_escalation": True}),
            (TASK, {"scaffold_size": "tight"}),
        ):
            with self.subTest(text=text, options=options):
                usual = coach_orchestration_prompt(text, file_paths=["app.py"], **options)
                result = coach_orchestration_prompt(
                    text, file_paths=["app.py"], lead_work_estimate=sizing_source(text), **options,
                )
                self.assertEqual(result["implementation_plan"]["mode"], "standard")
                self.assertEqual(result["paste_ready_prompt"], usual["paste_ready_prompt"])
                self.assertEqual(result["route"]["hard_stops"], usual["route"]["hard_stops"])

    def test_cwo_coach_reads_the_exact_file_task_and_emits_an_actionable_plan(self) -> None:
        with TemporaryDirectory() as directory:
            task = Path(directory) / "TASK.md"
            task.write_text(TASK + "\n", encoding="utf-8")
            estimate = Path(directory) / "lead-size.json"
            estimate.write_text(json.dumps(sizing_source(task.read_text(encoding="utf-8"))), encoding="utf-8")
            output = subprocess.check_output([
                sys.executable, str(ROOT / "scripts" / "cwo.py"), "coach", "--json", "--file", str(task),
                "--file-path", "app.py", "--lead-work-estimate", str(estimate),
            ], text=True)
        result = json.loads(output)
        self.assertEqual(result["implementation_plan"]["mode"], "direct-lead")
        self.assertIn("Record the requirement baseline before editing", result["paste_ready_prompt"])


if __name__ == "__main__":
    unittest.main()
