from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.routing import classify_work
from cwo_core import accepted_tool_library, host_records
from cwo_core.errors import CWOValidationError
from cwo_core.work_sizing import size_tool_procedure
from scaffold_workgraph import beads_graph_plan, markdown_workgraph_plan, planned_graph


TASK = "Count the entries in the saved inventory."
HANDOFF = {"purpose": "inventory count", "path": "tools/count_inventory.py",
           "self_check": {"argv": ["--self-check"], "stdout": "2\n"},
           "argv": ["inventory.txt"], "result": "findings", "command_count_cap": 2}


class ToolProcedurePlanningTests(unittest.TestCase):
    def test_missing_beads_is_harmless_only_before_a_tool_store_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / 'project'
            project.mkdir()
            state = root / 'state'
            store = host_records.HostRecordStore.for_tests(state)
            with host_records.using_test_store(store), patch.object(accepted_tool_library.beads, 'bind_project_beads',
                    side_effect=SystemExit('bd was not found; install Beads or use --dry-run')) as bind:
                self.assertIsNone(accepted_tool_library.lookup_tool(project, HANDOFF['purpose']))
                bind.assert_not_called()
                state.mkdir()
                records = state / 'accepted-tools'
                records.mkdir()
                with self.assertRaisesRegex(SystemExit, 'bd was not found'):
                    accepted_tool_library.lookup_tool(project, HANDOFF['purpose'])
                records.rmdir()
                records.symlink_to(root / 'missing')
                with self.assertRaisesRegex(ValueError, 'protected tool store changed'):
                    accepted_tool_library.lookup_tool(project, HANDOFF['purpose'])

    def plan(self, **procedure):
        return classify_work(TASK, tool_procedure=procedure)

    def test_known_procedure_projects_a_pair_and_real_dependency(self):
        route = self.plan(known=True, dependent_steps=3, handoff=HANDOFF)
        plan = route["tool_plan"]
        self.assertEqual(plan["decision"], "build")
        build, run = plan["assignments"]
        self.assertEqual((build["output_mode"], build["worker_model_role"], build["worker_reasoning_effort"]),
                         ("whole-file", "terra", "medium"))
        self.assertEqual((run["output_mode"], run["worker_model_role"], run["worker_reasoning_effort"]),
                         ("findings-report", "luna", "high"))
        self.assertFalse(route["operative_route"]["dispatch_authorized"])
        graph = planned_graph(TASK, route, "tight")
        lanes = {row.get("lane"): row for row in graph}
        self.assertNotIn("implementation", lanes)
        self.assertNotIn("docs", lanes)
        self.assertIn("architect", lanes["tool-build"]["depends_on_lanes"])
        self.assertEqual(lanes["tool-run"]["depends_on_lanes"], ["tool-build"])
        self.assertIn("tool-run", lanes["validation"]["depends_on_lanes"])
        exported = beads_graph_plan(graph)
        self.assertIn({"from_key": "tool-run", "to_key": "tool-build", "type": "blocks"}, exported["edges"])
        self.assertIn(HANDOFF["path"], markdown_workgraph_plan(TASK, graph))

    def test_single_command_and_unknown_procedure_each_plan_one_luna_assignment(self):
        for known, steps, decision in ((True, 1, "single"), (False, 5, "explore")):
            with self.subTest(decision=decision):
                plan = self.plan(known=known, dependent_steps=steps)["tool_plan"]
                self.assertEqual(plan["decision"], decision)
                assignment, = plan["assignments"]
                self.assertEqual((assignment["worker_model_role"], assignment["output_mode"]), ("luna", "findings-report"))
        self.assertEqual(self.plan(known=True, dependent_steps=5, handoff=HANDOFF)["tool_plan"]["decision"], "build")

    def test_override_stays_direct_and_records_reason(self):
        reason = "Inputs will change tomorrow."
        route = self.plan(known=True, dependent_steps=3, handoff={**HANDOFF, "override_reason": reason})
        plan = route["tool_plan"]
        self.assertEqual(plan["decision"], "override")
        self.assertEqual(plan["handoff"]["override_reason"], reason)
        assignment, = plan["assignments"]
        self.assertEqual(assignment["lane"], "tool-direct")
        self.assertIn(reason, markdown_workgraph_plan(TASK, planned_graph(TASK, route, "tight")))

    def test_reuse_binds_exact_digest_and_host_mode_has_no_model(self):
        record = {**HANDOFF, "script_sha256": "a" * 64, "build_assignment": "inventory.1"}
        with patch("cwo_core.accepted_tool_library.lookup_tool", return_value=record) as lookup:
            route = classify_work(TASK, tool_project=ROOT, tool_procedure={
                "known": True, "dependent_steps": 3, "handoff": {**HANDOFF, "result": "host"},
            })
        lookup.assert_called_once_with(ROOT, HANDOFF["purpose"])
        plan = route["tool_plan"]
        self.assertEqual(plan["decision"], "reuse")
        self.assertEqual(plan["script_sha256"], record["script_sha256"])
        self.assertEqual(plan["build_assignment"], record["build_assignment"])
        assignment, = plan["assignments"]
        self.assertEqual(assignment["output_mode"], "stdout")
        self.assertNotIn("worker_model_role", assignment)

    def test_repeated_parsing_and_inputs_trigger_the_same_split(self):
        for fact in ("repeated_parsing", "repeated_inputs"):
            self.assertEqual(self.plan(known=True, dependent_steps=2, handoff=HANDOFF, **{fact: True})
                             ["tool_plan"]["decision"], "build")

    def test_completeness_forces_the_tool_route_even_for_one_step(self):
        route = self.plan(known=True, dependent_steps=1, completeness_required=True, handoff=HANDOFF)
        plan = route["tool_plan"]
        self.assertEqual(plan["decision"], "build")
        self.assertEqual([row["lane"] for row in plan["assignments"]], ["tool-build", "tool-run"])
        with self.assertRaisesRegex(CWOValidationError, "[Cc]ompleteness"):
            self.plan(known=True, dependent_steps=1, completeness_required=True,
                      handoff={**HANDOFF, "override_reason": "One quick command"})

    def test_exhaustive_read_only_text_plans_the_tool_before_the_handoff(self):
        task = "Find every occurrence of the timeout setting."
        route = classify_work(task)
        plan = route["tool_plan"]
        self.assertEqual(plan["decision"], "build")
        self.assertTrue(plan["handoff_required"])
        graph = planned_graph(task, route, "tight")
        self.assertIn("tool-build", {row.get("lane") for row in graph})
        supplied = classify_work(task, tool_procedure={"known": True, "dependent_steps": 1, "handoff": HANDOFF})
        self.assertEqual(supplied["tool_plan"]["decision"], "build")
        for other in (
            "Update every caller to pass the new flag.",
            "Fix the timeout bug, then inspect all callers.",
            'Explain the documented rule "Find every occurrence of the timeout setting."',
        ):
            with self.subTest(other=other):
                self.assertNotIn("tool_plan", classify_work(other))

    def test_sizing_reads_the_threshold_from_policy(self):
        with patch("cwo_core.work_sizing._load_work_sizing_policy",
                   return_value={"tool_procedure_min_dependent_steps": 4}):
            facts = {"known": True, "dependent_steps": 3}
            self.assertEqual(size_tool_procedure(facts, "tool-call")["decision"], "single")
            self.assertEqual(size_tool_procedure({**facts, "dependent_steps": 4, "handoff": HANDOFF},
                                                 "tool-call")["decision"], "build")

    def test_tool_content_keeps_prework_adjudication_and_publish_checks(self):
        route = self.plan(known=True, dependent_steps=3, handoff=HANDOFF)
        route.update(peer_review_required=True, editor_gate_required=True)
        lanes = {row.get("lane"): row for row in planned_graph(TASK, route, "tight")}
        self.assertIn("architect-adjudication", lanes["tool-build"]["depends_on_lanes"])
        self.assertIn("tool-run", lanes["validation"]["depends_on_lanes"])
        self.assertIn("validation", lanes["publish-sanitization"]["depends_on_lanes"])

    def test_invalid_facts_and_protected_route_do_not_offer_new_execution(self):
        for procedure in ({"known": True, "dependent_steps": True}, {"known": True, "dependent_steps": 3}):
            with self.assertRaises(CWOValidationError):
                self.plan(**procedure)
        ordinary = classify_work("Return a unified diff.", work_kind="patch")
        self.assertNotIn("tool_plan", ordinary)
        with self.assertRaises(CWOValidationError):
            classify_work("Return a unified diff.", work_kind="patch",
                          tool_procedure={"known": True, "dependent_steps": 1})
        with self.assertRaises(CWOValidationError):
            classify_work(TASK, work_kind="tool-call", operative_work_estimate={"write_paths": ["inventory.txt"]},
                          tool_procedure={"known": True, "dependent_steps": 1})
        route = classify_work(TASK, current_authority=None, tool_procedure={"known": True, "dependent_steps": 1})
        self.assertIn("blocked_reason", route["tool_plan"])
        with self.assertRaisesRegex(ValueError, "Tool procedure blocked"):
            planned_graph(TASK, route, "tight")

    def test_both_clis_consume_the_same_file(self):
        with tempfile.TemporaryDirectory() as directory:
            procedure = Path(directory) / "procedure.json"
            procedure.write_text(json.dumps({"known": True, "dependent_steps": 3, "handoff": HANDOFF}))
            commands = (("route_work.py", "--json", "--detail", TASK),
                        ("scaffold_workgraph.py", "--dry-run", "--title", TASK))
            results = [subprocess.run([sys.executable, "-B", f"scripts/{entry}", "--tool-procedure",
                                       str(procedure), *args], cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                                      text=True, capture_output=True) for entry, *args in commands]
        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr)
        route, graph = (json.loads(result.stdout) for result in results)
        self.assertEqual(route["tool_plan"], graph[0]["metadata"]["tool_plan"])
