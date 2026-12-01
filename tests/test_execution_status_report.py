from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.execution_status_report import (  # noqa: E402
    _lane_matches_workerbee_plan,
    build_execution_status_report,
    render_terminal,
)


def sample_audit_events() -> list[dict[str, object]]:
    return [
        {
            "dispatch_id": "main-architect-1",
            "event_type": "dispatch",
            "timestamp": "2026-07-03T12:00:00Z",
            "bead_id": "cwo-1",
            "executor_key": "frontier_architect",
            "provider_key": "openai_internal",
            "provider_family": "openai",
            "executor_external": False,
            "lane": "architect",
            "expert_profile": "architecture",
            "model": "codex-5.6-sol",
            "calls": 1,
            "retry_count": 0,
            "input_tokens": 500,
            "output_tokens": 200,
            "elapsed_seconds": 30,
            "status": "completed",
            "raw_prompt": "LEAK_RAW_PROMPT",
            "chain_of_thought": "LEAK_CHAIN_OF_THOUGHT",
        },
        {
            "dispatch_id": "opus-review-1",
            "event_type": "external_manual_dispatch",
            "timestamp": "2026-07-03T12:05:00Z",
            "bead_id": "cwo-2",
            "executor_key": "claude_opus",
            "provider_key": "anthropic",
            "provider_family": "anthropic",
            "executor_external": True,
            "lane": "second-opinion-review",
            "expert_profile": "contract-jd-operator-calibrated-execution",
            "model": "claude-opus-4-6",
            "retry_count": 1,
            "usage": {"input_tokens": 1000, "output_tokens": 500},
            "duration_seconds": 90,
            "status": "completed",
        },
    ]


def sample_convergence_summary() -> dict[str, object]:
    return {
        "record_count": 12,
        "categories": {
            "record_counts": {
                "productive": 2,
                "validation": 2,
                "attestation": 1,
                "fit": 1,
                "monitoring": 2,
                "recovery": 1,
                "pm": 1,
                "architect": 1,
                "unknown": 1,
            },
            "call_totals": {
                "productive": 18,
                "validation": 6,
                "attestation": 1,
                "fit": 1,
                "monitoring": 4,
                "recovery": 2,
                "pm": 2,
                "architect": 1,
                "unknown": 0,
            },
        },
        "unknown_call_records": 1,
        "delivery_accounting": {
            "record_counts": {"initial-delivery": 4, "correction": 2, "mixed": 1, "unknown": 5},
            "corrective_passes": 2,
            "first_pass": {
                "known_deliveries": 4, "observed_attempts": 2, "first_attempt_acceptances": 1,
                "missing_attempts": 1, "conflicting_attempts": 1, "rate_percent": None,
            },
        },
        "accepted": {"segments": 8, "calls": 28},
        "nonaccepted": {"segments": 4, "calls": 7},
        "preventable": {"segments": 3, "calls": 5},
        "protected_stops": {"count": 1, "calls": 2, "preserved": 1},
        "latest_graph_counters": {
            "beads_total": 7,
            "beads_open": 2,
            "beads_closed": 5,
            "graph_depth": 2,
            "work_units_total": 6,
            "work_units_open": 2,
            "work_units_closed": 4,
            "routine_repair_children": 0,
            "worker_sessions": 5,
        },
        "historical_null_counts": {
            "call_category": 1,
            "artifact_disposition": 0,
            "tool_calls": 2,
            "usage": 2,
            "graph_counters": 1,
        },
        "targets": {
            "results": {
                "current_nonaccepted_segments": 4,
                "current_nonaccepted_calls": 7,
                "avoided_nonaccepted_segments": 6,
                "avoided_nonaccepted_calls": 110,
                "control_plane_reduction_percent": 94.0,
                "segments_target_met": True,
                "calls_target_met": True,
                "control_plane_reduction_target_met": True,
            }
        },
    }


def sample_acceptance_decisions() -> list[dict[str, object]]:
    return [
        {
            "dispatch_id": "opus-review-1",
            "bead_id": "cwo-2",
            "executor": "claude_opus",
            "provider_key": "anthropic",
            "provider_family": "anthropic",
            "provider_external": True,
            "provenance_class": "external-contractor",
            "verdict": "partial-accept",
            "score": 86,
            "accepted_findings": ["Preserve unavailable telemetry as ?."],
            "rejected_findings": ["Render raw transcript text."],
            "evidence_quality_score": 72,
            "sabotage_score": 0,
            "malpractice_score": 0,
            "peer_review_required": True,
            "human_adjudication_required": True,
            "recommended_disposition": "partial-accept",
            "recommended_synthesis_use": "salvage-only",
            "followup_beads": ["cwo-3"],
        }
    ]


def sample_return_bundles() -> list[dict[str, object]]:
    return [
        {
            "bundle_type": "contractor-return-bundle",
            "version": 1,
            "dispatch_id": "gemini-review-1",
            "bead_id": "cwo-4",
            "executor": "gemini",
            "provider_key": "google",
            "provider_family": "google",
            "provider_external": True,
            "provenance_class": "external-contractor",
            "job_description_label": "contract-jd-sabotage-review",
            "evidence_quality_score": 42,
            "sabotage_score": 1,
            "malpractice_score": 2,
            "quarantine_recommended": True,
            "required_sections_missing": [],
            "raw_transcript": "LEAK_RAW_TRANSCRIPT",
        }
    ]


class ExecutionStatusReportTests(unittest.TestCase):
    def test_status_prepared_from_dispatch_events_counts_as_started(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "started-1",
                    "event_type": "dispatch_prepared",
                    "timestamp": "2026-07-03T12:00:00Z",
                    "bead_id": "cwo-started-1",
                    "executor_key": "frontier_architect",
                    "provider_key": "openai_internal",
                    "provider_family": "openai",
                    "executor_external": False,
                    "lane": "architect",
                    "expert_profile": "architecture",
                    "model": "codex-5.6-sol",
                },
                {
                    "dispatch_id": "skip-1",
                    "event_type": "dispatch",
                    "timestamp": "2026-07-03T12:01:00Z",
                    "bead_id": "cwo-started-2",
                    "executor_key": "claude_opus",
                    "status": "deferred",
                    "lane": "second-opinion",
                    "expert_profile": "operator-calibrated",
                    "model": "claude-opus-4-6",
                },
            ]
        )

        self.assertEqual(report["executive_summary"]["started"], 1)
        self.assertEqual(report["executive_summary"]["deferred"], 1)

    def test_workerbee_accountability_tracks_planned_vs_actual_lanes(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "delegation-plan",
                    "event_type": "dispatch_prepared",
                    "timestamp": "2026-07-03T12:00:00Z",
                    "bead_id": "cwo-account-1",
                    "lane": "policy-routing-review",
                    "executor_key": "frontier_architect",
                    "workerbee_planned_delegation": {
                        "mode": "review-only",
                        "model": "gpt-5.3-codex-spark",
                        "lanes": ["policy-routing-review", "docs-flow-review", "publish-sanitization-review"],
                    },
                },
                {
                    "dispatch_id": "delegation-complete",
                    "event_type": "dispatch",
                    "timestamp": "2026-07-03T12:05:00Z",
                    "bead_id": "cwo-account-1",
                    "lane": "policy-routing-review",
                    "executor_key": "frontier_architect",
                    "status": "completed",
                    "workerbee_planned_delegation": {
                        "mode": "review-only",
                        "model": "gpt-5.3-codex-spark",
                        "lanes": ["policy-routing-review", "docs-flow-review", "publish-sanitization-review"],
                    },
                },
                {
                    "dispatch_id": "delegation-other",
                    "event_type": "dispatch",
                    "timestamp": "2026-07-03T12:10:00Z",
                    "bead_id": "cwo-account-2",
                    "lane": "other-lane",
                    "executor_key": "frontier_architect",
                    "telemetry_status": "started",
                },
            ],
        )

        accountability = report["workerbee_delegation_accountability"]
        planned = accountability["planned"]
        self.assertEqual(planned["mode"], "review-only")
        self.assertEqual(planned["model"], "gpt-5.3-codex-spark")
        self.assertEqual(planned["lanes"], ["policy-routing-review", "docs-flow-review", "publish-sanitization-review"])
        planned_rows = accountability["planned_vs_actual"]
        self.assertTrue(any(row["lane"] == "policy-routing-review" for row in planned_rows))
        for row in planned_rows:
            if row["lane"] == "policy-routing-review":
                self.assertEqual(row["started"], 1)
                self.assertEqual(row["completed"], 1)
            elif row["lane"] != "docs-flow-review" and row["lane"] != "publish-sanitization-review":
                self.fail(f"Unexpected planned lane row: {row['lane']}")

    def test_workerbee_accountability_uses_actual_lane_lists(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "delegation-list-complete",
                    "event_type": "execution_telemetry_import",
                    "timestamp": "2026-07-03T12:05:00Z",
                    "bead_id": "cwo-account-1",
                    "workerbee_planned_mode": "implementation-capable",
                    "workerbee_planned_model": "gpt-5.3-codex-spark",
                    "workerbee_planned_lanes": ["packet-surface", "delegation-reporting"],
                    "workerbee_actual_mode": "implementation-capable",
                    "workerbee_actual_model": "gpt-5.3-codex-spark",
                    "workerbee_actual_lanes": ["packet-surface", "delegation-reporting"],
                    "workerbee_delegation_status": "completed",
                }
            ],
        )

        rows = {
            row["lane"]: row
            for row in report["workerbee_delegation_accountability"]["planned_vs_actual"]
        }
        self.assertEqual(rows["packet-surface"]["completed"], 1)
        self.assertEqual(rows["packet-surface"]["unavailable"], 0)
        self.assertEqual(rows["delegation-reporting"]["completed"], 1)
        self.assertEqual(rows["delegation-reporting"]["unavailable"], 0)
        self.assertEqual(report["workerbee_delegation_summary"]["unfulfilled_lane_count"], 0)

    def test_workerbee_lane_matching_uses_token_boundaries(self) -> None:
        self.assertTrue(_lane_matches_workerbee_plan("expert-review-policy-routing-review", "policy-routing-review"))
        self.assertTrue(_lane_matches_workerbee_plan("policy-routing-review", "policy-routing-review"))
        self.assertFalse(_lane_matches_workerbee_plan("implementation", "pm"))
        self.assertFalse(_lane_matches_workerbee_plan("approval", "pr"))

    def test_aggregates_complete_telemetry_from_explicit_records(self) -> None:
        report = build_execution_status_report(
            audit_events=sample_audit_events(),
            acceptance_decisions=sample_acceptance_decisions(),
            return_bundles=sample_return_bundles(),
            readiness_plan={
                "workstreams": [
                    {"name": "validation", "owner": "reliability", "status": "deferred"},
                ]
            },
        )

        self.assertEqual(report["result_type"], "cwo-execution-status-report")
        summary = report["executive_summary"]
        self.assertEqual(summary["work_units"], 4)
        self.assertEqual(summary["completed"], 3)
        self.assertEqual(summary["deferred"], 1)
        self.assertEqual(summary["agent_model_calls"], "2")
        self.assertEqual(summary["total_tokens"], "2200")
        self.assertEqual(summary["elapsed_seconds"], "120")
        self.assertEqual(summary["second_opinion_calls"], "1")

        quality = report["quality_malpractice_sabotage_summary"]
        self.assertEqual(quality["totals"]["low_evidence_quality"], 1)
        self.assertEqual(quality["totals"]["sabotage_concerns"], 1)
        self.assertEqual(quality["totals"]["malpractice_concerns"], 1)
        self.assertEqual(quality["totals"]["quarantine_recommended"], 1)
        self.assertEqual(report["evidence_disposition_summary"]["salvage-only"], 1)
        self.assertEqual(report["evidence_disposition_summary"]["accepted_findings"], 1)
        self.assertEqual(report["evidence_disposition_summary"]["rejected_findings"], 1)

    def test_incomplete_local_review_is_excluded_from_productive_call_total(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "glm-usable",
                    "event_type": "dispatch_prepared",
                    "timestamp": "2026-07-15T20:00:00Z",
                    "bead_id": "cwo-glm",
                    "executor_key": "rhoai_glm_hardened_architecture_critic",
                    "provider_key": "openshift_ai_vllm",
                    "agent_model_calls": 1,
                    "attempted_model_calls": 1,
                    "usable_model_calls": 1,
                    "incomplete_model_calls": 0,
                    "completion_status": "completed",
                    "input_tokens": 10,
                    "output_tokens": 20,
                    "total_tokens": 30,
                    "telemetry_status": "completed",
                },
                {
                    "dispatch_id": "glm-reasoning-only",
                    "event_type": "dispatch_prepared",
                    "timestamp": "2026-07-15T20:01:00Z",
                    "bead_id": "cwo-glm",
                    "executor_key": "rhoai_glm_hardened_architecture_critic",
                    "provider_key": "openshift_ai_vllm",
                    "agent_model_calls": 0,
                    "attempted_model_calls": 1,
                    "usable_model_calls": 0,
                    "incomplete_model_calls": 1,
                    "completion_status": "empty-final-content",
                    "input_tokens": 10,
                    "output_tokens": 8192,
                    "total_tokens": 8202,
                    "telemetry_status": "failed",
                },
            ]
        )
        summary = report["executive_summary"]
        self.assertEqual(summary["agent_model_calls"], "1")
        self.assertEqual(summary["completed"], 1)
        self.assertEqual(summary["failed"], 1)

    def test_process_holds_are_reported_separately_from_quarantine_and_reject(self) -> None:
        report = build_execution_status_report(
            acceptance_decisions=[
                {
                    "dispatch_id": "held-review-1",
                    "bead_id": "cwo-6",
                    "executor": "glm-5.2",
                    "provider_key": "openshift_ai_vllm",
                    "provider_family": "local",
                    "provider_external": False,
                    "provenance_class": "local-worker",
                    "verdict": "accept",
                    "score": 91,
                    "evidence_quality_score": 80,
                    "sabotage_score": 0,
                    "malpractice_score": 0,
                    "peer_review_required": True,
                    "peer_review_status": "pending",
                    "implementation_blocked": True,
                    "hold_reasons": ["peer-review-pending"],
                    "hold_classification": "peer-review-pending",
                    "human_adjudication_required": True,
                    "recommended_disposition": "run-peer-review",
                    "recommended_synthesis_use": "open-risk",
                }
            ]
        )

        quality = report["quality_malpractice_sabotage_summary"]
        self.assertEqual(quality["totals"]["implementation_blocked"], 1)
        self.assertEqual(quality["totals"]["quarantine_recommended"], 0)
        self.assertIn("process-hold", quality["events"][0]["signals"])
        evidence = report["evidence_disposition_summary"]
        self.assertEqual(evidence["process-hold"], 1)
        self.assertEqual(evidence["reject"], 0)
        self.assertEqual(evidence["quarantine"], 0)

    def test_missing_telemetry_remains_unavailable(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "missing-telemetry",
                    "event_type": "dispatch",
                    "timestamp": "2026-07-03T12:00:00Z",
                    "bead_id": "cwo-5",
                    "executor_key": "frontier_architect",
                    "status": "completed",
                }
            ],
        )

        summary = report["executive_summary"]
        self.assertEqual(summary["agent_model_calls"], "1")
        self.assertEqual(summary["total_tokens"], "?")
        self.assertEqual(summary["elapsed_seconds"], "?")
        self.assertGreater(summary["missing_telemetry_cells"], 0)
        rendered = render_terminal(report, width=80)
        self.assertIn("Dashboard", rendered)
        self.assertIn("Top gaps:", rendered)
        self.assertIn("?", rendered)

    def test_partial_token_usage_does_not_report_misleading_total(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "partial-token-usage",
                    "event_type": "dispatch",
                    "timestamp": "2026-07-03T12:00:00Z",
                    "bead_id": "cwo-5",
                    "executor_key": "frontier_architect",
                    "status": "completed",
                    "calls": 1,
                    "input_tokens": 500,
                }
            ],
        )

        summary = report["executive_summary"]
        self.assertEqual(summary["agent_model_calls"], "1")
        self.assertEqual(summary["total_tokens"], "?")
        gaps = report["telemetry_gaps"]
        self.assertEqual(gaps["fields"]["total_tokens"]["missing_records"], 1)

    def test_expanded_renderer_fans_out_long_values_without_ellipsis(self) -> None:
        long_profile = "contract-jd-operator-calibrated-execution"
        long_agent = "chatgpt_pro_browser_master_reviewer"
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "browser-review-1",
                    "event_type": "dispatch",
                    "bead_id": "cwo-6",
                    "executor_key": long_agent,
                    "lane": "browser_automation",
                    "expert_profile": long_profile,
                    "calls": 1,
                    "status": "completed",
                },
                {
                    "dispatch_id": "browser-review-2",
                    "event_type": "dispatch",
                    "bead_id": "cwo-7",
                    "executor_key": long_agent,
                    "lane": "chatgpt-browser-master-review",
                    "expert_profile": long_profile,
                    "calls": 1,
                    "status": "failed",
                },
            ],
        )

        detail_rows = report["expert_profile_utilization_details"]
        self.assertEqual(len(detail_rows), 2)
        self.assertEqual({row["role"] for row in detail_rows}, {"browser_automation", "chatgpt-browser-master-review"})

        rendered = render_terminal(report, width=120, layout="expanded")
        self.assertIn("browser_automation", rendered)
        self.assertIn("chatgpt-browser-master-review", rendered)
        self.assertIn(long_agent, rendered)
        self.assertNotIn("...", rendered)

    def test_usage_import_supplements_matching_dispatch_without_double_counting(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "manual-review-1",
                    "event_type": "external_manual_dispatch",
                    "bead_id": "cwo-usage",
                    "executor_key": "claude_opus",
                    "provider_key": "anthropic",
                    "executor_external": True,
                    "status": "completed",
                },
                {
                    "dispatch_id": "manual-review-1",
                    "event_type": "execution_telemetry_import",
                    "telemetry_kind": "usage_import",
                    "bead_id": "cwo-usage",
                    "agent_model_calls": 1,
                    "retry_count": 0,
                    "input_tokens": 120,
                    "output_tokens": 30,
                    "elapsed_seconds": 12,
                    "telemetry_source": "manual-sidecar",
                },
            ],
        )

        summary = report["executive_summary"]
        self.assertEqual(summary["work_units"], 1)
        self.assertEqual(summary["dispatches"], 1)
        self.assertEqual(summary["agent_model_calls"], "1")
        self.assertEqual(summary["total_tokens"], "150")
        self.assertEqual(summary["elapsed_seconds"], "12")
        self.assertEqual(report["source_counts"]["audit_events"], 2)
        self.assertEqual(report["source_counts"]["telemetry_imports"], 1)
        self.assertEqual(report["telemetry_gaps"]["records_considered"], 1)
        self.assertEqual(report["telemetry_gaps"]["fields"]["total_tokens"]["missing_records"], 0)

    def test_workerbee_delegation_summary_reports_planned_actual_and_gaps(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "architect-plan",
                    "event_type": "dispatch",
                    "bead_id": "cwo-workerbee-plan",
                    "lane": "architect",
                    "executor_key": "frontier_architect",
                    "status": "completed",
                    "workerbee_planned_mode": "implementation-capable",
                    "workerbee_planned_model": "gpt-5.3-codex-spark",
                    "workerbee_planned_lanes": ["part-1-packet-surface", "part-2-delegation-reporting"],
                },
                {
                    "dispatch_id": "spark-part-2",
                    "event_type": "dispatch",
                    "bead_id": "cwo-workerbee-actual",
                    "lane": "implementation",
                    "executor_key": "codex_workerbee",
                    "model": "gpt-5.3-codex-spark",
                    "status": "completed",
                    "workerbee_actual_mode": "implementation-capable",
                    "workerbee_actual_model": "gpt-5.3-codex-spark",
                    "workerbee_actual_lanes": ["part-2-delegation-reporting"],
                    "workerbee_delegation_status": "completed",
                    "workerbee_delegation_source": "subagent-log",
                },
            ],
        )

        summary = report["workerbee_delegation_summary"]
        self.assertEqual(summary["planned_records"], 1)
        self.assertEqual(summary["actual_records"], 1)
        self.assertEqual(summary["unfulfilled_lane_count"], 1)
        self.assertIn("part-1-packet-surface", summary["unfulfilled_lanes"])
        self.assertIn("completed:1", summary["status_summary"])
        self.assertIn("planned-no-actual-telemetry:1", summary["status_summary"])
        details = report["workerbee_delegation_details"]
        self.assertTrue(all("_planned" not in row for row in details))

        rendered = render_terminal(report, width=100)
        self.assertIn("Workerbees:", rendered)
        self.assertIn("unfulfilled 1", rendered)

    def test_native_dispositions_and_sol_breakfix_are_visible(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "dispatch_id": "spark-overrun",
                    "event_type": "execution_telemetry_import",
                    "bead_id": "cwo-disposition",
                    "lane": "implementation",
                    "session_disposition": "quarantined",
                    "artifact_disposition": "independent-validation-required",
                    "artifact_validation": {
                        "eligible": True,
                        "max_attempts": 1,
                        "attempts_used": 0,
                        "outcome": "not-run",
                        "reason": "budget-only hard overrun",
                    },
                },
                {
                    "event_type": "sol_breakfix_authorized",
                    "bead_id": "cwo-disposition",
                    "operator_approval_ref": "current-chat-turn",
                    "sol_breakfix_scope": "self-hosting incident repair",
                    "sol_breakfix_expiry": "cwo-disposition",
                    "automatic_selection_forbidden": True,
                },
                {
                    "dispatch_id": "legacy-spark",
                    "event_type": "dispatch",
                    "bead_id": "cwo-legacy",
                    "model": "gpt-5.3-codex-spark",
                },
            ]
        )

        summary = report["native_disposition_summary"]
        self.assertEqual(summary["session_quarantined"], 1)
        self.assertEqual(summary["session_unknown"], 1)
        self.assertEqual(summary["artifact_validation_required"], 1)
        self.assertEqual(summary["validation_eligible"], 1)
        self.assertEqual(report["sol_breakfix_summary"]["authorization_count"], 1)
        self.assertTrue(report["sol_breakfix_summary"]["automatic_selection_forbidden"])
        self.assertEqual(len(report["native_disposition_details"]), 2)

        dashboard = render_terminal(report, width=120)
        self.assertIn("Dispositions:", dashboard)
        self.assertIn("Sol break-fix 1", dashboard)
        expanded = render_terminal(report, width=120, layout="expanded")
        self.assertIn("Native Session / Artifact Disposition", expanded)
        self.assertIn("Native Disposition Details", expanded)
        self.assertIn("Sol Break-Fix Exceptions", expanded)

    def test_native_supervision_reports_planned_threshold_and_actual_usage(self) -> None:
        common = {
            "dispatch_id": "packet-supervision",
            "bead_id": "cwo-supervision",
            "native_supervision_state_id": "state-supervision",
            "model": "gpt-5.3-codex-spark",
            "role": "implementation",
            "planned_tool_calls_hard": 10,
            "interrupt_tool_calls_threshold": 7,
            "planned_runtime_seconds_hard": 60,
            "interrupt_runtime_seconds_threshold": 54,
            "observed_context_compactions": 0,
            "observed_full_suite_runs": 0,
            "monitor_armed_before_dispatch": True,
            "arm_to_dispatch_ms": 100,
            "dispatch_to_first_poll_ms": 1000,
            "max_poll_gap_ms": 1000,
            "late_poll_count": 0,
        }
        report = build_execution_status_report(
            audit_events=[
                {
                    **common,
                    "event_type": "native_supervision_started",
                    "native_supervision_status": "active",
                    "native_supervision_decision": "continue",
                    "observed_tool_calls": 0,
                    "observed_runtime_seconds": 0,
                },
                {
                    **common,
                    "event_type": "native_supervision_decision",
                    "native_supervision_status": "interrupt-pending",
                    "native_supervision_decision": "interrupt",
                    "native_supervision_reasons": ["tool-call-interrupt-threshold"],
                    "observed_tool_calls": 7,
                    "observed_runtime_seconds": 8,
                },
                {
                    **common,
                    "event_type": "native_supervision_control_receipt",
                    "native_supervision_status": "closed",
                    "native_supervision_decision": "interrupt",
                    "control_receipts": ["interrupt-confirmed", "close-confirmed"],
                    "observed_tool_calls": 7,
                    "observed_runtime_seconds": 8,
                },
            ]
        )
        summary = report["native_supervision_summary"]
        self.assertEqual(summary["workers_supervised"], 1)
        self.assertEqual(summary["interrupted_or_control_lost"], 1)
        self.assertEqual(summary["reserve_stops_before_hard_limit"], 1)
        self.assertEqual(summary["hard_limit_overruns"], 0)
        self.assertEqual(summary["planned_tool_calls_hard"], 10)
        self.assertEqual(summary["observed_tool_calls"], 7)
        self.assertEqual(summary["armed_before_dispatch"], 1)
        self.assertEqual(summary["late_poll_count"], 0)
        self.assertEqual(summary["max_dispatch_to_first_poll_ms"], 1000)
        self.assertEqual(summary["max_poll_gap_ms"], 1000)
        self.assertEqual(report["native_disposition_summary"]["records_considered"], 1)
        self.assertEqual(report["native_supervision_details"][0]["calls"], "7/7/10")
        self.assertEqual(report["native_supervision_details"][0]["first_poll_ms"], "1000")
        self.assertIn("close-confirmed", report["native_supervision_details"][0]["control_receipts"])
        self.assertIn("Supervision:", render_terminal(report, width=100))
        self.assertIn("Native Supervision Details", render_terminal(report, width=100, layout="expanded"))

    def test_native_supervision_summary_mixed_states_and_first_attempts(self) -> None:
        common = {
            "dispatch_id": "packet-supervision",
            "bead_id": "cwo-supervision",
            "model": "gpt-5.3-codex-spark",
            "role": "implementation",
            "planned_tool_calls_hard": 10,
            "interrupt_tool_calls_threshold": 7,
            "planned_runtime_seconds_hard": 60,
            "interrupt_runtime_seconds_threshold": 54,
            "observed_context_compactions": 0,
            "observed_full_suite_runs": 0,
            "monitor_armed_before_dispatch": True,
            "arm_to_dispatch_ms": 100,
            "dispatch_to_first_poll_ms": 1000,
            "max_poll_gap_ms": 1000,
            "late_poll_count": 0,
        }
        report = build_execution_status_report(
            audit_events=[
                {
                    **common,
                    "native_supervision_state_id": "state-complete",
                    "native_supervision_status": "completed",
                    "native_supervision_decision": "continue",
                    "validation_lineage_attempt": 0,
                    "observed_tool_calls": 5,
                    "observed_runtime_seconds": 5,
                },
                {
                    **common,
                    "native_supervision_state_id": "state-reserve",
                    "native_supervision_status": "closed",
                    "native_supervision_decision": "interrupt",
                    "validation_lineage_attempt": 0,
                    "observed_tool_calls": 7,
                    "observed_runtime_seconds": 8,
                },
                {
                    **common,
                    "native_supervision_state_id": "state-control-lost",
                    "native_supervision_status": "control-failed",
                    "native_supervision_decision": "control-lost",
                    "validation_lineage_attempt": 1,
                    "observed_tool_calls": 12,
                    "observed_context_compactions": 1,
                    "observed_runtime_seconds": 11,
                    "native_supervision_reasons": ["control-loss-timeout", "compaction"],
                },
            ]
        )
        summary = report["native_supervision_summary"]
        self.assertEqual(summary["workers_supervised"], 3)
        self.assertEqual(summary["completed"], 1)
        self.assertEqual(summary["interrupted_or_control_lost"], 2)
        self.assertEqual(summary["control_lost_workers"], 1)
        self.assertEqual(summary["reserve_stops_before_hard_limit"], 1)
        self.assertEqual(summary["hard_limit_overruns"], 1)
        self.assertEqual(summary["hard_limit_breach_rate_percent"], 33.3)
        self.assertEqual(summary["completion_rate_percent"], 33.3)
        self.assertEqual(summary["control_loss_rate_percent"], 33.3)
        self.assertEqual(summary["compaction_workers"], 1)
        self.assertEqual(summary["compaction_worker_rate_percent"], 33.3)
        self.assertEqual(summary["first_attempt_workers"], 2)
        self.assertEqual(summary["first_attempt_completed"], 1)
        self.assertEqual(summary["first_attempt_completion_rate_percent"], 50.0)
        self.assertEqual(summary["hard_budget_utilization_percent"], 80.0)
        self.assertIn(
            "First attempt completion %",
            render_terminal(report, width=120, layout="expanded"),
        )
        rendered = render_terminal(report, width=100)
        self.assertIn("util 80.0%", rendered)
        self.assertIn("control-loss 33.3%", rendered)
        self.assertIn("Native Supervision Details", render_terminal(report, width=100, layout="expanded"))

    def test_native_supervision_summary_zero_state(self) -> None:
        report = build_execution_status_report()
        summary = report["native_supervision_summary"]
        self.assertEqual(summary["workers_supervised"], 0)
        self.assertEqual(summary["completed"], 0)
        self.assertEqual(summary["completion_rate_percent"], 0.0)
        self.assertEqual(summary["control_loss_rate_percent"], 0.0)
        self.assertEqual(summary["hard_limit_breach_rate_percent"], 0.0)
        self.assertEqual(summary["hard_budget_utilization_percent"], 0.0)
        self.assertEqual(summary["compaction_workers"], 0)
        self.assertEqual(summary["compaction_worker_rate_percent"], 0.0)
        self.assertEqual(summary["first_attempt_workers"], 0)
        self.assertEqual(summary["first_attempt_completed"], 0)
        self.assertEqual(summary["first_attempt_completion_rate_percent"], 0.0)
        rendered = render_terminal(report, width=100)
        self.assertIn("util 0.0%", rendered)
        self.assertIn("control-loss 0.0%", rendered)

    def test_telemetry_gap_source_matrix(self) -> None:
        missing_event = {
            'dispatch_id': 'missing-token-time', 'event_type': 'dispatch',
            'bead_id': 'cwo-8', 'executor_key': 'frontier_architect',
            'status': 'completed', 'calls': 1,
        }
        workstream = {'name': 'validation', 'owner': 'reliability', 'status': 'completed'}
        rows: tuple[tuple[str, dict, int, tuple, bool, bool, bool], ...] = (
            ('test_telemetry_gaps_report_missing_fields_by_source_kind',
             {'audit_events': [dict(missing_event)]}, 1,
             (('total_tokens', 1, 0),), True, False, False),
            ('test_readiness_telemetry_is_not_applicable_not_missing',
             {'readiness_plan': {'workstreams': [dict(workstream)]}}, 1,
             tuple((field, 0, 1) for field in ['agent_model_calls', 'total_tokens', 'elapsed_seconds']),
             False, True, False),
            ('test_mixed_missing_and_not_applicable_telemetry_are_counted_separately',
             {'audit_events': [dict(missing_event)],
              'readiness_plan': {'workstreams': [dict(workstream)]}}, 2,
             (('total_tokens', 1, 1),), False, False, True),
        )
        for original_id, inputs, count, fields, source_details, readiness_summary, render_gaps in rows:
            with self.subTest(original_id=original_id):
                report = build_execution_status_report(**inputs)
                gaps = report['telemetry_gaps']
                self.assertEqual(gaps['records_considered'], count)
                for field, missing, not_applicable in fields:
                    self.assertEqual(gaps['fields'][field]['missing_records'], missing)
                    self.assertEqual(gaps['fields'][field]['not_applicable_records'], not_applicable)
                if source_details:
                    self.assertTrue(gaps['source_artifacts_supplied'])
                    self.assertEqual(gaps['fields']['agent_model_calls']['available_records'], 1)
                    self.assertEqual(gaps['fields']['total_tokens']['missing_source_kinds'], ['audit_event'])
                    self.assertEqual(gaps['fields']['total_tokens']['missing_reasons'], {'not-recorded': 1})
                if readiness_summary:
                    self.assertEqual(report['executive_summary']['missing_telemetry_cells'], 0)
                    self.assertEqual(report['executive_summary']['total_tokens'], 'n/a')
                if render_gaps:
                    rendered = render_terminal(report, width=100, layout='expanded')
                    self.assertIn('?', rendered)
                    self.assertIn('n/a', rendered)



    def test_convergence_replay_is_authoritative_for_absolute_call_categories(self) -> None:
        audit_events = sample_audit_events() + [
            {
                "event_type": "dispatch",
                "dispatch_id": "would-double-count",
                "bead_id": "cwo-replay",
                "call_category": "productive",
                "agent_model_calls": 999,
                "status": "completed",
            }
        ]
        report = build_execution_status_report(
            audit_events=audit_events,
            convergence_summaries=[sample_convergence_summary()],
        )

        categories = report["call_category_summary"]
        self.assertEqual(categories["authority"], "convergence-replay")
        self.assertEqual(categories["categories"]["productive"]["agent_model_calls"], 18)
        self.assertEqual(categories["total_calls"], 35)
        self.assertEqual(categories["missing_call_records"], 2)
        convergence = report["epic_convergence_summary"]
        self.assertTrue(convergence["available"])
        self.assertEqual(convergence["source_count"], 1)
        self.assertEqual(convergence["targets"]["results"]["avoided_nonaccepted_calls"], 110)
        self.assertEqual(convergence["delivery_accounting"], sample_convergence_summary()["delivery_accounting"])

        for width in (80, 120):
            rendered = render_terminal(report, width=width)
            self.assertIn("productive 18", rendered)
            self.assertIn("avoided 6/110", rendered)
            self.assertIn("targets", rendered)
            self.assertIn("met/met/met", rendered)
            self.assertIn("corrective passes 2", rendered)
            self.assertIn("initial 4  correction 2  mixed 1  unknown 5", rendered)
            self.assertIn("missing 1  conflicting 1", rendered)
            self.assertTrue(all(len(line) <= width for line in rendered.splitlines()))

        expanded = render_terminal(report, width=80, layout="expanded")
        self.assertIn("corrective passes 2", expanded)
        legacy = sample_convergence_summary()
        del legacy["delivery_accounting"]
        legacy_report = build_execution_status_report(convergence_summaries=[legacy])
        self.assertIsNone(legacy_report["epic_convergence_summary"]["delivery_accounting"])

    def test_convergence_count_readback_preserves_nullable_and_legacy_values(self) -> None:
        summary = {
            "accepted": {"segments": -4, "calls": -4.0},
            "latest_graph_counters": {
                " beads_open ": 2,
                "beads_total": None,
                "beads_closed": -4.0,
                "beads_open": 3.0,
                "graph_depth": 2.5,
                "work_units_total": True,
                "work_units_open": float("nan"),
                "work_units_closed": float("inf"),
                "routine_repair_children": "5",
                "worker_sessions": -4,
                "unknown": 1,
            },
        }
        report = build_execution_status_report(convergence_summaries=[summary])
        convergence = report["epic_convergence_summary"]

        self.assertEqual(convergence["accepted"], {"segments": 0, "calls": -4})
        counts = convergence["latest_graph_counters"]
        self.assertIs(type(counts["beads_open"]), int)
        self.assertEqual(list(counts.items()), [
            ("beads_open", 3), ("beads_total", None), ("beads_closed", None),
            ("graph_depth", None), ("worker_sessions", None),
        ])

    def test_first_pass_rate_requires_reported_coverage(self) -> None:
        summary = sample_convergence_summary()
        first_pass = summary["delivery_accounting"]["first_pass"]
        first_pass["rate_percent"] = 50.0
        report = build_execution_status_report(convergence_summaries=[summary])
        self.assertIsNone(report["epic_convergence_summary"]["delivery_accounting"]["first_pass"]["rate_percent"])

        first_pass.update(known_deliveries=2, missing_attempts=0, conflicting_attempts=0)
        report = build_execution_status_report(convergence_summaries=[summary])
        self.assertEqual(report["epic_convergence_summary"]["delivery_accounting"]["first_pass"]["rate_percent"], 50.0)
        self.assertIn("first-pass 50.0%", render_terminal(report, width=80))

    def test_audit_fallback_preserves_missing_call_counts(self) -> None:
        report = build_execution_status_report(
            audit_events=[
                {
                    "event_type": "dispatch",
                    "dispatch_id": "productive",
                    "bead_id": "cwo-product",
                    "call_category": "productive",
                    "agent_model_calls": 4,
                    "status": "completed",
                },
                {
                    "event_type": "dispatch",
                    "dispatch_id": "missing",
                    "bead_id": "cwo-missing",
                    "status": "completed",
                },
            ]
        )

        categories = report["call_category_summary"]
        self.assertEqual(categories["authority"], "audit-projection")
        self.assertEqual(categories["categories"]["productive"]["agent_model_calls"], 4)
        self.assertEqual(categories["categories"]["unknown"]["record_count"], 1)
        self.assertEqual(categories["missing_call_category_records"], 1)
        self.assertEqual(categories["missing_call_records"], 0)
        self.assertEqual(categories["total_calls"], 5)
        self.assertFalse(report["epic_convergence_summary"]["available"])
        self.assertIsNone(report["epic_convergence_summary"]["record_count"])

    def test_terminal_layout_contracts_from_shared_report(self) -> None:
        report = build_execution_status_report(
            audit_events=sample_audit_events(),
            acceptance_decisions=sample_acceptance_decisions(),
        )
        rows: tuple[tuple[str, dict, tuple[str, ...], bool], ...] = (
            ('test_terminal_dashboard_degrades_for_narrow_width', {'width': 60},
             ('CWO Execution Status Report', 'Dashboard', 'Top gaps:'), True),
            ('test_expanded_terminal_keeps_full_detail_sections', {'width': 80, 'layout': 'expanded'},
             ('Executive Summary', 'Second-Opinion Review Lane Productivity'), False),
        )
        for original_id, options, expected_sections, bounded in rows:
            with self.subTest(original_id=original_id):
                rendered = render_terminal(report, **options)
                for section in expected_sections:
                    self.assertIn(section, rendered)
                if bounded:
                    self.assertTrue(all(len(line) <= 60 for line in rendered.splitlines()))


    def test_outputs_do_not_expose_raw_prompts_transcripts_or_chain_of_thought(self) -> None:
        report = build_execution_status_report(
            audit_events=sample_audit_events(),
            acceptance_decisions=sample_acceptance_decisions(),
            return_bundles=sample_return_bundles(),
        )

        payload = json.dumps(report, sort_keys=True)
        rendered = render_terminal(report, width=100, layout="expanded")
        for forbidden in ["LEAK_RAW_PROMPT", "LEAK_CHAIN_OF_THOUGHT", "LEAK_RAW_TRANSCRIPT"]:
            self.assertNotIn(forbidden, payload)
            self.assertNotIn(forbidden, rendered)

    def test_cli_json_output_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            temp = Path(tempdir)
            audit_log = temp / "audit.jsonl"
            audit_log.write_text("\n".join(json.dumps(event) for event in sample_audit_events()) + "\n", encoding="utf-8")
            decision = temp / "decision.json"
            decision.write_text(json.dumps(sample_acceptance_decisions()[0]), encoding="utf-8")
            convergence = temp / "convergence.json"
            convergence.write_text(json.dumps(sample_convergence_summary()), encoding="utf-8")

            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "render_execution_status_report.py"),
                    "--audit-log",
                    str(audit_log),
                    "--acceptance-decision",
                    str(decision),
                    "--convergence-summary",
                    str(convergence),
                    "--format",
                    "json",
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )

        payload = json.loads(result.stdout)
        self.assertEqual(payload["result_type"], "cwo-execution-status-report")
        self.assertEqual(payload["source_counts"]["convergence_summaries"], 1)
        self.assertEqual(payload["call_category_summary"]["categories"]["productive"]["agent_model_calls"], 18)
        self.assertEqual(payload["epic_convergence_summary"]["delivery_accounting"],
                         sample_convergence_summary()["delivery_accounting"])
        for key in [
            "executive_summary",
            "expert_profile_utilization",
            "expert_profile_utilization_details",
            "agent_model_utilization",
            "agent_model_utilization_details",
            "main_thread_architect_productivity",
            "workerbee_delegation_accountability",
            "workerbee_delegation_summary",
            "workerbee_delegation_details",
            "native_disposition_summary",
            "native_disposition_details",
            "native_supervision_summary",
            "native_supervision_details",
            "call_category_summary",
            "epic_convergence_summary",
            "sol_breakfix_summary",
            "second_opinion_review_lane_productivity",
            "second_opinion_review_lane_productivity_details",
            "telemetry_gaps",
            "quality_malpractice_sabotage_summary",
            "evidence_disposition_summary",
        ]:
            self.assertIn(key, payload)

    def test_schema_required_keys_are_emitted(self) -> None:
        schema = json.loads((ROOT / "schemas" / "execution-status-report.schema.json").read_text(encoding="utf-8"))
        report = build_execution_status_report(audit_events=sample_audit_events())

        self.assertEqual(schema["properties"]["result_type"]["const"], "cwo-execution-status-report")
        for key in schema["required"]:
            self.assertIn(key, report)
        for field, summary in report["telemetry_gaps"]["fields"].items():
            with self.subTest(field=field):
                self.assertIn("available_records", summary)
                self.assertIn("missing_records", summary)
                self.assertIn("not_applicable_records", summary)


if __name__ == "__main__":
    unittest.main()
