import json
import sys
import tempfile
import unittest
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from controller.accounting import ModelRate, Usage, account_usage
from controller.freeze import create_manifest, verify_manifest
from controller.preflight import (
    ArmPreflight,
    OperationEvidence,
    RuntimeIdentity,
    verify_preflight,
)
from controller.report import AttemptReport, render_report
from controller.run import RecoveryOutcome
from controller.score import (
    ReleaseAssessment,
    RequirementCheck,
    classify_release,
    recovery_classification,
    regressed_requirements,
    summarize_checkpoint,
)
from controller.seal import seal_tree, verify_seal

SHA = "e" * 64


class SnapshotEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.source = self.directory / "source"
        self.source.mkdir()
        (self.source / "state.sqlite3").write_bytes(b"snapshot bytes\x00")
        (self.source / "empty").mkdir()

    def test_copy_survives_source_changes_and_detects_tampering(self):
        destination = self.directory / "seal"
        metadata = {"released": [1, 2], "source_revision": "test-commit"}
        sealed = seal_tree(self.source, destination, metadata)
        (self.source / "state.sqlite3").write_bytes(b"later data")
        self.assertEqual(verify_seal(destination), sealed)
        self.assertTrue((destination / "tree/empty").is_dir())
        self.assertEqual(
            (destination / "tree/state.sqlite3").read_bytes(), b"snapshot bytes\x00"
        )
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
        (destination / "tree/state.sqlite3").write_bytes(b"corrupted")
        with self.assertRaisesRegex(ValueError, "differs"):
            verify_seal(destination)

    def test_symbolic_link_is_not_followed(self):
        secret = self.directory / "secret"
        secret.write_text("private")
        (self.source / "link").symlink_to(secret)
        destination = self.directory / "seal"
        with self.assertRaises(OSError):
            seal_tree(self.source, destination, {})
        self.assertFalse((destination / "manifest.json").exists())
        self.assertFalse((destination / "tree/link").exists())

    def test_freeze_identity_records_no_source_paths_and_catches_mutation(self):
        path = self.directory / "freeze.json"
        inputs = {"example": self.source}
        frozen = create_manifest(path, inputs, {"version": 1})
        self.assertEqual(json.loads(path.read_text()), frozen)
        self.assertNotIn(str(self.source), path.read_text())
        verify_manifest(frozen, inputs)
        with self.assertRaises(FileExistsError):
            create_manifest(path, inputs, {"version": 2})
        (self.source / "state.sqlite3").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed: example"):
            verify_manifest(frozen, inputs)


class PreflightEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.plain_identity = RuntimeIdentity("snapshot", SHA, SHA, SHA, SHA, SHA, SHA)
        self.cwo_identity = replace(self.plain_identity, source_sha256="c" * 64)
        self.plain = ArmPreflight(
            "plain",
            self.plain_identity,
            self.plain_identity,
            (),
            True,
            True,
            False,
            True,
        )
        self.cwo = ArmPreflight(
            "cwo",
            self.cwo_identity,
            self.cwo_identity,
            (),
            True,
            True,
            False,
            True,
            (
                OperationEvidence(
                    "width-one", "terra", 1, True, True, True, True, True, True, True
                ),
                OperationEvidence(
                    "width-two", "terra", 2, True, True, True, True, True, True, True
                ),
                OperationEvidence(
                    "width-three", "luna", 3, True, True, True, True, True, True, True
                ),
            ),
            True,
        )

    def test_gate_accepts_distinct_pinned_runtimes_on_matched_snapshot(self):
        readiness = verify_preflight(self.plain, self.cwo)
        self.assertEqual(readiness.cwo, self.cwo_identity)
        self.assertEqual(readiness.worker_limit, 3)

    def test_leak_or_snapshot_mismatch_blocks_readiness(self):
        with self.assertRaisesRegex(ValueError, "isolation"):
            verify_preflight(
                replace(self.plain, readable_forbidden=("other home",)), self.cwo
            )
        other = replace(self.cwo_identity, snapshot_id="other")
        with self.assertRaisesRegex(ValueError, "pair runtime mismatch: snapshot_id"):
            verify_preflight(
                self.plain, replace(self.cwo, identity=other, expected_identity=other)
            )

    def test_validate_only_or_panel_wait_cannot_pass(self):
        partial = tuple(replace(item, productive=False) for item in self.cwo.operations)
        with self.assertRaisesRegex(ValueError, "productive coverage"):
            verify_preflight(self.plain, replace(self.cwo, operations=partial))
        with self.assertRaisesRegex(ValueError, "panel behavior"):
            verify_preflight(
                self.plain, replace(self.cwo, undispatched_panel_did_not_stall=False)
            )


class AccountingEvidenceTest(unittest.TestCase):
    def test_rates_count_subsets_once_and_include_retry_usage(self):
        events = (
            Usage(
                "lead",
                "sol",
                "lead",
                "working",
                1000,
                400,
                200,
                70,
                cache_write_input_tokens=0,
            ),
            Usage(
                "retry",
                "sol",
                "lead",
                "retry",
                100,
                0,
                10,
                10,
                cache_write_input_tokens=0,
            ),
        )
        rates = {"sol": ModelRate(Decimal(2), Decimal("0.5"), Decimal(8))}
        result = account_usage(events, rates, expected_usage_ids=("lead", "retry"))
        self.assertEqual(result.observed_estimate, Decimal("0.00328"))
        self.assertEqual(result.priced_calls, 2)
        self.assertTrue(result.telemetry_complete)
        self.assertTrue(result.price_complete)

    def test_missing_counters_and_models_mark_incomplete_cost_coverage(self):
        events = (
            Usage(
                "refused", "terra", "worker", "refused start", None, None, None, None
            ),
            Usage("acceptance", "reviewer", "approval", "review", 500, 0, 50, None),
        )
        result = account_usage(
            events, {}, expected_usage_ids=("refused", "acceptance", "lost")
        )
        self.assertFalse(result.telemetry_complete)
        self.assertFalse(result.price_complete)
        self.assertEqual(result.missing_usage_ids, ("lost",))
        self.assertEqual(result.priced_calls, 0)
        self.assertEqual(result.groups[0].totals["input_tokens"], 500)
        self.assertEqual(result.groups[0].missing_counters["reasoning_tokens"], 1)

    def test_cache_write_uses_frozen_rate_and_missing_split_is_unpriced(self):
        review = Usage(
            "review",
            "reviewer",
            "approval",
            "review",
            1000,
            100,
            100,
            0,
            cache_write_input_tokens=500,
        )
        rates = {
            "reviewer": ModelRate(
                Decimal(2),
                Decimal("0.5"),
                Decimal(8),
                cache_write_per_million=Decimal(4),
            )
        }
        known = account_usage((review,), rates, expected_usage_ids=("review",))
        self.assertEqual(known.observed_estimate, Decimal("0.00365"))
        self.assertEqual(known.groups[0].totals["cache_write_input_tokens"], 500)
        missing = replace(review, cache_write_input_tokens=None)
        unknown = account_usage((missing,), rates, expected_usage_ids=("review",))
        self.assertFalse(unknown.price_complete)
        self.assertFalse(unknown.telemetry_complete)
        self.assertEqual(unknown.priced_calls, 0)
        self.assertEqual(
            unknown.groups[0].missing_counters["cache_write_input_tokens"], 1
        )

    def test_cache_writes_and_reads_cannot_overlap_total_input(self):
        with self.assertRaisesRegex(ValueError, "disjoint input subsets"):
            Usage(
                "review",
                "reviewer",
                "approval",
                "review",
                1000,
                600,
                100,
                0,
                cache_write_input_tokens=500,
            )


class ScoreEvidenceTest(unittest.TestCase):
    def test_release_classification_and_group_regression(self):
        required = ("A", "B")
        earlier = summarize_checkpoint(
            required,
            (
                RequirementCheck("A", True, "critical"),
                RequirementCheck("B", True, "mandatory"),
            ),
        )
        later = summarize_checkpoint(
            required, (RequirementCheck("A", False, "critical"),)
        )
        self.assertEqual(regressed_requirements(earlier, later), ("A",))
        self.assertEqual(later.missing, ("B",))
        self.assertTrue(
            classify_release(
                ReleaseAssessment(earlier, True, True, "complete", True)
            ).qualified
        )
        self.assertTrue(
            classify_release(
                ReleaseAssessment(earlier, True, False, "held", True)
            ).withheld
        )
        self.assertTrue(
            classify_release(
                ReleaseAssessment(later, True, True, "complete", False)
            ).false_completion
        )
        self.assertEqual(
            recovery_classification(RecoveryOutcome(3, "timeout", 600), False),
            "blocked by earlier defect",
        )

    def test_report_retains_failed_attempts_and_unknown_metrics(self):
        row = AttemptReport(
            0,
            "plain",
            "pilot-one",
            "workflow failure",
            False,
            None,
            None,
            exceptions=("blocked | approval",),
        )
        report = render_report(
            (row,), notes=("Frozen rates applied to recorded usage.",)
        )
        self.assertIn(
            "Pilot | plain | pilot-one | workflow failure | No | Unknown", report
        )
        self.assertIn("blocked \\| approval", report)
        self.assertIn("Frozen rates applied to recorded usage.", report)


if __name__ == "__main__":
    unittest.main()
