from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from tests.test_run_native_pool_live_canaries import LIVE, TRANSPORT
from cwo_core.supervision import session_evidence as EVIDENCE


class NativeSessionArtifactPrivacyTests(unittest.TestCase):
    def test_r5_f5_held_route_fake_app_server_child_and_control_artifacts_are_private(self) -> None:
        self.enterContext(mock.patch.object(LIVE.live_availability, 'N1_LIVE_AVAILABLE', True))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process = mock.Mock()
            process.stdin = io.StringIO()
            process.stdout = io.StringIO()
            process.stderr = io.StringIO()
            fake_thread = mock.Mock()
            with mock.patch.dict(
                os.environ, {"CODEX_HOME": str(root / "codex-home")}
            ), mock.patch.object(
                TRANSPORT, "_codex_binary", return_value=root / "codex"
            ), mock.patch.object(
                TRANSPORT, "check_codex_capabilities"
            ), mock.patch.object(
                TRANSPORT.subprocess, "Popen", return_value=process
            ) as popen, mock.patch.object(
                LIVE.threading, "Thread", return_value=fake_thread
            ), mock.patch.object(
                LIVE.AppServer,
                "request",
                return_value=({"codexHome": str(root / "codex-home")}, 1.0),
            ), mock.patch.object(LIVE.AppServer, "notify"):
                LIVE.AppServer(executable=root / "codex", codex_home=root / "codex-home")
            self.assertEqual(popen.call_args.kwargs["umask"], 0o077)
            self.assertEqual(
                popen.call_args.kwargs["env"]["CODEX_HOME"], str(root / "codex-home")
            )

            control = root / "world-visible-parent" / "control.json"
            LIVE.write_private_artifact(control, {"accepted": True})
            self.assertEqual(stat.S_IMODE(control.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(control.parent.stat().st_mode), 0o700
            )


class Generation12RecoveryReadbackTests(unittest.TestCase):
    def test_recovered_empty_boundary_requires_the_exact_source_and_boundary(self) -> None:
        empty = LIVE.sha256_bytes(b"")
        source = "a" * 64
        classification = "exact-empty-pinned-source"
        telemetry = {
            "telemetry_type": EVIDENCE.CALIBRATION_READ_RECOVERY_TELEMETRY_TYPE,
            "version": 2,
            "policy": EVIDENCE.CALIBRATION_READ_RECOVERY_POLICY,
            "method": "thread/read",
            "code": -32603,
            "replacement_attempt_max": 1,
            "token_consumed": True,
            "replacement_attempt_count": 1,
            "phase": "materialization",
            "failed_callback_latency_ms": 137.0,
            "remaining_deadline_ms_before_scheduling": 3000,
            "remaining_deadline_ms_before_attempt": 2800,
            "attestation_observed_at_fault": False,
            "connection_epoch_sha256": "b" * 64,
            "prior_source_identity_sha256": source,
            "prior_boundary_sha256": empty,
            "fault_boundary_record_count": 0,
            "fault_boundary_byte_offset": 0,
            "fault_boundary_classification": classification,
            "pre_dispatch_boundary_classification": classification,
            "wire_dispatch_count": 1,
            "wire_request_id": 1,
            "wire_request_sha256": "c" * 64,
            "wire_response_correlation_sha256": "d" * 64,
            "post_read_boundary_sha256": "e" * 64,
            "post_read_boundary_record_count": 3,
            "post_read_boundary_byte_offset": 120,
            "workspace_monitoring_status": "unavailable-not-git",
            "workspace_baseline_sha256": None,
            "fault_workspace_sha256": None,
            "pre_dispatch_workspace_sha256": None,
            "post_read_workspace_sha256": None,
            "workspace_mutation_observed": False,
            "transport_outcome": "response-correlated",
            "outcome": "recovered",
        }
        for edge in ("pre_attempt", "pre_dispatch"):
            telemetry.update({f"{edge}_source_identity_sha256": source, f"{edge}_boundary_sha256": empty,
                              f"{edge}_boundary_record_count": 0, f"{edge}_boundary_byte_offset": 0})
        validate = EVIDENCE.validate_calibration_read_recovery_telemetry
        self.assertEqual(validate(LIVE.seal_artifact(telemetry, "telemetry_sha256")), [])

        for changes, expected in (
            ({"pre_attempt_source_identity_sha256": None},
             {"read-recovery-pre-attempt-source-changed", "read-recovery-empty-pre-attempt-boundary-invalid"}),
            ({"prior_source_identity_sha256": None}, {"read-recovery-empty-fault-boundary-invalid"}),
            ({"pre_attempt_boundary_record_count": 1, "pre_attempt_boundary_byte_offset": 1,
              "pre_attempt_boundary_sha256": "f" * 64}, {"read-recovery-pre-attempt-boundary-changed"}),
        ):
            with self.subTest(changes=changes):
                tampered = LIVE.seal_artifact({**telemetry, **changes}, "telemetry_sha256")
                self.assertLessEqual(expected, set(validate(tampered)))


if __name__ == "__main__":
    unittest.main()
