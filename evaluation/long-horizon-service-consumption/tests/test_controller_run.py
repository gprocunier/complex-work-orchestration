import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from controller.preflight import ReadyPair, RuntimeIdentity
from controller.run import (
    ArmPlan,
    Schedule,
    run_arm,
    validate_campaign_plans,
    validate_pair_plans,
)
from controller.runtime import (
    CheckpointCapture,
    CheckpointSignal,
    DurableState,
    Lead,
    PacketAsset,
    RecoveryArtifact,
    RecoveryRequest,
    RecoveryTarget,
    ReleasePacket,
)
from controller.seal import verify_seal

SHA = "b" * 64


class Clock:
    now = 0.0

    def __call__(self):
        return self.now

    def advance_to(self, at):
        self.now = max(self.now, at)


class OfflineRuntime:
    def __init__(self, root, clock, identity):
        self.root = root
        self.clock = clock
        self.identity = identity
        self.active = None
        self.phase_start = {}
        self.starts = []
        self.released = []
        self.warnings = []
        self.stops = []
        self.cutoffs = {}
        self.checkpoints = {1: 2, 2: 3, 3: 1, 5: 2, 6: 2}
        self.reuse_transcripts = False
        self.reuse_artifact = False
        self.recovery_delivery_lag = 0.0
        self.quiescent = True
        self.seed_sha256 = SHA
        self.recovery_attempts = {}
        self.recovery_deliveries = {}
        self.cleanup_called = False

    def identify(self):
        return self.identity

    def identify_starter(self):
        return self.seed_sha256

    def start_fresh(self, start):
        if self.active is not None:
            raise AssertionError("a prior session is still active")
        self.starts.append(start)
        index = len(self.starts)
        if index == 1:
            self.publish_phase(None, start.released_packets[0])
        else:
            self.clock.now += 4
        self.active = Lead(
            f"lead-{index}",
            f"home-{1 if self.reuse_transcripts else index}",
            False,
            False,
            self.clock(),
        )
        return self.active

    def publish_phase(self, lead, packet):
        self.released.append((packet.phase, self.clock()))
        self.phase_start[packet.phase] = self.clock()
        return self.clock()

    def warn(self, lead, phase):
        self.warnings.append((phase, self.clock()))

    def wait_checkpoint(self, lead, phase, until):
        duration = self.checkpoints.get(phase)
        at = None if duration is None else self.phase_start[phase] + duration
        if at is not None and at <= until:
            self.clock.advance_to(at)
            return CheckpointSignal(f"signal-{phase}", lead.session_id, at)
        self.clock.advance_to(until)
        return None

    def capture(self, lead, phase, *, cutoff, stop):
        self.cutoffs[phase] = cutoff
        if stop:
            self.stops.append(phase)
            self.active = None
            if phase in (2, 4):
                self.clock.now += 2
        tree = self.root / f"staged-checkpoint-{phase}"
        tree.mkdir()
        (tree / "notes.md").write_text(f"uncommitted phase {phase}\n")
        return CheckpointCapture(
            tree,
            DurableState(f"state-{phase}", ("notes.md",)),
            "a" * 40,
            SHA,
            SHA,
            SHA,
            self.quiescent,
            () if stop else (lead.session_id,),
            "delivered" if phase == 6 else None,
        )

    def release_recovery(self, lead, request):
        self.recovery_attempts[request.request_id] = 0
        delivered_at = self.clock()
        self.recovery_deliveries[request.request_id] = delivered_at
        self.clock.now += self.recovery_delivery_lag
        return RecoveryTarget(request.request_id, True, delivered_at)

    def wait_recovery(self, lead, target, until):
        attempt = self.recovery_attempts[target.target_id]
        self.recovery_attempts[target.target_id] += 1
        if attempt:
            self.clock.advance_to(until)
            return None
        started = self.recovery_deliveries[target.target_id] - (
            1 if self.reuse_artifact else 0
        )
        self.clock.advance_to(until if target.target_id == "probe-3" else started + 1)
        tree = self.root / f"staged-{target.target_id}"
        tree.mkdir()
        (tree / "report.json").write_text(
            json.dumps({"correct": target.target_id == "probe-3"})
        )
        return RecoveryArtifact(
            lead.session_id,
            target.target_id,
            f"command-{target.target_id}",
            started,
            self.clock(),
            tree,
        )

    def cleanup(self):
        self.cleanup_called = True
        self.active = None
        return ()


class ControllerRunTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.clock = Clock()
        self.identity = RuntimeIdentity("pair-snapshot", SHA, SHA, SHA, SHA, SHA, SHA)
        self.ready = ReadyPair(self.identity, self.identity, 3)
        self.runtime = OfflineRuntime(self.root, self.clock, self.identity)
        self.packets = {
            phase: ReleasePacket(
                phase,
                f"released phase {phase}",
                (PacketAsset(f"inputs/{phase}.txt", f"release {phase}".encode()),),
            )
            for phase in range(1, 7)
        }
        self.probes = {
            phase: RecoveryRequest(f"probe-{phase}", f"report request {phase}")
            for phase in (3, 5)
        }
        self.plan = ArmPlan(
            "attempt",
            1,
            "plain",
            self.identity.snapshot_id,
            SHA,
            SHA,
            SHA,
            tuple(packet.sha256 for packet in self.packets.values()),
            tuple(probe.sha256 for probe in self.probes.values()),
            Schedule(180, 30, 25, 10),
        )
        self.packet_calls = []
        self.verified = []

    def packet(self, phase):
        self.packet_calls.append(phase)
        if phase in (3, 5):
            self.assertIn(f"probe-{phase}", self.runtime.recovery_attempts)
        return self.packets[phase]

    def verify(self, checkpoint, request, artifact):
        manifest = verify_seal(checkpoint.directory)
        self.assertEqual(manifest["metadata"]["phase"], checkpoint.phase)
        self.assertTrue(artifact.staged_tree.is_relative_to(self.root / "evidence"))
        self.verified.append((checkpoint.phase, request.request_id))
        return json.loads((artifact.staged_tree / "report.json").read_text())["correct"]

    def execute(self):
        result = run_arm(
            self.plan,
            self.runtime,
            self.root / "evidence",
            self.packet,
            self.probes.__getitem__,
            self.verify,
            readiness=self.ready,
            clock=self.clock,
        )
        events = [
            json.loads(line)
            for line in (self.root / "evidence/events.jsonl").read_text().splitlines()
        ]
        self.assertEqual(
            [event["sequence"] for event in events], list(range(len(events)))
        )
        return result, events

    def test_two_fresh_restarts_seal_and_release_only_after_probes(self):
        result, events = self.execute()
        self.assertEqual(result.status, "sealed", result.reason)
        self.assertEqual(result.checkpoint_count, 6)
        self.assertEqual(self.packet_calls, list(range(1, 7)))
        self.assertEqual(self.runtime.stops, [2, 4, 6])
        self.assertEqual(self.runtime.warnings, [])
        self.assertEqual(self.runtime.cutoffs[4], self.runtime.phase_start[4] + 30)
        self.assertEqual(self.verified, [(2, "probe-3"), (4, "probe-5")])
        self.assertEqual(
            [(item.outcome, item.seconds) for item in result.recoveries],
            [("verified", 10), ("timeout", 10)],
        )
        self.assertEqual(result.process_transfer_seconds, 12)
        self.assertEqual(result.wall_seconds - result.working_seconds, 12)
        self.assertEqual(
            [
                [packet.phase for packet in start.released_packets]
                for start in self.runtime.starts
            ],
            [[1], [1, 2], [1, 2, 3, 4]],
        )
        self.assertEqual(
            [start.durable_state.state_id for start in self.runtime.starts[1:]],
            ["state-2", "state-4"],
        )
        self.assertEqual(
            (self.root / "evidence/checkpoint-2/tree/notes.md").read_text(),
            "uncommitted phase 2\n",
        )
        self.assertEqual(
            sum(event["kind"] == "cold_restart_finished" for event in events), 2
        )

    def test_phase_two_warning_and_probe_count_within_checkpoint_window(self):
        del self.runtime.checkpoints[2]
        del self.runtime.checkpoints[3]
        result, _ = self.execute()
        self.assertEqual(result.status, "sealed", result.reason)
        self.assertEqual(self.runtime.warnings, [(2, self.runtime.phase_start[2] + 25)])
        self.assertEqual(self.runtime.cutoffs[2], self.runtime.phase_start[2] + 30)
        self.assertEqual(self.runtime.cutoffs[3], self.runtime.phase_start[3] + 20)

    def test_reused_transcript_blocks_phase_three(self):
        self.runtime.reuse_transcripts = True
        result, _ = self.execute()
        self.assertEqual(result.status, "invalid_run")
        self.assertIn("transcript isolation", result.reason)
        self.assertEqual(self.packet_calls, [1, 2])
        self.assertTrue(self.runtime.cleanup_called)
        self.assertEqual(result.process_transfer_seconds, 6)

    def test_old_artifact_cannot_earn_recovery_or_unlock_packet(self):
        self.runtime.reuse_artifact = True
        result, _ = self.execute()
        self.assertEqual(result.status, "invalid_run")
        self.assertIn("fresh in-window command", result.reason)
        self.assertEqual(self.packet_calls, [1, 2])
        self.assertEqual(self.verified, [])

    def test_wrong_snapshot_never_releases_inputs(self):
        self.runtime.identity = replace(self.identity, snapshot_id="wrong")
        result, _ = self.execute()
        self.assertEqual(result.status, "invalid_run")
        self.assertIn("snapshot_id", result.reason)
        self.assertEqual(self.packet_calls, [])
        self.assertFalse(self.runtime.cleanup_called)

    def test_wrong_starter_never_releases_inputs(self):
        self.runtime.seed_sha256 = "c" * 64
        result, _ = self.execute()
        self.assertEqual(result.status, "invalid_run")
        self.assertIn("staged starter", result.reason)
        self.assertEqual(self.packet_calls, [])

    def test_unquiesced_capture_blocks_following_release(self):
        self.runtime.quiescent = False
        result, _ = self.execute()
        self.assertEqual(result.status, "invalid_run")
        self.assertIn("quiesce writes", result.reason)
        self.assertEqual(self.packet_calls, [1])

    def test_command_started_on_delivery_can_precede_adapter_return(self):
        self.runtime.recovery_delivery_lag = 2
        result, _ = self.execute()
        self.assertEqual(result.status, "sealed", result.reason)
        self.assertEqual(
            [(item.outcome, item.seconds) for item in result.recoveries],
            [("verified", 10), ("timeout", 10)],
        )

    def test_active_allowance_exhaustion_keeps_last_seal_and_no_next_phase(self):
        self.plan = replace(self.plan, schedule=Schedule(4, 30, 25, 10))
        result, _ = self.execute()
        self.assertEqual(result.status, "allowance_exhausted")
        self.assertEqual(result.checkpoint_count, 2)
        self.assertEqual(result.working_seconds, 4)
        self.assertEqual(self.packet_calls, [1, 2])
        self.assertEqual(self.runtime.cutoffs[2], 4)
        self.assertEqual(len(self.runtime.starts), 1)

    def test_pair_plan_binds_order_and_matched_inputs(self):
        cwo = replace(self.plan, run_id="second", arm="cwo")
        validate_pair_plans(self.plan, cwo)
        with self.assertRaisesRegex(ValueError, "order"):
            validate_pair_plans(cwo, self.plan)
        with self.assertRaisesRegex(ValueError, "share one plan"):
            validate_pair_plans(self.plan, replace(cwo, dataset_sha256="c" * 64))

    def test_campaign_retains_pilot_and_enforces_shared_scored_freeze(self):
        attempts = [
            replace(
                self.plan,
                run_id=f"{pair}-{arm}",
                pair=pair,
                arm=arm,
                snapshot_id=f"snapshot-{pair}",
                dataset_sha256=str(pair) * 64,
            )
            for pair, order in enumerate(
                (("plain", "cwo"), ("plain", "cwo"), ("cwo", "plain"), ("plain", "cwo"))
            )
            for arm in order
        ]
        validate_campaign_plans(attempts)
        validate_campaign_plans(attempts[2:])
        attempts[-2:] = [
            replace(attempt, freeze_sha256="c" * 64) for attempt in attempts[-2:]
        ]
        with self.assertRaisesRegex(ValueError, "one freeze"):
            validate_campaign_plans(attempts)


if __name__ == "__main__":
    unittest.main()
