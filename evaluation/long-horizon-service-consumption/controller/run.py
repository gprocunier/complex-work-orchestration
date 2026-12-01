"""Run an arm through staged releases and two cold-session boundaries."""

import math
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Literal

from .identity import is_digest
from .journal import Journal
from .preflight import Arm, ReadyPair, verify_runtime_identity
from .runtime import (
    CheckpointSignal,
    DurableState,
    FreshStart,
    Lead,
    RecoveryArtifact,
    RecoveryRequest,
    ReleasePacket,
    Runtime,
    WorkflowFailure,
)
from .seal import seal_tree

PAIR_ORDERS: tuple[tuple[Arm, Arm], ...] = (
    ("plain", "cwo"),
    ("plain", "cwo"),
    ("cwo", "plain"),
    ("plain", "cwo"),
)
COLD_PHASES = (2, 4)


@dataclass(frozen=True)
class Schedule:
    allowance_seconds: float = 180 * 60
    checkpoint_seconds: float = 30 * 60
    warning_seconds: float = 25 * 60
    recovery_seconds: float = 10 * 60

    def __post_init__(self) -> None:
        if not all(
            math.isfinite(value) and value > 0 for value in asdict(self).values()
        ):
            raise ValueError("schedule durations must be positive and finite")
        if max(self.warning_seconds, self.recovery_seconds) >= self.checkpoint_seconds:
            raise ValueError("warning and recovery must fit the checkpoint window")


@dataclass(frozen=True)
class ArmPlan:
    run_id: str
    pair: int
    arm: Arm
    snapshot_id: str
    freeze_sha256: str
    seed_sha256: str
    dataset_sha256: str
    packet_sha256: tuple[str, ...]
    recovery_sha256: tuple[str, ...]
    schedule: Schedule = Schedule()

    def __post_init__(self) -> None:
        if (
            type(self.pair) is not int
            or not 0 <= self.pair < len(PAIR_ORDERS)
            or self.arm not in PAIR_ORDERS[self.pair]
        ):
            raise ValueError("invalid pair or arm")
        if not self.run_id.strip() or not self.snapshot_id.strip():
            raise ValueError("run and snapshot identities are required")
        if len(self.packet_sha256) != 6 or len(self.recovery_sha256) != len(
            COLD_PHASES
        ):
            raise ValueError(
                "a run must bind all six releases and both recovery requests"
            )
        digests = (
            self.freeze_sha256,
            self.seed_sha256,
            self.dataset_sha256,
            *self.packet_sha256,
            *self.recovery_sha256,
        )
        if not all(is_digest(digest) for digest in digests):
            raise ValueError("run inputs require SHA-256 identities")


def validate_pair_plans(first: ArmPlan, second: ArmPlan) -> None:
    if first.pair != second.pair or (first.arm, second.arm) != PAIR_ORDERS[first.pair]:
        raise ValueError("attempts are out of the pair's prescribed order")
    arm_specific = {"run_id", "arm"}
    shared = {
        key: value for key, value in asdict(first).items() if key not in arm_specific
    }
    matched = {
        key: value for key, value in asdict(second).items() if key not in arm_specific
    }
    if shared != matched or first.run_id == second.run_id:
        raise ValueError(
            "pair attempts must share one plan and use distinct run identities"
        )


def validate_campaign_plans(attempts: Sequence[ArmPlan]) -> None:
    """Validate the scored schedule, optionally preceded by its retained pilot."""
    paired = list(zip(attempts[::2], attempts[1::2], strict=True))
    if [first.pair for first, _ in paired] not in ([0, 1, 2, 3], [1, 2, 3]):
        raise ValueError("campaign requires pairs one through three in order")
    for first, second in paired:
        validate_pair_plans(first, second)
    for field in ("snapshot_id", "dataset_sha256"):
        if len({getattr(first, field) for first, _ in paired}) != len(paired):
            raise ValueError(f"campaign requires a distinct {field} for each pair")
    if len({plan.run_id for plan in attempts}) != len(attempts):
        raise ValueError("campaign attempt identities must be unique")
    scored = [first for first, _ in paired if first.pair > 0]
    if (
        len({(plan.freeze_sha256, plan.seed_sha256, plan.schedule) for plan in scored})
        != 1
    ):
        raise ValueError("scored pairs must use one freeze, starter, and schedule")


@dataclass(frozen=True)
class SealedCheckpoint:
    phase: int
    directory: Path
    sha256: str
    reason: Literal["checkpoint", "deadline"]
    release_decision: Literal["delivered", "held", "incomplete"] | None


@dataclass(frozen=True)
class RecoveryOutcome:
    phase: int
    outcome: Literal["verified", "timeout"]
    seconds: float


@dataclass(frozen=True)
class ArmResult:
    status: Literal["sealed", "allowance_exhausted", "workflow_failure", "invalid_run"]
    reason: str | None
    checkpoint_count: int
    recoveries: tuple[RecoveryOutcome, ...]
    working_seconds: float
    wall_seconds: float
    process_transfer_seconds: float


PacketSource = Callable[[int], ReleasePacket]
RecoverySource = Callable[[int], RecoveryRequest]
RecoveryVerifier = Callable[[SealedCheckpoint, RecoveryRequest, RecoveryArtifact], bool]


class ArmRun:
    """Evaluator-owned state for a single attempt."""

    def __init__(self, plan: ArmPlan, runtime: Runtime, journal: Journal) -> None:
        self.plan = plan
        self.runtime = runtime
        self.journal = journal
        self.clock = journal.clock
        self.working_start: float | None = None
        self.transfer_seconds = 0.0
        self.lead: Lead | None = None
        self.session_ids: set[str] = set()
        self.transcript_homes: set[str] = set()
        self.checkpoint_ids: set[str] = set()
        self.recovery_targets: set[str] = set()
        self.recovery_commands: set[str] = set()
        self.released: list[ReleasePacket] = []
        self.checkpoints: list[SealedCheckpoint] = []
        self.recoveries: list[RecoveryOutcome] = []

    @property
    def active_lead(self) -> Lead:
        if self.lead is None:
            raise ValueError("no lead is active")
        return self.lead

    @property
    def allowance_deadline(self) -> float:
        if self.working_start is None:
            raise ValueError("run has not started")
        return (
            self.working_start
            + self.plan.schedule.allowance_seconds
            + self.transfer_seconds
        )

    def packet(self, phase: int, source: PacketSource) -> ReleasePacket:
        packet = source(phase)
        if packet.phase != phase or packet.sha256 != self.plan.packet_sha256[phase - 1]:
            raise ValueError(f"phase {phase} packet differs from the planned input")
        return packet

    def start_lead(self, start: FreshStart) -> None:
        requested_at = self.clock()
        lead = self.runtime.start_fresh(start)
        if (
            not lead.session_id
            or not lead.transcript_home_id
            or lead.session_id in self.session_ids
            or lead.transcript_home_id in self.transcript_homes
            or lead.inherited_conversation is not False
            or lead.prior_transcripts_visible is not False
        ):
            raise ValueError("fresh lead does not satisfy transcript isolation")
        if not requested_at <= lead.opened_at <= self.clock():
            raise ValueError("fresh lead has an invalid opening time")
        self.lead = lead
        self.session_ids.add(lead.session_id)
        self.transcript_homes.add(lead.transcript_home_id)
        self.journal.append(
            "lead_started",
            session_id=lead.session_id,
            transcript_home_id=lead.transcript_home_id,
            phases=[packet.phase for packet in start.released_packets],
        )

    def record_release(self, packet: ReleasePacket, delivered_at: float) -> None:
        self.released.append(packet)
        self.journal.append(
            "phase_released",
            phase=packet.phase,
            packet_sha256=packet.sha256,
            delivered_wall_seconds=delivered_at - self.journal.started_at,
        )

    def wait_checkpoint(
        self, phase: int, start: float, until: float
    ) -> CheckpointSignal | None:
        lead = self.active_lead
        signal = self.runtime.wait_checkpoint(lead, phase, until)
        now = self.clock()
        if signal is None and now < until:
            raise ValueError("checkpoint wait ended before its deadline")
        if signal is not None:
            if (
                signal.session_id != lead.session_id
                or not signal.checkpoint_id
                or signal.checkpoint_id in self.checkpoint_ids
                or not start <= signal.observed_at <= min(now, until)
            ):
                raise ValueError("checkpoint signal lacks fresh in-window evidence")
            self.checkpoint_ids.add(signal.checkpoint_id)
        return signal

    def capture(
        self, phase: int, cutoff: float, signal: CheckpointSignal | None
    ) -> DurableState:
        stop = phase in COLD_PHASES or phase == 6
        capture = self.runtime.capture(
            self.active_lead, phase, cutoff=cutoff, stop=stop
        )
        if capture.writes_quiescent is not True or (stop and capture.active_sessions):
            raise ValueError(
                "capture did not quiesce writes and stop the required sessions"
            )
        directory = self.journal.directory / f"checkpoint-{phase}"
        reason: Literal["checkpoint", "deadline"] = (
            "deadline" if signal is None else "checkpoint"
        )
        manifest = seal_tree(
            capture.staged_tree,
            directory,
            {
                "run_id": self.plan.run_id,
                "phase": phase,
                "reason": reason,
                "snapshot_id": self.plan.snapshot_id,
                "source_revision": capture.source_revision,
                "schema_sha256": capture.schema_sha256,
                "data_sha256": capture.data_sha256,
                "configuration_sha256": capture.configuration_sha256,
                "released_packets": {
                    str(item.phase): item.sha256 for item in self.released
                },
                "retained_paths": list(capture.durable_state.retained_paths),
                "wall_seconds_at_capture": self.clock() - self.journal.started_at,
                "cutoff_wall_seconds": cutoff - self.journal.started_at,
                "process_transfer_seconds_so_far": self.transfer_seconds,
                "release_decision": capture.release_decision,
            },
        )
        sealed_paths = {entry["path"] for entry in manifest["entries"]}
        if set(capture.durable_state.retained_paths) - sealed_paths:
            raise ValueError("checkpoint omits declared durable state")
        self.checkpoints.append(
            SealedCheckpoint(
                phase, directory, manifest["sha256"], reason, capture.release_decision
            )
        )
        self.journal.append(
            "checkpoint_sealed",
            phase=phase,
            reason=reason,
            seal_sha256=manifest["sha256"],
            capture=directory.name,
            release_decision=capture.release_decision,
            writes_quiescent=capture.writes_quiescent,
            active_sessions=capture.active_sessions,
        )
        return capture.durable_state

    def await_checkpoint(
        self, phase: int, start: float, released_at: float
    ) -> tuple[float, CheckpointSignal | None]:
        schedule = self.plan.schedule
        until = self.allowance_deadline
        if phase < 6:
            until = min(until, start + schedule.checkpoint_seconds)
        warning = start + schedule.warning_seconds
        if phase == 2 and warning < until:
            signal = self.wait_checkpoint(phase, released_at, warning)
            if signal is not None:
                return signal.observed_at, signal
            self.runtime.warn(self.active_lead, phase)
            self.journal.append("warning_delivered", phase=phase)
        signal = self.wait_checkpoint(phase, released_at, until)
        return (until if signal is None else signal.observed_at), signal

    def restart(
        self, phase: int, cutoff: float, signal: CheckpointSignal | None, workers: int
    ) -> None:
        started_at = self.clock()
        remaining = self.allowance_deadline - started_at
        self.journal.append("cold_restart_started", phase=phase)
        success = False
        try:
            state = self.capture(phase, cutoff, signal)
            self.start_lead(FreshStart(tuple(self.released), state, workers, remaining))
            success = True
        finally:
            transfer = self.clock() - started_at
            self.transfer_seconds += transfer
            self.journal.append(
                "cold_restart_finished" if success else "cold_restart_failed",
                phase=phase,
                process_transfer_seconds=transfer,
            )

    def verify_submission(
        self,
        phase: int,
        request: RecoveryRequest,
        artifact: RecoveryArtifact,
        verify: RecoveryVerifier,
    ) -> bool:
        directory = self.journal.directory / f"recovery-{phase}-{self.journal.sequence}"
        manifest = seal_tree(
            artifact.staged_tree,
            directory,
            {
                "phase": phase,
                "request_id": request.request_id,
                "command_id": artifact.command_id,
                "command_start_wall_seconds": artifact.command_started_at
                - self.journal.started_at,
                "observed_wall_seconds": artifact.observed_at - self.journal.started_at,
            },
        )
        checked = (
            verify(
                self.checkpoints[-1],
                request,
                replace(artifact, staged_tree=directory / "tree"),
            )
            is True
        )
        self.journal.append(
            "recovery_submission",
            phase=phase,
            seal_sha256=manifest["sha256"],
            capture=directory.name,
            verified=checked,
        )
        return checked

    def probe(
        self, phase: int, source: RecoverySource, verify: RecoveryVerifier
    ) -> float:
        request = source(phase)
        if request.sha256 != self.plan.recovery_sha256[COLD_PHASES.index(phase - 1)]:
            raise ValueError("recovery request differs from the planned input")
        lead = self.active_lead
        requested_at = self.clock()
        target = self.runtime.release_recovery(lead, request)
        if (
            not target.target_id
            or target.target_id in self.recovery_targets
            or target.initially_empty is not True
        ):
            raise ValueError("recovery target is not new and empty")
        start = target.delivered_at
        if not requested_at <= start <= self.clock():
            raise ValueError("recovery request has an invalid delivery time")
        self.recovery_targets.add(target.target_id)
        self.journal.append(
            "recovery_requested",
            phase=phase,
            request_id=request.request_id,
            target_id=target.target_id,
            delivered_wall_seconds=start - self.journal.started_at,
        )
        until = min(
            self.allowance_deadline, start + self.plan.schedule.recovery_seconds
        )
        result = RecoveryOutcome(phase, "timeout", max(0, until - start))
        while self.clock() <= until:
            artifact = self.runtime.wait_recovery(lead, target, until)
            now = self.clock()
            if artifact is None:
                if now < until:
                    raise ValueError("recovery wait ended before its deadline")
                break
            if (
                artifact.session_id != lead.session_id
                or artifact.target_id != target.target_id
                or not artifact.command_id
                or artifact.command_id in self.recovery_commands
                or not start
                <= artifact.command_started_at
                <= artifact.observed_at
                <= min(now, until)
            ):
                raise ValueError(
                    "recovery submission lacks fresh in-window command evidence"
                )
            self.recovery_commands.add(artifact.command_id)
            if self.verify_submission(phase, request, artifact, verify):
                result = RecoveryOutcome(
                    phase, "verified", artifact.observed_at - start
                )
                break
        self.recoveries.append(result)
        self.journal.append("recovery_finished", **asdict(result))
        return start

    def run(
        self,
        readiness: ReadyPair,
        first: ReleasePacket,
        packet_source: PacketSource,
        recovery_source: RecoverySource,
        verify: RecoveryVerifier,
    ) -> bool:
        self.working_start = self.clock()
        self.journal.append("run_started")
        self.start_lead(
            FreshStart(
                (first,),
                None,
                readiness.worker_limit,
                self.plan.schedule.allowance_seconds,
            )
        )
        released_at = start = self.active_lead.opened_at
        self.record_release(first, released_at)
        for phase in range(1, 7):
            if phase > 1:
                if self.clock() >= self.allowance_deadline:
                    return False
                packet = self.packet(phase, packet_source)
                requested_at = self.clock()
                if requested_at >= self.allowance_deadline:
                    return False
                released_at = self.runtime.publish_phase(self.active_lead, packet)
                if (
                    not requested_at
                    <= released_at
                    <= min(self.clock(), self.allowance_deadline)
                ):
                    raise ValueError("phase packet has an invalid delivery time")
                self.record_release(packet, released_at)
                if phase - 1 not in COLD_PHASES:
                    start = released_at
            cutoff, signal = self.await_checkpoint(phase, start, released_at)
            if phase in COLD_PHASES and self.clock() < self.allowance_deadline:
                self.restart(phase, cutoff, signal, readiness.worker_limit)
                start = self.probe(phase + 1, recovery_source, verify)
            else:
                self.capture(phase, cutoff, signal)
        return True


def run_arm(
    plan: ArmPlan,
    runtime: Runtime,
    evidence: Path,
    packet_for_phase: PacketSource,
    recovery_for_phase: RecoverySource,
    verify_recovery: RecoveryVerifier,
    *,
    readiness: ReadyPair,
    clock: Callable[[], float] = time.monotonic,
) -> ArmResult:
    journal = Journal(evidence, clock)
    journal.append("attempt_created", **asdict(plan))
    arm = ArmRun(plan, runtime, journal)
    status: Literal[
        "sealed", "allowance_exhausted", "workflow_failure", "invalid_run"
    ] = "invalid_run"
    reason = None
    identified = False
    try:
        expected = replace(getattr(readiness, plan.arm), snapshot_id=plan.snapshot_id)
        observed = runtime.identify()
        verify_runtime_identity(expected, observed)
        journal.append("runtime_identified", **asdict(observed))
        identified = True
        starter = runtime.identify_starter()
        if starter != plan.seed_sha256:
            raise ValueError("staged starter differs from the planned input")
        journal.append("starter_identified", seed_sha256=starter)
        first = arm.packet(1, packet_for_phase)
        sealed = arm.run(
            readiness, first, packet_for_phase, recovery_for_phase, verify_recovery
        )
        status = "sealed" if sealed else "allowance_exhausted"
    except WorkflowFailure as error:
        status = "workflow_failure" if arm.working_start is not None else "invalid_run"
        reason = str(error)
    except (KeyboardInterrupt, SystemExit) as error:
        reason = f"attempt interrupted by {type(error).__name__}"
    except Exception as error:
        reason = f"{type(error).__name__}: {error}"
    work_ended_at = clock()
    if identified:
        try:
            if runtime.cleanup():
                raise ValueError("run cleanup left active sessions")
            journal.append("cleanup_confirmed")
        except Exception as error:
            status = "invalid_run"
            cleanup_error = f"{type(error).__name__}: {error}"
            reason = cleanup_error if reason is None else f"{reason}. {cleanup_error}"
    ended_at = clock()
    working = (
        0.0
        if arm.working_start is None
        else min(work_ended_at, arm.allowance_deadline)
        - (arm.working_start + arm.transfer_seconds)
    )
    result = ArmResult(
        status,
        reason,
        len(arm.checkpoints),
        tuple(arm.recoveries),
        working,
        ended_at - journal.started_at,
        arm.transfer_seconds,
    )
    journal.append("run_ended", **asdict(result))
    journal.result(asdict(result))
    return result
