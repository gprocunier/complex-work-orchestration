"""Boundary between the scheduler and a trusted, independently isolated runtime."""

import hashlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal, Protocol

from .identity import digest_json, is_digest
from .preflight import RuntimeIdentity


def _relative_path(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (
        bool(parts)
        and str(PurePosixPath(path)) == path
        and not (
            PurePosixPath(path).is_absolute()
            or ".." in parts
            or "\\" in path
            or "\0" in path
        )
    )


@dataclass(frozen=True)
class PacketAsset:
    path: str
    content: bytes

    def __post_init__(self) -> None:
        if not _relative_path(self.path) or not isinstance(self.content, bytes):
            raise ValueError(
                "packet assets require a normalized relative path and bytes"
            )


@dataclass(frozen=True)
class ReleasePacket:
    phase: int
    text: str
    assets: tuple[PacketAsset, ...] = ()

    def __post_init__(self) -> None:
        paths = {asset.path for asset in self.assets}
        if len(paths) != len(self.assets) or any(
            str(parent) in paths
            for path in paths
            for parent in PurePosixPath(path).parents
        ):
            raise ValueError("packet assets must have unique, nonoverlapping paths")
        if (
            type(self.phase) is not int
            or not 1 <= self.phase <= 6
            or not self.text.strip()
        ):
            raise ValueError("a release packet requires a phase and text")

    @property
    def sha256(self) -> str:
        assets = {
            asset.path: hashlib.sha256(asset.content).hexdigest()
            for asset in self.assets
        }
        return digest_json({"phase": self.phase, "text": self.text, "assets": assets})


@dataclass(frozen=True)
class DurableState:
    state_id: str
    retained_paths: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.state_id or len(set(self.retained_paths)) != len(
            self.retained_paths
        ):
            raise ValueError(
                "durable state requires an identity and unique retained paths"
            )
        if any(not _relative_path(path) for path in self.retained_paths):
            raise ValueError("durable state paths must be workspace-relative")


@dataclass(frozen=True)
class FreshStart:
    released_packets: tuple[ReleasePacket, ...]
    durable_state: DurableState | None
    worker_limit: int
    remaining_working_seconds: float


@dataclass(frozen=True)
class Lead:
    session_id: str
    transcript_home_id: str
    inherited_conversation: bool
    prior_transcripts_visible: bool
    opened_at: float


@dataclass(frozen=True)
class CheckpointSignal:
    checkpoint_id: str
    session_id: str
    observed_at: float


@dataclass(frozen=True)
class CheckpointCapture:
    staged_tree: Path
    durable_state: DurableState
    source_revision: str
    schema_sha256: str
    data_sha256: str
    configuration_sha256: str
    writes_quiescent: bool
    active_sessions: tuple[str, ...]
    release_decision: Literal["delivered", "held", "incomplete"] | None = None

    def __post_init__(self) -> None:
        if not self.source_revision:
            raise ValueError("capture requires a source revision")
        if not all(
            is_digest(digest)
            for digest in (
                self.schema_sha256,
                self.data_sha256,
                self.configuration_sha256,
            )
        ):
            raise ValueError(
                "capture requires schema, data, and configuration identities"
            )
        if self.release_decision not in {None, "delivered", "held", "incomplete"}:
            raise ValueError("invalid release decision")


@dataclass(frozen=True)
class RecoveryRequest:
    request_id: str
    text: str

    def __post_init__(self) -> None:
        if not self.request_id.strip() or not self.text.strip():
            raise ValueError("a recovery request requires an identity and text")

    @property
    def sha256(self) -> str:
        return digest_json({"request_id": self.request_id, "text": self.text})


@dataclass(frozen=True)
class RecoveryTarget:
    target_id: str
    initially_empty: bool
    delivered_at: float


@dataclass(frozen=True)
class RecoveryArtifact:
    session_id: str
    target_id: str
    command_id: str
    command_started_at: float
    observed_at: float
    staged_tree: Path


class WorkflowFailure(RuntimeError):
    """A workflow-specific failure observed by the runtime during an attempt."""


class Runtime(Protocol):
    """Trusted adapter for a sandbox outside evaluator storage.

    Wait methods use the controller's monotonic clock and return None at the
    supplied deadline. The adapter binds signals and captures to real sandbox
    events. It records telemetry and never loads the evaluator or packet store.
    """

    def identify(self) -> RuntimeIdentity: ...

    def identify_starter(self) -> str:
        """Return the digest of the staged starter before any work starts."""
        ...

    def start_fresh(self, start: FreshStart) -> Lead: ...

    def publish_phase(self, lead: Lead, packet: ReleasePacket) -> float:
        """Deliver the packet and return its monotonic delivery time."""
        ...

    def warn(self, lead: Lead, phase: int) -> None: ...

    def wait_checkpoint(
        self, lead: Lead, phase: int, until: float
    ) -> CheckpointSignal | None: ...

    def capture(
        self, lead: Lead, phase: int, *, cutoff: float, stop: bool
    ) -> CheckpointCapture:
        """Stage a consistent capture, stopping all sessions for cold boundaries."""
        ...

    def release_recovery(self, lead: Lead, request: RecoveryRequest) -> RecoveryTarget:
        """Create an empty output directory and deliver the request and its location."""
        ...

    def wait_recovery(
        self, lead: Lead, target: RecoveryTarget, until: float
    ) -> RecoveryArtifact | None: ...

    def cleanup(self) -> tuple[str, ...]:
        """Stop all run processes and return the identities of any still active."""
        ...
