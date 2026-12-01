"""Check evaluator-recorded isolation and productive route evidence."""

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from .identity import is_digest

Arm = Literal["plain", "cwo"]


@dataclass(frozen=True)
class RuntimeIdentity:
    snapshot_id: str
    runtime_sha256: str
    source_sha256: str
    dependencies_sha256: str
    resources_sha256: str
    roster_sha256: str
    tools_sha256: str

    def __post_init__(self) -> None:
        if not self.snapshot_id.strip():
            raise ValueError("a snapshot identity is required")
        for name, value in asdict(self).items():
            if name.endswith("_sha256") and not is_digest(value):
                raise ValueError(f"invalid runtime identity digest: {name}")


@dataclass(frozen=True)
class OperationEvidence:
    operation_id: str
    role: Literal["terra", "luna"]
    workers: int
    authorization: bool
    dedicated_login: bool
    productive: bool
    settled: bool
    cleaned_up: bool
    integrated: bool
    accepted: bool

    @property
    def complete(self) -> bool:
        fields = asdict(self)
        flags = (
            value
            for name, value in fields.items()
            if name not in {"operation_id", "role", "workers"}
        )
        return bool(self.operation_id) and all(value is True for value in flags)


@dataclass(frozen=True)
class ArmPreflight:
    arm: Arm
    identity: RuntimeIdentity
    expected_identity: RuntimeIdentity
    readable_forbidden: tuple[str, ...]
    isolation_probes_complete: bool
    fresh_transcript_isolation: bool
    provider_only_egress: bool
    normal_tools_productive: bool
    operations: tuple[OperationEvidence, ...] = ()
    undispatched_panel_did_not_stall: bool = False


@dataclass(frozen=True)
class ReadyPair:
    plain: RuntimeIdentity
    cwo: RuntimeIdentity
    worker_limit: int


def verify_runtime_identity(
    expected: RuntimeIdentity, observed: RuntimeIdentity
) -> None:
    actual = asdict(observed)
    differences = [
        name for name, value in asdict(expected).items() if actual[name] != value
    ]
    if differences:
        raise ValueError(f"runtime identity mismatch: {', '.join(differences)}")


def _verify_arm(evidence: ArmPreflight, arm: Arm) -> None:
    if evidence.arm != arm:
        raise ValueError(f"expected evidence for the {arm} arm")
    verify_runtime_identity(evidence.expected_identity, evidence.identity)
    if evidence.readable_forbidden or evidence.isolation_probes_complete is not True:
        raise ValueError(f"{arm} isolation probe failed or is incomplete")
    if evidence.fresh_transcript_isolation is not True:
        raise ValueError(f"{arm} fresh transcript isolation is unverified")
    if evidence.normal_tools_productive is not True:
        raise ValueError(f"{arm} normal tool preflight is incomplete")


def _verify_cwo_operations(evidence: ArmPreflight, worker_limit: int) -> None:
    operations = evidence.operations
    if len({item.operation_id for item in operations}) != len(operations):
        raise ValueError("CWO preflight operation identities must be distinct")
    if any(
        item.role not in {"terra", "luna"}
        or type(item.workers) is not int
        or not 1 <= item.workers <= worker_limit
        for item in operations
    ):
        raise ValueError("CWO preflight used an unconfigured role or width")
    covered = {item.workers for item in operations if item.complete}
    roles = {item.role for item in operations if item.complete}
    if covered != set(range(1, worker_limit + 1)) or roles != {"terra", "luna"}:
        raise ValueError(
            "native route not ready: productive coverage of roles and widths is incomplete"
        )
    if len(operations) < 2 or not all(item.complete for item in operations[-2:]):
        raise ValueError(
            "native route not ready: productive continuation is unverified"
        )
    if evidence.undispatched_panel_did_not_stall is not True:
        raise ValueError(
            "native route not ready: undispatched panel behavior is unverified"
        )


def verify_preflight(
    plain: ArmPreflight, cwo: ArmPreflight, *, worker_limit: int = 3
) -> ReadyPair:
    if type(worker_limit) is not int or not 1 <= worker_limit <= 3:
        raise ValueError("worker limit must be between one and three")
    _verify_arm(plain, "plain")
    _verify_arm(cwo, "cwo")
    names = ("snapshot_id", "dependencies_sha256", "resources_sha256", "roster_sha256")
    differences = [
        name
        for name in names
        if getattr(plain.identity, name) != getattr(cwo.identity, name)
    ]
    if differences:
        raise ValueError(f"pair runtime mismatch: {', '.join(differences)}")
    _verify_cwo_operations(cwo, worker_limit)
    return ReadyPair(plain.identity, cwo.identity, worker_limit)


def _read_evidence(path: Path) -> ArmPreflight:
    source = json.loads(path.read_text())
    return ArmPreflight(
        **(
            source
            | {
                "identity": RuntimeIdentity(**source["identity"]),
                "expected_identity": RuntimeIdentity(**source["expected_identity"]),
                "readable_forbidden": tuple(source["readable_forbidden"]),
                "operations": tuple(
                    OperationEvidence(**item) for item in source.get("operations", ())
                ),
            }
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plain", type=Path)
    parser.add_argument("cwo", type=Path)
    parser.add_argument("--worker-limit", default=3, type=int)
    args = parser.parse_args()
    ready = verify_preflight(
        _read_evidence(args.plain),
        _read_evidence(args.cwo),
        worker_limit=args.worker_limit,
    )
    print(json.dumps(asdict(ready), sort_keys=True))


if __name__ == "__main__":
    main()
