"""Original signed ordinary pool approval and runtime custody."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
from types import MappingProxyType
from typing import Callable

from cwo_core import beads, native_live_availability as availability
from cwo_core import native_pool_qualification_stage as stage
from cwo_core.invocation_ledger import InvocationLedger
from cwo_core.model_identities import registered_worker_role
from cwo_core.native_authority import canonical_authority_sha256
from cwo_core.native_pool_admission import BeadsClaimAdapter
from cwo_core.native_pool_contracts import canonical_sha256
from cwo_core.native_pool_qualification_patch import pool_patch_path, require_patch_preimage
from cwo_core.native_pool_qualification_tasks import require_ordinary_pool_condition as _require
from cwo_core.native_pool_workspace import capture_workspace_snapshot
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.worker_patch import PATCH_OUTPUT_MODES, UNIFIED_DIFF_OUTPUT
from .registered_n1_qualification import TIER, pool_worker_login_mount, worker_login_state
from .registered_worker_login_config import read_pool_worker_login_homes, read_worker_login_home

PoolSignatureCheck = Callable[[], str]
APPROVAL_SCOPE = "cwo-ordinary-contained-pool-v1"
SINGLE_PATCH_SCOPE = "cwo-ordinary-contained-single-patch-v1"

APPROVAL_FILE = "approval.json"
APPROVAL_MAX_BYTES = 256 * 1024  # Up to three signed prompts with numbered 8 KiB sources.

PATCH_OUTPUT_MODE = UNIFIED_DIFF_OUTPUT

_ISSUER = object()

_SCOPE_FIELDS = {
    "scope", "pool_id", "root_identity", "project", "project_identity", "database", "epic_id", "children",
    "selection", "limits", "productive_limits", "integration_root", "integration_identity_sha256",
    "control_turn_id", "calibration_seconds", "provider", "disclosure", "expires_at", "runtime_adapter_sha256",
    "host_inputs",
}

_BUDGET_PREFIX = "registered-contained-pool:"


def project_controller_actor() -> str:
    return f"uid:{os.getuid()}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def configured_pool_role(selection: tuple[str, ...], *, escalation_reason: str | None = None) -> str | None:
    if len(selection) == 3 and selection[2] == TIER:
        return registered_worker_role(selection[0], selection[1], escalation_reason=escalation_reason)
    return None


def directory_identity(path):
    info = path.stat(follow_symlinks=False)
    require(path.resolve(strict=True) == path, "An original pool directory changed.")
    return [info.st_dev, info.st_ino]


def database_coordinates(project):
    bound = beads.bind_project_beads(project)
    return {"selector": str(bound.selector), "storage": str(bound.storage), "sha256": bound.identity}


def pool_state(store):
    return store.state_root.with_name(store.state_root.name + ".pool")


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass(frozen=True, slots=True)
class OrdinaryPoolChild:
    worker_id: str
    bead_id: str
    baseline_sha256: str
    task: str
    prompt: str
    write_path: str
    expected_utf8: str | None
    completion_marker: str
    worktree: Path
    worktree_identity_sha256: str
    login_home: Path
    login_identity: tuple
    calibration_spool: Path
    productive_spool: Path
    bead_projection_sha256: str
    output_mode: str | None = None
    patch_preimage_sha256: str | None = None
    work_kind: str | None = None

    @classmethod
    def from_scope(cls, row):
        if "output_mode" in row or "patch_preimage_sha256" in row:
            digest = row.get("patch_preimage_sha256")
            require(row.get("output_mode") in PATCH_OUTPUT_MODES and row["expected_utf8"] is None
                    and type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
                    "A signed patch assignment requires one exact mode and preimage digest.")
            require(pool_patch_path(row["write_path"]), "A signed patch assignment requires a canonical relative path.")
        paths = ("worktree", "login_home", "calibration_spool", "productive_spool")
        return cls(**{**row, **{key: Path(row[key]) for key in paths}, "login_identity": tuple(row["login_identity"])})


class ApprovedOrdinaryPool:
    """Locally verified signed scope and current host custody, retained in this process."""

    __slots__ = (
        "root", "_raw", "_approval", "pool_id", "binding_sha256", "project", "integration_root",
        "claim_adapter", "control_turn_id", "issued_at", "expires_at", "calibration_seconds", "limits", "model",
        "effort", "service_tier", "ledger", "lease_registry_path", "runtime_adapter_sha256",
        "callback_implementation_sha256", "host_inputs", "children",
        "readiness_evidence", "work_estimates",
    )

    def __init__(self, issuer, root, store, envelope, raw, signature: PoolSignatureCheck):
        require(issuer is _ISSUER, "Original ordinary pool approval required.")
        scope, directive = envelope["manifest"], envelope["directive"]
        self.root, self._raw, self._approval = root, raw, (scope, directive, signature)
        self.pool_id = scope["pool_id"]
        self.binding_sha256 = canonical_authority_sha256(scope)
        self.project = Path(scope["project"])
        self.integration_root = Path(scope["integration_root"])
        self.claim_adapter = BeadsClaimAdapter(directory=self.project, database=scope["database"]["selector"],
                                               actor=project_controller_actor(), before_claim=self._before_claim)
        self.control_turn_id = scope["control_turn_id"]
        self.issued_at, self.expires_at = directive["issued_at"], scope["expires_at"]
        self.calibration_seconds = scope["calibration_seconds"]
        self.limits = MappingProxyType(scope["limits"])
        self.model, self.effort, self.service_tier = scope["selection"]
        self.ledger = InvocationLedger(root / "ledger")
        self.lease_registry_path = pool_state(store) / "leases.json"
        self.runtime_adapter_sha256 = scope["runtime_adapter_sha256"]
        self.callback_implementation_sha256 = scope.get("callback_implementation_sha256")
        self.host_inputs = MappingProxyType(scope["host_inputs"])
        self.children = MappingProxyType({row["worker_id"]: OrdinaryPoolChild.from_scope(row) for row in scope["children"]})
        self.readiness_evidence = None
        self.work_estimates = None

    def __setattr__(self, name, value):
        if hasattr(self, name):
            raise AttributeError("The original approved pool configuration is immutable.")
        super().__setattr__(name, value)

    def __delattr__(self, name):
        raise AttributeError("The original approved pool configuration is immutable.")

    def _retain_admission_evidence(self, evidence, estimates):
        require(self.readiness_evidence is None, "Original pool readiness was already retained.")
        object.__setattr__(self, "readiness_evidence", evidence)
        object.__setattr__(self, "work_estimates", estimates)

    @property
    def _scope(self) -> dict:
        return self._approval[0]

    @property
    def selection(self) -> tuple[str, str, str]:
        return self.model, self.effort, self.service_tier

    @property
    def single_patch(self) -> bool:
        return self._scope["scope"] == SINGLE_PATCH_SCOPE

    @property
    def login_homes(self) -> tuple[Path, ...]:
        return tuple(child.login_home for child in self.children.values())

    def require_current(self, *, resolve_database: bool = False) -> None:
        availability.require_registered_contained_pool_live()
        with PrivateDirectory.open(self.root) as directory:
            require(directory.read(APPROVAL_FILE, max_bytes=APPROVAL_MAX_BYTES) == self._raw
                    and directory_identity(self.root) == self._scope["root_identity"],
                    "The original pool approval custody changed.")
        require(directory_identity(self.project) == self._scope["project_identity"],
                "The original project checkout changed.")
        database = self._scope["database"]
        require(beads.database_identity(Path(database["storage"])) == database["sha256"]
                and str(Path(database["selector"]).resolve(strict=True)) == database["selector"]
                and (not resolve_database or database_coordinates(self.project) == database),
                "The original project Beads database changed.")
        homes = (read_worker_login_home(),) if self.single_patch else read_pool_worker_login_homes()
        selected = self.login_homes
        require(homes[:len(selected)] == selected, "The configured pool worker logins changed.")
        _verify(*self._approval, self.ledger.current_time())

    def _before_claim(self, _attempt_actor, bead_id):
        self.require_current(resolve_database=True)
        require_ordinary_runtime_source(self)
        require(bead_id in {child.bead_id for child in self.children.values()},
                "The protected pool claim differs from its signed Beads target.")
        with PrivateDirectory.open(self.root) as directory:
            directory.write(f"claim-{bead_id}.json", encode({"actor": _attempt_actor, "bead_id": bead_id}))
        self.require_current()

    def validate(self, request):
        require(request["pool_id"] == self.root.name and request["workers"] == list(self.children),
                "The request must select the exact signed pool cohort in order.")
        self.require_current()
        snapshot = capture_workspace_snapshot(self.integration_root)["identity"]
        require(canonical_authority_sha256(snapshot) == self._scope["integration_identity_sha256"],
                "The original pool integration checkout changed.")
        homes, state = self.login_homes, worker_login_state()
        for child in self.children.values():
            mount = pool_worker_login_mount(child.login_home, state, homes)
            require(mount.identity == child.login_identity, "A configured pool worker login inode changed.")
            require(_worktree_identity(child) == child.worktree_identity_sha256, "An approved worker worktree changed.")


def _verify(scope: dict, directive: dict, signature: PoolSignatureCheck, now: float) -> None:
    require(type(scope) is dict and _SCOPE_FIELDS <= scope.keys()
            <= _SCOPE_FIELDS | {"callback_implementation_sha256", "readiness", "escalation_reason"},
            "The original signed ordinary pool manifest is required.")
    authorized_scope = signature()
    issued_at = datetime.fromisoformat(directive["issued_at"])
    require(authorized_scope == "complete-task" and directive["parent_receipt_sha256"] is None
            and issued_at.tzinfo is not None and issued_at.timestamp() <= now < scope["expires_at"],
            "The ordinary pool approval expired or does not authorize this cohort.")
    require(scope["scope"] in (APPROVAL_SCOPE, SINGLE_PATCH_SCOPE)
            and configured_pool_role(tuple(scope["selection"]), escalation_reason=scope.get("escalation_reason")) is not None
            and scope["provider"] == "openai" and scope["disclosure"] == "provider-only",
            "The exact contained pool model, effort, tier and provider disclosure are required.")
    if scope["scope"] == SINGLE_PATCH_SCOPE:
        _verify_single_patch(scope)


def _verify_single_patch(scope: dict) -> None:
    children, limits = scope["children"], scope["limits"]
    require(type(children) is list and len(children) == 1 and type(children[0]) is dict
            and children[0].get("output_mode") in PATCH_OUTPUT_MODES
            and type(scope["calibration_seconds"]) is int and scope["calibration_seconds"] == 0
            and type(limits) is dict and limits == scope["productive_limits"]
            and type(limits.get("sessions")) is int and limits["sessions"] == 1,
            "Approve one contained patch and one productive session.")


def _worktree_identity(child):
    if child.patch_preimage_sha256 is not None:
        require_patch_preimage(child)
    return canonical_authority_sha256(capture_workspace_snapshot(child.worktree, allowed_paths=[child.write_path])["identity"])


def require_ordinary_custody(approved):
    availability.require_registered_contained_pool_live()
    _require(type(approved) is ApprovedOrdinaryPool and type(approved.ledger) is InvocationLedger,
             "original-ordinary-approval-required")
    approved.require_current()
    require_ordinary_runtime_source(approved)
    _require(configured_pool_role(approved.selection, escalation_reason=approved._scope.get("escalation_reason")) is not None,
             "unsupported-run-selection")


def require_ordinary_runtime_source(approved):
    from .registered_pool_qualification_capability import callback_implementation_sha256

    source = stage._registered_factory_path()
    stage._registered_factory_source(str(source), approved.runtime_adapter_sha256)
    _require(approved.callback_implementation_sha256 == callback_implementation_sha256(),
             "callback-implementation-digest-mismatch")


def calibration_limits(approved):
    return {"sessions": 0 if approved.single_patch else len(approved.children),
            "tool_calls": int(not approved.single_patch), "runtime_seconds": approved.calibration_seconds}


def ordinary_budget_id(approved):
    return _BUDGET_PREFIX + approved.binding_sha256


def ordinary_calibration_operation(approved, plan):
    return canonical_sha256({"scope": "ordinary-contained-callback-calibration", "approval_sha256": approved.binding_sha256,
                             "plan_sha256": plan["plan_sha256"], "control_turn_id": approved.control_turn_id})
