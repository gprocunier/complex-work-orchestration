"""Original signed ordinary pool approval and runtime custody."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import os
from pathlib import Path
import re
from types import MappingProxyType
from typing import Callable

from cwo_core import beads, host_records, manual_delivery, native_live_availability as availability
from cwo_core import native_pool_qualification_stage as stage
from cwo_core.beads_ready_set import contained_work_budget
from cwo_core.invocation_ledger import InvocationLedger
from cwo_core.model_identities import registered_worker_role
from cwo_core.native_authority import canonical_authority_sha256, canonical_json_text
from cwo_core.native_pool_admission import BeadsClaimAdapter
from cwo_core.native_pool_contracts import canonical_sha256
from cwo_core.native_pool_qualification_patch import PatchSourceRange, parse_patch_source_range, pool_patch_path, require_patch_preimage
from cwo_core.native_pool_qualification_tasks import require_ordinary_pool_condition as _require
from cwo_core.native_pool_workspace import capture_workspace_snapshot
from cwo_core.native_tool_isolation import READ_ONLY_TOOL_PROFILE
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.worker_findings import FINDINGS_REPORT, MAX_COMMAND_COUNT, MAX_REPORT_BYTES
from cwo_core.worker_patch import PATCH_OUTPUT_MODES, SECTION_REPLACEMENTS_OUTPUT, UNIFIED_DIFF_OUTPUT, WHOLE_FILE_OUTPUT
from cwo_core.worker_sections import Section, parse_sections
from .registered_n1_qualification import PoolExecutableSchemaCheck, TIER, pool_worker_login_mount, worker_login_state
from .registered_worker_login_config import read_pool_worker_login_homes, read_worker_login_home

PoolSignatureCheck = Callable[[], str]
APPROVAL_SCOPE = "cwo-ordinary-contained-pool-v1"
SINGLE_PATCH_SCOPE = "cwo-ordinary-contained-single-patch-v1"
SINGLE_FINDINGS_SCOPE = "cwo-ordinary-contained-single-findings-v1"
HOST_TOOL_SCOPE = 'cwo-ordinary-contained-host-tool-v1'
SINGLE_WORKER_SCOPES = (SINGLE_PATCH_SCOPE, SINGLE_FINDINGS_SCOPE)
FINDINGS_REVIEW_MODES = ("lead", "hand")
_FINDINGS_FIELDS = {"command_count_cap", "tool_profile", "report_max_bytes", "review_mode"}
_FOLLOW_UP_DISPATCHED = "findings_follow_up_dispatched"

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
    return canonical_json_text(value).encode("utf-8")


def require_findings_scope(row: dict) -> None:
    require(row.get("output_mode") == FINDINGS_REPORT and not {
        "output_path", "output_text", "write_path", "expected_utf8", "patch_preimage_sha256", "new_output", "tool_run", "source_range", "sections",
    } & row.keys(), "A findings report has no output path, text, or patch preimage.")
    cap = row.get("command_count_cap")
    require(type(cap) is int and 1 <= cap <= MAX_COMMAND_COUNT,
            f"Supply a findings command count cap from 1 to {MAX_COMMAND_COUNT}.")
    require(row.get("review_mode") in FINDINGS_REVIEW_MODES, "Choose lead or hand findings review.")
    require(row.get("work_kind") in ("tool-call", "parsing"), "A findings report requires work_kind tool-call or parsing.")
    require(row.get("tool_profile") == READ_ONLY_TOOL_PROFILE and type(row.get("report_max_bytes")) is int
            and row["report_max_bytes"] == MAX_REPORT_BYTES,
            "The findings report requires the exact read-only tool profile and report size limit.")


def _follow_up_event(follow_up: dict) -> dict[str, str]:
    slot = canonical_sha256([follow_up["original_review_sha256"], follow_up["attempt"]])
    return {"event_type": _FOLLOW_UP_DISPATCHED, "private_provenance_sha256": slot}


def require_follow_up_dispatch(store: host_records.HostRecordStore, follow_up: dict, approval_sha256: str) -> None:
    """Verify that this build owns the follow-up slot used by its paired run."""
    store.require_audit_event(**_follow_up_event(follow_up), subject_sha256=approval_sha256)


def _require_unused_follow_up(
    store: host_records.HostRecordStore, state: int, binding: dict[str, str],
    check_review: Callable[[list[dict]], None] | None,
) -> None:
    events = host_records.read_verified_host_audit(state, store.limits)
    if check_review is None:
        raise ValueError("The current source review is required for findings follow-up dispatch.")
    check_review(events)
    require(not any(manual_delivery._matches(event, **binding) for event in events),
            "This findings follow-up attempt was already dispatched.")


def record_execution_intent(
    approved: ApprovedOrdinaryPool, directory: PrivateDirectory, bead_ids: list[str],
    check_review: Callable[[list[dict]], None] | None = None, *, verify_selection: Callable[[], None] | None = None,
) -> None:
    """Consume a follow-up slot only when the signed approval reaches dispatch."""
    scope = approved._scope
    follow_up = scope["children"][0].get("findings_follow_up")
    intent = {"approval_sha256": approved.binding_sha256, "beads": bead_ids}
    binding = _follow_up_event(follow_up) if follow_up is not None and "paired_approval" not in scope else None
    store = approved._store
    if verify_selection is not None:
        # Check the follow-up before accessing its login and recheck it before consuming the slot.
        if binding is not None:
            with store._guarded_state(create=True) as (state, _):
                _require_unused_follow_up(store, state, binding, check_review)
        approved.require_current()
        verify_selection()
        approved.require_current()
    if binding is None:
        directory.write("execution-intent.json", encode(intent))
        return
    with store._guarded_state(create=True) as (state, lock):
        _require_unused_follow_up(store, state, binding, check_review)
        directory.write("execution-intent.json", encode(intent))
        manual_delivery._append(store, state, lock, **binding, subject_sha256=approved.binding_sha256)


def is_direct_single_findings(children: object, *, paired: bool = False) -> bool:
    """Identify a single worker reading the checkout without a tool handoff."""
    if paired or type(children) is not list or len(children) != 1:
        return False
    child = children[0]
    return (type(child) is dict and child.get("output_mode") == FINDINGS_REPORT
            and not {"tool_handoff", "tool_run", "findings_follow_up"} & child.keys())


def is_sol_high_findings(scope: dict, role: str | None) -> bool:
    """Recognize the findings escalation after resolving the approved worker role."""
    return (role == "sol" and scope.get("scope") == SINGLE_FINDINGS_SCOPE and scope["selection"][1] == "high"
            and is_direct_single_findings(scope["children"], paired="paired_approval" in scope))


def ordinary_assignment_budget(estimate: dict, *, command_count_cap: int | None = None) -> dict[str, int]:
    budget = contained_work_budget(estimate)
    if command_count_cap is not None:
        require(budget["tool_calls"] >= command_count_cap, "The findings tool call allowance must cover its command cap.")
        budget["mutations"] = 0
    return budget


@dataclass(frozen=True, slots=True)
class OrdinaryPoolChild:
    worker_id: str
    bead_id: str
    baseline_sha256: str
    task: str
    prompt: str
    write_path: str | None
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
    tool_profile: str | None = None
    command_count_cap: int | None = None
    report_max_bytes: int | None = None
    review_mode: str | None = None
    new_output: bool = False
    tool_handoff: dict | None = None
    tool_run: dict | None = None
    findings_follow_up: dict | None = None
    source_range: PatchSourceRange | None = None
    sections: tuple[Section, ...] = ()

    @property
    def findings_report(self) -> bool:
        return self.output_mode == FINDINGS_REPORT

    @property
    def write_paths(self) -> list[str]:
        return [] if self.write_path is None else [self.write_path]

    @property
    def section_names(self) -> tuple[str, ...]:
        return tuple(section.name for section in self.sections)

    @classmethod
    def from_scope(cls, row):
        if "sections" in row or row.get("output_mode") == SECTION_REPLACEMENTS_OUTPUT:
            row = _normalize_sections(row)
        elif "source_range" in row:
            row = _normalize_source_range(row)
        if "new_output" in row:
            _require_new_output(row)
        elif row.get("output_mode") == FINDINGS_REPORT:
            require_findings_scope(row)
            row = {**row, "write_path": None, "expected_utf8": None}
        elif "output_mode" in row or "patch_preimage_sha256" in row:
            digest = row.get("patch_preimage_sha256")
            require(row.get("output_mode") in PATCH_OUTPUT_MODES and row["expected_utf8"] is None
                    and type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
                    "A signed patch assignment requires one exact mode and preimage digest.")
            require(pool_patch_path(row["write_path"]), "A signed patch assignment requires a canonical relative path.")
        if row.get("output_mode") != FINDINGS_REPORT:
            require(not _FINDINGS_FIELDS & row.keys(), "Findings settings require a findings report assignment.")
        paths = ("worktree", "login_home", "calibration_spool", "productive_spool")
        return cls(**{**row, **{key: Path(row[key]) for key in paths}, "login_identity": tuple(row["login_identity"])})


def _normalize_source_range(row: dict) -> dict:
    require(row.get("output_mode") == UNIFIED_DIFF_OUTPUT and not {
        "new_output", "tool_handoff", "tool_run", "findings_follow_up",
    } & row.keys(), "A signed patch source range requires a standalone unified-diff assignment.")
    return {**row, "source_range": parse_patch_source_range(row["source_range"])}


def _normalize_sections(row: dict) -> dict:
    require(row.get("output_mode") == SECTION_REPLACEMENTS_OUTPUT and not {
        "source_range", "new_output", "tool_handoff", "tool_run", "findings_follow_up",
    } & row.keys(), "Signed sections require a standalone section-replacements assignment.")
    return {**row, "sections": parse_sections(row.get("sections"), resolved=True)}


def _require_new_output(row: dict) -> None:
    require(row['new_output'] is True and row.get('output_mode') == WHOLE_FILE_OUTPUT
            and row.get('expected_utf8') is None and 'patch_preimage_sha256' not in row
            and pool_patch_path(row.get('write_path')), 'A new whole-file assignment requires one exact absent path.')
    if {'tool_handoff', 'tool_run'} & row.keys():
        require(type(row.get('tool_handoff')) is dict and type(row.get('tool_run')) is dict,
                'A tool build requires the original handoff and paired run.')


class ApprovedOrdinaryPool:
    """Locally verified signed scope and current host custody, retained in this process."""

    __slots__ = (
        "root", "_raw", "_approval", "_store", "pool_id", "binding_sha256", "project", "integration_root",
        "claim_adapter", "control_turn_id", "issued_at", "expires_at", "calibration_seconds", "limits", "model",
        "effort", "service_tier", "ledger", "lease_registry_path", "runtime_adapter_sha256",
        "callback_implementation_sha256", "host_inputs", "children",
        "readiness_evidence", "work_estimates", "executable_schema_check",
    )

    def __init__(self, issuer, root, store, envelope, raw, signature: PoolSignatureCheck):
        require(issuer is _ISSUER, "Original ordinary pool approval required.")
        scope, directive = envelope["manifest"], envelope["directive"]
        self.root, self._raw, self._approval = root, raw, (scope, directive, signature)
        self._store = store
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
        self.executable_schema_check = PoolExecutableSchemaCheck()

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
    def escalation_reason(self) -> str | None:
        return self._scope.get("escalation_reason")

    @property
    def single_worker(self) -> bool:
        return self._scope["scope"] in SINGLE_WORKER_SCOPES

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
        _verify(*self._approval, self.ledger.current_time())
        if 'paired_approval' in self._scope:
            _require_paired_approval(self.root, self._scope['paired_approval'])
        homes = (read_worker_login_home(),) if self.single_worker else read_pool_worker_login_homes()
        selected = self.login_homes
        require(homes[:len(selected)] == selected, "The configured pool worker logins changed.")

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


def _require_paired_approval(root: Path, binding: list) -> None:
    name, identity, digest = binding
    require(re.fullmatch(r'pool-[0-9]{12}-[0-9]{12}', name) and name != root.name,
            'The original paired approval is required.')
    with PrivateDirectory.open(root.with_name(name)) as directory:
        require(directory_identity(directory.path) == identity
                and sha256(directory.read(APPROVAL_FILE, max_bytes=APPROVAL_MAX_BYTES)).hexdigest() == digest,
                'The original paired approval changed.')


def _verify(
    scope: dict, directive: dict, signature: PoolSignatureCheck, now: float,
    *, configure_selection: Callable[[], None] | None = None,
) -> None:
    require(type(scope) is dict and _SCOPE_FIELDS <= scope.keys()
            <= _SCOPE_FIELDS | {"callback_implementation_sha256", "readiness", "escalation_reason", "integration_head", "paired_approval"},
            "The original signed ordinary pool manifest is required.")
    authorized_scope = signature()
    issued_at = datetime.fromisoformat(directive["issued_at"])
    require(authorized_scope == "complete-task" and directive["parent_receipt_sha256"] is None
            and issued_at.tzinfo is not None and issued_at.timestamp() <= now < scope["expires_at"],
            "The ordinary pool approval expired or does not authorize this cohort.")
    if scope['scope'] == HOST_TOOL_SCOPE:
        _verify_host_scope(scope)
    else:
        _verify_worker_scope(scope, configure_selection=configure_selection)


def _verify_host_scope(scope: dict) -> None:
    children, limits = scope['children'], scope['limits']
    require(type(children) is list and len(children) == 1 and limits == scope['productive_limits']
            and limits['sessions'] == scope['calibration_seconds'] == 0 and scope['selection'] == []
            and scope['provider'] == 'none' and scope['disclosure'] == 'local', 'Approve one local host tool run.')
    require_findings_scope(children[0])
    require("findings_follow_up" not in children[0], "A findings follow-up requires a findings worker or a paired tool build.")
    require(children[0]['tool_handoff']['result'] == 'host', 'A host tool sends no findings to a model.')


def _verify_worker_scope(scope: dict, *, configure_selection: Callable[[], None] | None = None) -> None:
    selection_error = "The exact contained pool model, effort, tier and provider disclosure are required."
    require(scope["scope"] in (APPROVAL_SCOPE, *SINGLE_WORKER_SCOPES)
            and scope["provider"] == "openai" and scope["disclosure"] == "provider-only", selection_error)
    children = scope["children"]
    single = scope["scope"] in SINGLE_WORKER_SCOPES
    if single:
        _verify_single_scope(children, scope["limits"], scope["productive_limits"], scope["calibration_seconds"])
    if configure_selection is not None:
        configure_selection()
    role = configured_pool_role(tuple(scope["selection"]), escalation_reason=scope.get("escalation_reason"))
    require(role is not None, selection_error)
    if scope["scope"] == SINGLE_PATCH_SCOPE:
        require(children[0].get("output_mode") in PATCH_OUTPUT_MODES, "Approve one contained patch.")
    elif scope["scope"] == SINGLE_FINDINGS_SCOPE or _has_findings(children):
        _verify_findings_cohort(scope, role, (1,) if single else (2, 3))
    _verify_follow_up_scope(children, single=single, paired="paired_approval" in scope)


def _verify_follow_up_scope(children: object, *, single: bool, paired: bool) -> None:
    if not isinstance(children, list):
        return
    for child in children:
        if not isinstance(child, dict) or "findings_follow_up" not in child:
            continue
        follow_up = child["findings_follow_up"]
        require(single and type(follow_up) is dict and follow_up.get("attempt") in (1, 2),
                "Approve one signed findings follow-up assignment.")
        completeness = any(item["kind"] == "completeness" for item in follow_up["items"])
        if completeness and not paired:
            _require_new_output(child)
            require(type(child.get("tool_run")) is dict, "Completeness requires the original paired tool build.")
        else:
            require_findings_scope(child)
            require(paired == completeness, "Completeness requires the original paired tool build.")


def _verify_single_scope(children: object, limits: object, productive_limits: object, calibration: object) -> None:
    require(type(children) is list and len(children) == 1 and type(children[0]) is dict
            and type(calibration) is int and calibration == 0 and type(limits) is dict and limits == productive_limits
            and type(limits.get("sessions")) is int and limits["sessions"] == 1,
            "Approve one contained assignment and one productive session.")


def _verify_findings_cohort(scope: dict, role: str | None, widths: tuple[int, ...]) -> None:
    children = scope["children"]
    require((role == "luna" and scope["selection"][1] == "high") or is_sol_high_findings(scope, role),
            "Approve Luna high findings or one direct Sol high findings assignment.")
    require(type(children) is list and len(children) in widths, "Approve an exact findings cohort width.")
    for child in children:
        require(type(child) is dict, "Approve an exact findings assignment.")
        require_findings_scope(child)


def _has_findings(children: object) -> bool:
    return isinstance(children, list) and any(isinstance(row, dict) and row.get("output_mode") == FINDINGS_REPORT
                                              for row in children)


def _worktree_identity(child):
    if child.patch_preimage_sha256 is not None or getattr(child, 'new_output', False):
        require_patch_preimage(child)
    return canonical_authority_sha256(capture_workspace_snapshot(child.worktree, allowed_paths=child.write_paths)["identity"])


def require_ordinary_custody(approved):
    availability.require_registered_contained_pool_live()
    _require(type(approved) is ApprovedOrdinaryPool and type(approved.ledger) is InvocationLedger,
             "original-ordinary-approval-required")
    approved.require_current()
    require_ordinary_runtime_source(approved)
    _require(configured_pool_role(approved.selection, escalation_reason=approved.escalation_reason) is not None,
             "unsupported-run-selection")


def require_ordinary_runtime_source(approved):
    from .registered_pool_qualification_capability import callback_implementation_sha256

    source = stage._registered_factory_path()
    stage._registered_factory_source(str(source), approved.runtime_adapter_sha256)
    _require(approved.callback_implementation_sha256 == callback_implementation_sha256(),
             "callback-implementation-digest-mismatch")


def calibration_limits(approved):
    return {"sessions": 0 if approved.single_worker else len(approved.children),
            "tool_calls": int(not approved.single_worker), "runtime_seconds": approved.calibration_seconds}


def ordinary_budget_id(approved):
    return _BUDGET_PREFIX + approved.binding_sha256


def ordinary_calibration_operation(approved, plan):
    return canonical_sha256({"scope": "ordinary-contained-callback-calibration", "approval_sha256": approved.binding_sha256,
                             "plan_sha256": plan["plan_sha256"], "control_turn_id": approved.control_turn_id})
