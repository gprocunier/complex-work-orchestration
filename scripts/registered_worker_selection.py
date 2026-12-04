"""Choose a registered worker before its exact selection is offered for approval."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Any

from cwo_core.model_identities import (
    OPERATIVE_ROLES, codex_model_verification, model_family_role, overlaid_codex_roles, registered_worker_models,
    requires_model_catalog, select_worker_effort,
)
from cwo_core.model_role_overlay import configure_model_role_snapshot, configured_overlay, overlay_problem, read_overlay
from cwo_core.policy import effective_model_roles, load_policy
from cwo_core.worker_findings import FINDINGS_REPORT
from cwo_core.work_sizing import WORK_KINDS, worker_role_for_work_kind
from model_catalog_startup import configure_cli_model_catalog, query_cli_model_catalog
from registered_worker_login_config import read_worker_login_home


WORK_KIND_FIELD = {"type": "string", "enum": list(WORK_KINDS),
                   "description": "The assignment output or activity used to select the worker role."}
WORKER_FIELDS = {
    "model": {"type": "string", "description": "Optional exact model ID that matches the assignment role or Sol escalation."},
    "effort": {"type": "string", "description": "Defaults to the effort for the selected worker role."},
    "escalation_reason": {"type": "string", "maxLength": 1024,
                          "description": "Reason for selecting Terra high, Sol medium, or Sol high."},
}
_CODE_SUFFIXES = frozenset({".asm", ".bash", ".c", ".cc", ".cpp", ".cs", ".css", ".cxx", ".go", ".h", ".hpp",
                            ".html", ".java", ".js", ".jsx", ".kt", ".lua", ".m", ".php", ".pl", ".ps1", ".py",
                            ".pyi", ".rb", ".rs", ".sh", ".sql", ".svelte", ".swift", ".tf", ".ts", ".tsx", ".vue"})
_CODE_FILENAMES = frozenset({"cmakelists.txt", "containerfile", "dockerfile", "makefile"})


def _configure_catalog(config: Mapping[str, Any], home: Path | None = None) -> None:
    try:
        configure_cli_model_catalog(OPERATIVE_ROLES, codex_home=home, config=config)
    except SystemExit as exc:
        raise ValueError(str(exc)) from exc


def configure_assignment_model_catalog() -> None:
    """Resolve proposal models through the operator's public Codex catalog."""
    config = effective_model_roles(overlay=read_overlay(), fresh=True)
    if requires_model_catalog(OPERATIVE_ROLES, config=config):
        _configure_catalog(config)
    else:
        configure_model_role_snapshot(None)


def configure_registered_worker_catalog() -> None:
    """Capture the ordinary role policy for an approved single-worker launch."""
    config = effective_model_roles(overlay=read_overlay(), fresh=True)
    needed = requires_model_catalog(OPERATIVE_ROLES, config=config)
    home = read_worker_login_home() if needed else None
    if needed and home is None:
        raise ValueError("Configure the dedicated registered worker logins before verifying selected Codex models.")
    _configure_catalog(config, home)


def pool_worker_catalog_verifier(homes: tuple[Path, ...], model: str, effort: str) -> Callable[[], None] | None:
    """Defer approved overlay eligibility checks until the pool can open its worker logins."""
    config = load_policy("model-roles", fresh=True)
    role = model_family_role(model)
    if role is None or not overlaid_codex_roles((role,), config=config):
        return None
    return partial(_verify_pool_worker_catalog, homes, model, effort, role, configured_overlay().path)


def _verify_pool_worker_catalog(homes: tuple[Path, ...], model: str, effort: str, role: str, path: Path) -> None:
    for slot, home in enumerate(homes, start=1):
        try:
            codex_model_verification(model, effort, catalog=query_cli_model_catalog(codex_home=home))
        except ValueError as exc:
            raise overlay_problem(path, role, "model", f"could not be verified on worker login slot {slot}: {exc}") from exc


def assignment_work_kind(*, path: object, kind: str | None = None, output_mode: str | None = None) -> str:
    """A generated patch or replacement and a literal code path require Terra."""
    role = worker_role_for_work_kind(kind)
    if output_mode == FINDINGS_REPORT:
        if role not in (None, "luna"):
            raise ValueError("A findings report requires work_kind tool-call or parsing.")
        return kind or "tool-call"
    if output_mode is not None:
        return "whole-file" if output_mode == "whole-file" else "patch"
    if role == "terra" and kind is not None:
        return kind
    target = PurePosixPath(path) if isinstance(path, str) else PurePosixPath()
    if target.suffix.lower() in _CODE_SUFFIXES or target.name.lower() in _CODE_FILENAMES:
        return "code"
    return kind or "tool-call"


def select_assignment_worker(work_role: str, *, model: str | None = None, effort: str | None = None,
                             escalation_reason: str | None = None, allow_sol_findings: bool = False) -> tuple[str, str, str]:
    """Match an exact model and authorized effort to the required assignment role."""
    config = load_policy("model-roles", fresh=True)
    models = registered_worker_models(config=config)
    if model is None:
        model = next((identity for identity, (role, _) in models.items() if role == work_role), None)
    if not isinstance(model, str) or model not in models:
        raise ValueError("Select an exact configured worker model for this assignment.")
    if escalation_reason is not None and (not isinstance(escalation_reason, str) or len(escalation_reason) > 1024
                                          or not escalation_reason.strip() or "\0" in escalation_reason):
        raise ValueError("Supply a nonblank escalation reason of up to 1024 characters.")
    role, _ = models[model]
    effort = select_worker_effort(role, effort, escalation_reason=escalation_reason, config=config)
    sol_escalation = (work_role, role) == ("terra", "sol") or (
        allow_sol_findings and (work_role, role, effort) == ("luna", "sol", "high")
    )
    if role != work_role and not sol_escalation:
        raise ValueError(f"The selected model differs from the {work_role.capitalize()} role required by this assignment.")
    return role, model, effort
