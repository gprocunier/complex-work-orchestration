"""Choose a registered worker before its exact selection is offered for approval."""
from __future__ import annotations

from pathlib import PurePosixPath

from cwo_core.model_identities import registered_worker_models, select_worker_effort
from cwo_core.policy import load_policy
from cwo_core.worker_findings import FINDINGS_REPORT
from cwo_core.work_sizing import WORK_KINDS, worker_role_for_work_kind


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
