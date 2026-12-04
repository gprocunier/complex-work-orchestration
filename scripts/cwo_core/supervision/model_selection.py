"""Freeze a registered worker's model policy at the start of an attempt."""

from __future__ import annotations

from cwo_core.model_identities import registered_worker_role
from cwo_core.policy import load_policy, model_selection_provenance


def capture_worker_selection(model: str, effort: str, *, escalation_reason: str | None = None) -> dict[str, str]:
    config = load_policy("model-roles", fresh=True)
    role = registered_worker_role(model, effort, escalation_reason=escalation_reason, config=config)
    if role is None:
        raise ValueError("The approved model and effort no longer match the configured worker role.")
    return model_selection_provenance(role, model, effort, config=config)
