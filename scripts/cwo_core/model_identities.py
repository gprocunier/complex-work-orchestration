"""Resolve exact current Codex identities from the model-role policy."""

from __future__ import annotations

import re
from copy import deepcopy
from collections.abc import Iterable, Mapping
from typing import Any, cast

# Frozen compatibility contracts, including routing v2 and v3, still use these IDs.
SPARK_MODEL = "gpt-5.3-codex-spark"
GPT55_MODEL = "gpt-5.5"
TERRA_MODEL = "gpt-5.6-terra"
LUNA_MODEL = "gpt-5.6-luna"

MODEL_ROLES = ("sol", "astra", "luna", "terra")
WORKER_ROLES = ("luna", "terra")
OPERATIVE_ROLES = (*WORKER_ROLES, "sol")
_WORKER_EFFORT_FIELDS = {
    "luna": {"reasoning_effort": "high"},
    "terra": {"reasoning_effort": "medium", "escalation_reasoning_effort": "high"},
    "sol": {"worker_reasoning_effort": "medium", "worker_escalation_reasoning_effort": "high"},
}
_LAUNCH_FIELDS = {role: set(fields) for role, fields in _WORKER_EFFORT_FIELDS.items()}
_LAUNCH_FIELDS["sol"].update({"reasoning_effort", "escalation_reasoning_effort", "service_tier"})
CYBER_FALLBACK_ROLE = "cyber_fallback"
# The optional role's model comes only from the installed policy entry (see references/native-supervision.md).
CYBER_FALLBACK_ACCESS_PROGRAM = "daybreakBlue"
CYBER_FALLBACK_CODEX_CONFIG = {"daybreak": True}
_FAMILY_MODEL = re.compile(r"gpt-([1-9][0-9]*(?:\.(?:0|[1-9][0-9]*))*)-(sol|astra|luna|terra)")
_startup_catalog: dict[str, dict[str, Any]] | None = None


class CodexCatalogEffortError(ValueError):
    """A listed model cannot satisfy the selected effort."""


def is_hidden_codex_model(model: object) -> bool:
    """Recognize reserved Codex identities outside the public role families."""
    return isinstance(model, str) and model.strip().casefold() in {"gpt-reserve", "codex-auto-review"}


def model_family_role(model: Any) -> str | None:
    """Return the family named by a canonical exact ID, without authorizing it."""
    match = _FAMILY_MODEL.fullmatch(model) if type(model) is str else None
    return match[2] if match is not None else None


def _validate_role(role: str, entry: Any) -> None:
    required = {"current", "previous", "selection"}
    if role in ("sol", "astra"):
        required.add("reviewer_rank")
    if not isinstance(entry, Mapping) or not required <= set(entry) <= required | {"pin", "purpose"} | _LAUNCH_FIELDS.get(role, set()):
        raise ValueError(f"model-roles {role} fields are invalid")
    if entry["selection"] not in ("explicit", "latest-in-family"):
        raise ValueError(f"model-roles {role} selection is invalid")
    for key in ("current", "previous", "pin"):
        if key == "previous" and entry[key] is None:
            continue
        if key in entry and model_family_role(entry[key]) != role:
            raise ValueError(f"model-roles {role} {key} must be an exact model in its family")
    if "reviewer_rank" in entry and (type(entry["reviewer_rank"]) is not int or entry["reviewer_rank"] < 1):
        raise ValueError(f"model-roles {role} reviewer_rank must be a positive integer")


CYBER_FALLBACK_FAMILY = "sol"
CYBER_FALLBACK_MAX_EFFORT = "xhigh"
CYBER_FALLBACK_SERVICE_TIER = "default"
_EFFORT_ORDER = ("low", "medium", "high", "xhigh")


def is_cyber_fallback_model(model: Any) -> bool:
    """Accept an exact canonical Sol-family model ID for the optional Daybreak role."""
    return model_family_role(model) == CYBER_FALLBACK_FAMILY


def bounded_cyber_fallback_effort(effort: Any) -> str:
    """Carry the original effort, capped at xhigh; unknown or higher values become xhigh."""
    return effort if effort in _EFFORT_ORDER else CYBER_FALLBACK_MAX_EFFORT


def _validate_cyber_fallback(entry: Any, sol: Mapping[str, Any]) -> None:
    required = {"model", "required_access_program", "codex_config"}
    if not isinstance(entry, Mapping) or not required <= set(entry) <= required | {"previous", "purpose"}:
        raise ValueError("model-roles cyber_fallback fields are invalid")
    if not is_cyber_fallback_model(entry["model"]):
        raise ValueError("model-roles cyber_fallback model must be an exact model ID")
    if entry.get("previous") is not None and not is_cyber_fallback_model(entry["previous"]):
        raise ValueError("model-roles cyber_fallback previous must be an exact model ID or null")
    if "purpose" in entry and (type(entry["purpose"]) is not str or not entry["purpose"]):
        raise ValueError("model-roles cyber_fallback purpose is invalid")
    if entry["model"] in {sol.get("current"), sol.get("pin")}:
        raise ValueError("model-roles cyber_fallback must not combine daybreak with the sol role's model")
    if (entry["required_access_program"] != CYBER_FALLBACK_ACCESS_PROGRAM
            or entry["codex_config"] != CYBER_FALLBACK_CODEX_CONFIG):
        raise ValueError("model-roles cyber_fallback must require Daybreak Blue access and daybreak=true")


def validate_model_role_config(config: Any) -> None:
    if (not isinstance(config, Mapping)
            or not {"version", "roles"} <= set(config) <= {"version", "roles", "capability_tiers", "second_opinions", "findings_quality", "qualification"}
            or type(config["version"]) is not int or config["version"] != 1):
        raise ValueError("model-roles policy version or fields are invalid")
    if "qualification" in config and config["qualification"] not in WORKER_ROLES:
        raise ValueError("model-roles qualification requires a named worker role")
    roles = config["roles"]
    permitted = set(MODEL_ROLES) | {CYBER_FALLBACK_ROLE}
    if not isinstance(roles, Mapping) or not set(MODEL_ROLES) <= set(roles) <= permitted:
        raise ValueError("model-roles policy requires sol, astra, luna and terra")
    for role in MODEL_ROLES:
        _validate_role(role, roles[role])
        for field, expected in _WORKER_EFFORT_FIELDS.get(role, {}).items():
            if roles[role].get(field, expected) != expected:
                raise ValueError(f"model-roles {role} {field} must be {expected}")
    if roles["astra"]["reviewer_rank"] <= roles["sol"]["reviewer_rank"]:
        raise ValueError("model-roles reviewer_rank must place astra above sol")
    if CYBER_FALLBACK_ROLE in roles:
        _validate_cyber_fallback(roles[CYBER_FALLBACK_ROLE], roles["sol"])


def _configured_roles(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if config is None:
        from .policy import load_policy

        config = load_policy("model-roles")
    return config


def _role_config(config: Mapping[str, Any] | None) -> Mapping[str, Mapping[str, Any]]:
    config = _configured_roles(config)
    validate_model_role_config(config)
    return cast(Mapping[str, Mapping[str, Any]], config["roles"])


def _role_entry(role: str, config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if role not in MODEL_ROLES:
        raise ValueError(f"unknown Codex model role: {role!r}")
    return _role_config(config)[role]


def current_model(role: str, *, config: Mapping[str, Any] | None = None) -> str:
    return cast(str, _role_entry(role, config)["current"])


def previous_model(role: str, *, config: Mapping[str, Any] | None = None) -> str | None:
    return cast(str | None, _role_entry(role, config)["previous"])


def reviewer_rank(role: str, *, config: Mapping[str, Any] | None = None) -> int | None:
    return cast(int | None, _role_entry(role, config).get("reviewer_rank"))


def _validate_access_programs(value: Any) -> None:
    if value is None:
        return
    if (
        not isinstance(value, Mapping)
        or set(value) != {"cyber"}
        or type(value.get("cyber")) is not list
        or any(type(program) is not str or not program for program in value["cyber"])
        or len(set(value["cyber"])) != len(value["cyber"])
    ):
        raise ValueError("public Codex model catalog access-program metadata is invalid")


def _public_catalog(catalog: Any) -> dict[str, dict[str, Any]]:
    if (not isinstance(catalog, Mapping) or type(catalog.get("data")) is not list
            or catalog.get("nextCursor") is not None):
        raise ValueError("complete public Codex model catalog is required")
    models: dict[str, dict[str, Any]] = {}
    for row in catalog["data"]:
        if (not isinstance(row, Mapping) or type(row.get("id")) is not str
                or type(row.get("model")) is not str or type(row.get("hidden")) is not bool):
            raise ValueError("public Codex model catalog entry is invalid")
        model_id = row["id"]
        if model_id in models:
            raise ValueError("public Codex model catalog has duplicate IDs")
        _validate_access_programs(row.get("availableAccessPrograms"))
        models[model_id] = deepcopy(dict(row))
    return models


def configure_model_catalog(catalog: Mapping[str, Any] | None) -> None:
    """Capture a complete catalog, or explicitly clear both startup snapshots."""
    from .model_role_overlay import configure_model_role_snapshot

    global _startup_catalog
    _startup_catalog = None
    if catalog is None:
        configure_model_role_snapshot(None)
    else:
        _startup_catalog = _public_catalog(catalog)


def requires_model_catalog(
    roles: Iterable[str] | None = None, *, config: Mapping[str, Any] | None = None,
) -> bool:
    config = _configured_roles(config)
    entries = _role_config(config)
    selected = (
        MODEL_ROLES + ((CYBER_FALLBACK_ROLE,) if CYBER_FALLBACK_ROLE in entries else ())
        if roles is None else tuple(roles)
    )
    if any(role not in (*MODEL_ROLES, CYBER_FALLBACK_ROLE) for role in selected):
        raise ValueError("unknown Codex model role in catalog request")
    if CYBER_FALLBACK_ROLE in selected and CYBER_FALLBACK_ROLE in entries:
        return True
    if overlaid_codex_roles(selected, config=config):
        return True
    return any(entries[role]["selection"] == "latest-in-family" and "pin" not in entries[role]
               for role in selected if role in MODEL_ROLES)


def overlaid_codex_roles(
    roles: Iterable[str] | None = None, *, config: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    from .model_role_overlay import EffectiveModelRoles

    config = _configured_roles(config)
    if not isinstance(config, EffectiveModelRoles):
        return ()
    return tuple(role for role in (MODEL_ROLES if roles is None else roles)
                 if role in MODEL_ROLES and role in config.overlay.entries)


def _model_version(model: str) -> tuple[int, ...]:
    return tuple(int(part) for part in model.split("-")[1].split("."))


def role_effort(role: str, *, config: Mapping[str, Any] | None = None) -> str:
    """Return the ordinary run's configured effort for a canonical Codex role."""
    config = _configured_roles(config)
    entry = _role_entry(role, config)
    if role == "astra":
        return cast(str, config.get("second_opinions", {}).get("depth_reasoning_effort", "high"))
    default = _WORKER_EFFORT_FIELDS.get(role, {}).get("reasoning_effort", "high")
    return cast(str, entry.get("reasoning_effort", default))


def _select_model(role: str, entry: Mapping[str, Any], models: Mapping[str, Any] | None) -> str:
    if "pin" in entry or entry["selection"] == "explicit":
        model = cast(str, entry.get("pin", entry["current"]))
        row = models.get(model) if models is not None else None
        if row is not None and (row["hidden"] or row["model"] != model):
            raise ValueError(f"configured model for {role} is hidden or aliased in the Codex catalog")
        return model
    if models is None:
        raise ValueError(f"public Codex model catalog is required for {role}")
    candidates = [
        model for model, row in models.items()
        if not row["hidden"] and row["model"] == model and model_family_role(model) == role
    ]
    if not candidates:
        raise ValueError(f"public Codex model catalog has no selectable model for {role}")
    return max(candidates, key=_model_version)


def _catalog_verification(model: str, effort: str, models: Mapping[str, Any] | None) -> str:
    if models is None:
        return "unchecked"
    row = models.get(model)
    if row is None:
        raise ValueError(f"{model} is no longer listed in the public Codex catalog")
    if row["hidden"] or row["model"] != model:
        raise ValueError(f"{model} is hidden or aliased in the Codex catalog")
    if "supportedReasoningEfforts" in row:
        efforts = row["supportedReasoningEfforts"]
        if not isinstance(efforts, list) or not all(
            isinstance(item, Mapping) and isinstance(item.get("reasoningEffort"), str) for item in efforts
        ):
            raise CodexCatalogEffortError(f"{model} reports invalid effort options in the Codex catalog")
        if not any(item["reasoningEffort"] == effort for item in efforts):
            raise CodexCatalogEffortError(f"{model} does not advertise effort {effort!r} in the Codex catalog")
    return "listed"


def codex_model_verification(
    model: str, effort: str, *, catalog: Mapping[str, Any] | None = None,
) -> str:
    """Check an exact model and effort against the available catalog snapshot."""
    return _catalog_verification(model, effort, _startup_catalog if catalog is None else _public_catalog(catalog))


def _select_overlaid_model(
    role: str, config: Mapping[str, Any], models: Mapping[str, Any] | None, effort: str | None,
) -> str:
    from .model_role_overlay import EffectiveModelRoles, overlay_problem

    overlay = cast(EffectiveModelRoles, config).overlay
    entry = _role_entry(role, config)
    field = "pin" if "pin" in entry else "model"
    try:
        if models is None:
            raise ValueError("requires the public Codex catalog before use")
        model = _select_model(role, entry, models)
        _catalog_verification(model, effort or role_effort(role, config=config), models)
    except CodexCatalogEffortError as exc:
        raise overlay_problem(overlay.path, role, "effort", str(exc)) from exc
    except ValueError as exc:
        raise overlay_problem(overlay.path, role, field, str(exc)) from exc
    return model


def resolve_model(
    role: str, *, config: Mapping[str, Any] | None = None, catalog: Mapping[str, Any] | None = None,
    effort: str | None = None,
) -> str:
    """Resolve the explicit model, pin, or newest public family member to one ID."""
    config = _configured_roles(config)
    models = _startup_catalog if catalog is None else _public_catalog(catalog)
    if overlaid_codex_roles((role,), config=config):
        return _select_overlaid_model(role, config, models, effort)
    return _select_model(role, _role_entry(role, config), models)


def role_for_model(
    model: Any, *, config: Mapping[str, Any] | None = None, catalog: Mapping[str, Any] | None = None,
    include_previous: bool = False,
) -> str | None:
    """Find the role for an exact resolved model, optionally reading its rollback ID."""
    role = model_family_role(model)
    if role is None:
        return None
    config = _configured_roles(config)
    if include_previous and previous_model(role, config=config) == model:
        return role
    return role if resolve_model(role, config=config, catalog=catalog) == model else None


def operative_models() -> tuple[str, ...]:
    return tuple(resolve_model(role) for role in OPERATIVE_ROLES)


def worker_efforts(role: str, *, config: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """Return the selectable worker efforts in order from the default."""
    if role not in _WORKER_EFFORT_FIELDS:
        raise ValueError(f"unknown Codex worker role: {role!r}")
    entry = _role_entry(role, config)
    return tuple(entry.get(field, default) for field, default in _WORKER_EFFORT_FIELDS[role].items())


def select_worker_effort(role: str, effort: str | None = None, *, escalation_reason: str | None = None,
                         config: Mapping[str, Any] | None = None) -> str:
    """Select a current worker effort and require a reason for elevated steps."""
    if config is None:
        from .policy import load_policy

        config = load_policy("model-roles", fresh=True)
    allowed = worker_efforts(role, config=config)
    selected = allowed[0] if effort is None else effort
    if role == "terra" and selected in ("xhigh", "max"):
        raise ValueError(f"Terra {selected} is unavailable for workers. "
                         "Use Sol medium, then Sol high, with a recorded escalation reason.")
    if selected not in allowed:
        raise ValueError(f"Worker role {role!r} supports these efforts: {', '.join(allowed)}.")
    if (role == "sol" or selected != allowed[0]) and (
        not isinstance(escalation_reason, str) or not escalation_reason.strip()
    ):
        raise ValueError(f"Worker selection {role} {selected} requires a recorded escalation reason.")
    if overlaid_codex_roles((role,), config=config):
        resolve_model(role, config=config, effort=selected)
    return selected


def next_worker_escalation(role: str, effort: str, *, escalation_reason: str | None) -> tuple[str, str]:
    """Advance one step along the coding worker escalation sequence."""
    ladder = tuple((role, effort) for role in ("terra", "sol") for effort in worker_efforts(role))
    step = (role, effort)
    if step not in ladder or step == ladder[-1]:
        raise ValueError(f"No worker escalation follows {role} {effort}.")
    next_role, next_effort = ladder[ladder.index(step) + 1]
    return next_role, select_worker_effort(next_role, next_effort, escalation_reason=escalation_reason)


def registered_worker_models(*, config: Mapping[str, Any] | None = None) -> dict[str, tuple[str, str]]:
    """Return exact registered worker models mapped to role and default effort."""
    from .policy import load_policy

    if config is None:
        config = load_policy("model-roles", fresh=True)
    return {resolve_model(role, config=config): (role, worker_efforts(role, config=config)[0])
            for role in OPERATIVE_ROLES}


def registered_worker_role(model: str, effort: str, *, escalation_reason: str | None = None,
                           config: Mapping[str, Any] | None = None) -> str | None:
    """Validate the exact worker selection bound to an approval."""
    from .policy import load_policy

    try:
        if config is None:
            config = load_policy("model-roles", fresh=True)
        role, _ = registered_worker_models(config=config)[model]
        if effort == select_worker_effort(role, effort, escalation_reason=escalation_reason, config=config):
            return role
    except (KeyError, TypeError, ValueError):
        pass
    return None


def cyber_fallback_availability(
    *, config: Mapping[str, Any] | None = None, catalog: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Report whether the optional Daybreak role is visible to this Codex user."""
    entries = _role_config(config)
    entry = entries.get(CYBER_FALLBACK_ROLE)
    if entry is None:
        return {
            "role": CYBER_FALLBACK_ROLE,
            "status": "unconfigured",
            "reason": "role-absent",
            "model": None,
            "required_access_program": None,
            "codex_config": None,
        }
    projection = {"role": CYBER_FALLBACK_ROLE, **deepcopy(dict(entry))}
    models = _startup_catalog if catalog is None else _public_catalog(catalog)
    if models is None:
        return {**projection, "status": "unavailable", "reason": "catalog-not-loaded"}
    row = models.get(entry["model"])
    if row is None:
        return {**projection, "status": "unavailable", "reason": "model-not-advertised"}
    if row["hidden"] or row["model"] != entry["model"]:
        return {**projection, "status": "unavailable", "reason": "model-not-selectable"}
    access = row.get("availableAccessPrograms")
    programs = access.get("cyber", []) if isinstance(access, Mapping) else []
    if entry["required_access_program"] not in programs:
        return {**projection, "status": "unavailable", "reason": "access-program-not-advertised"}
    return {**projection, "status": "available", "reason": "required-access-program-advertised"}
