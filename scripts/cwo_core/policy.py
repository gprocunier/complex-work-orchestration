from __future__ import annotations

import copy
import hashlib
import json
import re
import shlex
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from .errors import CWOPolicyError, UnknownExecutorError
from .model_identities import MODEL_ROLES, codex_model_verification, resolve_model, role_effort, validate_model_role_config
from .model_role_overlay import (
    CLAUDE_ROLE, TUNABLE_ROLES, EffectiveModelRoles, OverlaySnapshot, configure_model_role_snapshot,
    configured_model_roles, configured_overlay, overlay_problem, validate_overlay,
)
from .paths import POLICY_DIR
from .policy_schema import canonical_policy_filename, strict_json_loads, validate_policy_document
from .util import rank_max as rank_max, term_hits


RISK_ORDER = ["low", "medium", "high", "critical"]


CLAUDE_CRITIC_EXECUTOR = "claude_architecture_critic"
GEMINI_CRITIC_EXECUTOR = "gemini_architecture_critic"
ASTRA_CRITIC_EXECUTOR = "codex_astra_architecture_critic"
GLM_COMPACT_CRITIC_EXECUTOR = "rhoai_glm_compact_architecture_critic"
GLM_CRITIC_V1_CONTRACT = "cwo-glm-critic-v1"
GLM_CRITIC_V2_CONTRACT = "cwo-glm-critic-v2"


def local_v2_critic_subject(
    *, executor: object, expected_contract: object, response_contract: object
) -> bool:
    """Recognize current v2 evidence without reclassifying explicit historical v1."""
    if GLM_CRITIC_V2_CONTRACT in (expected_contract, response_contract):
        return True
    if expected_contract == GLM_CRITIC_V1_CONTRACT and response_contract == GLM_CRITIC_V1_CONTRACT:
        return False
    return executor == GLM_COMPACT_CRITIC_EXECUTOR


def local_v2_critic_eligible(
    *,
    executor: object,
    expected_contract: object,
    response_contract: object,
    contract_status: object,
    completion_status: object,
    usable_final_content: object,
    normalized_return_matches: object,
    frame_valid: object,
    identity_consistent: object,
    response_model_status: object,
    model_preflight_status: object,
    http_status: object,
) -> bool | None:
    """Return None for non-v2 evidence, else a strict v2 eligibility decision."""
    if not local_v2_critic_subject(
        executor=executor,
        expected_contract=expected_contract,
        response_contract=response_contract,
    ):
        return None
    return bool(
        executor == GLM_COMPACT_CRITIC_EXECUTOR
        and expected_contract == GLM_CRITIC_V2_CONTRACT
        and response_contract == GLM_CRITIC_V2_CONTRACT
        and contract_status == "valid"
        and completion_status == "completed"
        and usable_final_content is True
        and normalized_return_matches is True
        and frame_valid is True
        and identity_consistent is True
        and response_model_status == "matched"
        and model_preflight_status == "passed"
        and type(http_status) is int
        and http_status == 200
    )


SENSITIVITY_ORDER = ["public", "redacted", "internal", "restricted"]


EXTERNAL_GUARD_LABELS = ["contractor-only", "no-codex-exec"]


LOCAL_WORKER_GUARD_LABELS = ["local-worker-only", "no-codex-exec"]


EDITOR_GATE_EXPERT = "editor"


PUBLIC_DOCS_EDITOR_TEXT_TERMS = [
    "public docs",
    "public documentation",
    "public guide",
    "readme",
    "install docs",
    "installation docs",
    "install section",
    "beads install",
    "beads setup",
    "operator docs",
    "github pages",
    "github page",
    "homepage",
    "home page",
    "docs bug",
    "public-docs editor",
    "editor oversharing",
    "internal monologue",
    "docs plus pages",
    "documentation plus github pages",
    "docs and pages",
    "site flow",
    "docs flow",
    "pages flow",
    "documentation architecture",
    "diataxis",
    "diátaxis",
]


PUBLIC_DOCS_PAGE_TEXT_TERMS = [
    "github pages",
    "github page",
    "docs site",
    "documentation site",
    "website",
    "web site",
    "site flow",
    "pages flow",
    "web design",
    "ux",
    "ui",
    "html",
    "css",
    "frontend",
    "diataxis",
    "diátaxis",
]


PUBLIC_DOCS_PATHS = {"README.md", "SKILL.md"}


PUBLIC_DOCS_PAGE_SUFFIXES = {".html", ".css", ".js"}


def executor_aliases(registry: dict[str, Any] | None = None) -> dict[str, str]:
    data = registry or load_policy("executor-registry")
    aliases = data.get("aliases", {})
    if not isinstance(aliases, dict):
        return {}
    return {str(alias): str(target) for alias, target in aliases.items()}


def resolve_executor_key(executor_key: str, registry: dict[str, Any] | None = None) -> str:
    data = registry or load_policy("executor-registry")
    aliases = executor_aliases(data)
    executors = data.get("executors", {})
    current = str(executor_key)
    seen: set[str] = set()
    while current in aliases:
        if current in seen:
            raise SystemExit(f"executor alias cycle includes {current!r}")
        seen.add(current)
        current = aliases[current]
    if current not in executors:
        if current != str(executor_key):
            raise SystemExit("executor alias does not resolve to a configured executor")
        return str(executor_key)
    return current


def executor_config(executor_key: str, registry: dict[str, Any] | None = None) -> dict[str, Any]:
    data = registry or load_policy("executor-registry")
    canonical = resolve_executor_key(executor_key, data)
    executor = data.get("executors", {}).get(canonical)
    if not isinstance(executor, dict):
        raise UnknownExecutorError(f"unknown executor {executor_key!r}; see policy/executor-registry.yaml")
    value = project_executor_model(canonical, executor) if registry is None else dict(executor)
    value.setdefault("key", canonical)
    if canonical != executor_key:
        value["requested_key"] = executor_key
        value["canonical_key"] = canonical
    return value


_EXECUTOR_CODEX_MODELS = {
    "frontier_architect": ("sol", "Codex Sol main architect"),
    "codex_architecture_critic": ("sol", "Codex Sol architecture critic"),
    ASTRA_CRITIC_EXECUTOR: ("astra", "Codex Astra architecture critic"),
    "internal_worker_luna": ("luna", "Codex Luna operative worker"),
    "internal_worker_terra": ("terra", "Codex Terra operative worker"),
    "internal_worker_sol": ("sol", "Sol escalation worker"),
}


def _claude_transport(transport: dict[str, Any], overlay: OverlaySnapshot | None) -> dict[str, Any]:
    snapshot = configured_overlay() if overlay is None else overlay
    validate_overlay(snapshot.entries, path=snapshot.path)
    return {**transport, **snapshot.entries.get(CLAUDE_ROLE, {})}


def bundled_claude_critic() -> dict[str, Any]:
    return cast(dict[str, Any], load_policy("executor-registry")["executors"][CLAUDE_CRITIC_EXECUTOR]["transport"])


def configured_claude_critic(*, overlay: OverlaySnapshot | None = None) -> dict[str, Any]:
    return _claude_transport(bundled_claude_critic(), overlay)


def configured_gemini_critic() -> dict[str, Any]:
    return cast(dict[str, Any], load_policy("executor-registry")["executors"][GEMINI_CRITIC_EXECUTOR]["transport"])


def gemini_critic_efforts(*, historical: bool = False) -> dict[str, str]:
    transport = configured_gemini_critic()
    profiles = [transport, *transport.get("gemini_critic_variants", {}).values()]
    efforts = {profile["model"]: profile["effort"] for profile in profiles}
    if historical and (previous := transport.get("previous")):
        efforts.setdefault(previous, previous.rpartition("-")[2])
    return efforts


def gemini_critic_dispatch_selection(dispatch: dict[str, Any]) -> tuple[str, str]:
    """Resolve the exact model and effort from the host-verified dispatch and sizing."""
    workload = dispatch["evaluation_metadata"].get("dispatch_workload")
    if workload is None and dispatch.get("stage") == "observed":
        model, effort = dispatch.get("model_id"), dispatch.get("reasoning_effort")
    else:
        execution = workload.get("execution") if isinstance(workload, dict) else None
        if not isinstance(execution, dict) or (
            workload.get("request_sha256"), execution.get("executor"), execution.get("provider")
        ) != (dispatch["request_sha256"], dispatch["executor"], dispatch["provider_key"]):
            raise CWOPolicyError("Gemini dispatch requires an exact workload execution binding")
        model, effort = execution.get("model"), execution.get("effort")
    if not isinstance(model, str) or not isinstance(effort, str) or (
        gemini_critic_efforts(historical=True).get(model) != effort or not model.endswith("-" + effort)
    ):
        raise CWOPolicyError("Gemini dispatch has no registered critic model and effort binding")
    return model, effort


def _claude_critic_options(transport: dict[str, Any]) -> list[str]:
    return ["--model", transport["model"], "--effort", transport["effort"], "-p"]


def _claude_run_as_prefix(run_as: dict[str, Any]) -> list[str]:
    if not isinstance(run_as, dict) or run_as.keys() - {"user", "executable"}:
        raise SystemExit("Claude critic run_as must contain only user and executable")
    user = run_as.get("user")
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*[$]?", user):
        raise SystemExit("Claude critic run_as user must be a local account name")
    executable = run_as.get("executable")
    if (
        not isinstance(executable, str)
        or not Path(executable).is_absolute()
        or executable.endswith("/")
        or re.search(r"[\x00-\x1f\x7f]", executable)
    ):
        raise SystemExit("Claude critic run_as executable must be an absolute path to the CLI")

    try:
        import pwd
    except ImportError:
        raise SystemExit("Claude critic run_as requires local Unix accounts") from None

    try:
        account = pwd.getpwnam(user)
    except KeyError:
        raise SystemExit("Claude critic run_as account does not exist on this host") from None
    if account.pw_uid == 0:
        raise SystemExit("Claude critic run_as requires a non-root account")
    return ["sudo", "-n", "-u", user, "-H", "--", executable]


def claude_critic_argv(*, run_as: dict[str, Any] | None = None) -> list[str]:
    """Resolve a manual invocation from trusted host policy for use outside the prompt."""
    transport = configured_claude_critic()
    settings = transport.get("run_as") if run_as is None else run_as
    prefix = ["claude"] if settings is None else _claude_run_as_prefix(settings)
    return [*prefix, *_claude_critic_options(transport)]


def project_executor_model(
    executor_key: str, executor: dict[str, Any], *, gemini_critic_variant: str | None = None
) -> dict[str, Any]:
    """Project configured model metadata for current executor consumers."""
    if gemini_critic_variant is not None and executor_key != GEMINI_CRITIC_EXECUTOR:
        raise SystemExit("--gemini-critic-variant requires the Gemini architecture critic executor")
    value = dict(executor)
    binding = _EXECUTOR_CODEX_MODELS.get(executor_key)
    if binding is not None and value.get("provider_key") == "internal_codex":
        role, display_name = binding
        value.update(model_label=resolve_model(role), display_name=display_name)
    if executor_key == CLAUDE_CRITIC_EXECUTOR:
        transport = _claude_transport(value["transport"], None)
        # Projected transport is shared in routes and contractor packets.
        transport.pop("run_as", None)
        transport["default_command"] = shlex.join(["claude", *_claude_critic_options(transport)])
        value["transport"] = transport
        if "model_label" in value or transport["model"] != executor["transport"]["model"]:
            value["model_label"] = transport["model"]
    elif executor_key == GEMINI_CRITIC_EXECUTOR:
        transport = dict(value["transport"])
        variant = transport.pop("gemini_critic_variants", {}).get(gemini_critic_variant, {})
        if gemini_critic_variant is not None and not variant:
            raise SystemExit("unknown configured Gemini critic variant")
        transport.update(variant)
        if not transport["model"].endswith("-" + transport["effort"]):
            raise SystemExit("configured Gemini critic model suffix must match its effort")
        command = shlex.join(["agy", "--model", transport["model"], "--mode", "plan", "-p"])
        value.update(model_label=transport["model"], transport={**transport, "default_command": command})
    return value


def manual_dispatch_command(transport: dict[str, Any]) -> str:
    """Render the operator command without exposing a resolved home path."""
    command = str(transport.get("default_command", "")).strip()
    directory = transport.get("working_directory")
    if not command or not directory:
        return command
    folder = "~/" + shlex.quote(directory[2:]) if directory.startswith("~/") else shlex.quote(directory)
    return f"cd -- {folder} && {command}"


def _canonical_executor_or_self(executor_key: str, registry: dict[str, Any]) -> str:
    try:
        return str(executor_config(executor_key, registry).get("key", executor_key))
    except UnknownExecutorError:
        return str(executor_key)


def executor_key_matches(candidate_key: str, executor_key: str, registry: dict[str, Any] | None = None) -> bool:
    candidate = str(candidate_key)
    requested = str(executor_key)
    if candidate == "*":
        return True
    if candidate == requested:
        return True
    data = registry or load_policy("executor-registry")
    return _canonical_executor_or_self(candidate, data) == _canonical_executor_or_self(requested, data)


def executor_key_allowed(executor_key: str, allowed_values: Any, registry: dict[str, Any] | None = None) -> bool:
    if isinstance(allowed_values, str):
        values = [allowed_values]
    elif isinstance(allowed_values, list):
        values = [str(value) for value in allowed_values]
    else:
        return False
    data = registry or load_policy("executor-registry")
    return any(executor_key_matches(value, executor_key, data) for value in values)


def load_json_compatible_yaml(path: Path) -> dict[str, Any]:
    """Parse one policy file in the strict JSON-compatible YAML subset.

    Refusals name the file as ``policy/<name>``, never by its location. The directory is
    not part of the problem, and an absolute path repeats caller environment (a home or
    temporary directory) that a screened command would otherwise have to withhold.
    """
    label = f"policy/{path.name}"
    try:
        value = strict_json_loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(
            f"{label} is not JSON-compatible YAML: {exc}. "
            "Policy files use a strict JSON-compatible YAML subset: quoted keys, JSON strings, "
            "arrays, objects, finite numbers, booleans, and null only; comments and unquoted keys are not "
            "supported, and neither are duplicate keys or NaN and Infinity. "
            "The subset keeps helpers stdlib-only and json.load compatible."
        ) from exc
    if not isinstance(value, dict):
        raise SystemExit(
            f"{label} must contain a top-level object in the strict JSON-compatible YAML subset; "
            "arrays and scalar documents are not valid policy files"
        )
    return value


def _read_policy(filename: str) -> dict[str, Any]:
    # Keyed by the canonical filename only, so one file has one cache entry and one schema.
    if canonical_policy_filename(filename) != filename:
        raise SystemExit(f"policy cache key {filename!r} is not a canonical policy filename")
    path = POLICY_DIR / filename
    if not path.is_file():
        raise SystemExit(f"missing policy file: policy/{filename}")
    value = load_json_compatible_yaml(path)
    # A file with a registered schema reaches no consumer unless it matches the schema.
    validate_policy_document(filename, value)
    if filename == "executor-registry.yaml":
        for key, executor in value["executors"].items():
            if key != CLAUDE_CRITIC_EXECUTOR and "run_as" in executor.get("transport", {}):
                raise SystemExit(f"executor-registry transport.run_as is only supported for {CLAUDE_CRITIC_EXECUTOR}")
    return value


_load_policy_cached = lru_cache(maxsize=None)(_read_policy)


def clear_policy_cache() -> None:
    _load_policy_cached.cache_clear()
    configure_model_role_snapshot(None)


def load_bundled_model_roles(*, fresh: bool = False) -> dict[str, Any]:
    """Load the installed policy file independently of user configuration."""
    filename = "model-roles.yaml"
    return _read_policy(filename) if fresh else copy.deepcopy(_load_policy_cached(filename))


def _apply_codex_entry(config: dict[str, Any], role: str, selection: Mapping[str, str]) -> None:
    entry = config["roles"][role]
    if "model" in selection:
        entry.update(current=selection["model"], selection="explicit")
    if "selection" in selection:
        entry["selection"] = selection["selection"]
    if "pin" in selection:
        entry["pin"] = selection["pin"]
    elif "model" in selection or "selection" in selection:
        entry.pop("pin", None)
    if "effort" in selection:
        if role == "astra":
            config.setdefault("second_opinions", {})["depth_reasoning_effort"] = selection["effort"]
        else:
            entry["reasoning_effort"] = selection["effort"]


def effective_model_roles(
    *, overlay: OverlaySnapshot | None = None, bundled: Mapping[str, Any] | None = None, fresh: bool = False,
) -> dict[str, Any]:
    """Project ordinary user selections onto the validated installed policy."""
    config = load_bundled_model_roles(fresh=fresh) if bundled is None else copy.deepcopy(dict(bundled))
    if overlay is None and bundled is None and (startup := configured_model_roles()) is not None:
        return startup
    snapshot = configured_overlay() if overlay is None else overlay
    validate_overlay(snapshot.entries, path=snapshot.path)
    if not any(role in snapshot.entries for role in MODEL_ROLES):
        return EffectiveModelRoles(config, snapshot)
    validate_model_role_config(config)
    for role in MODEL_ROLES:
        if selection := snapshot.entries.get(role):
            _apply_codex_entry(config, role, selection)
    try:
        validate_model_role_config(config)
    except ValueError as exc:
        # Only Sol can conflict with a separately configured optional model.
        field = "pin" if "pin" in snapshot.entries.get("sol", {}) else "model"
        raise overlay_problem(snapshot.path, "sol", field, str(exc)) from exc
    return EffectiveModelRoles(config, snapshot)


def _codex_model_row(role: str, config: Mapping[str, Any], catalog: Mapping[str, Any] | None) -> dict[str, Any]:
    configured = config["roles"][role]
    model = configured.get("pin")
    if model is None and configured["selection"] == "explicit":
        model = configured["current"]
    effort = role_effort(role, config=config)
    try:
        model = resolve_model(role, config=config, catalog=catalog)
        status = codex_model_verification(model, effort, catalog=catalog)
    except ValueError as exc:
        return {"model": model, "effort": effort, "verification_status": "unavailable", "reason": str(exc)}
    return {"model": model, "effort": effort, "verification_status": status}


def model_role_rows(
    *, overlay: OverlaySnapshot | None = None, config: Mapping[str, Any] | None = None,
    catalog: Mapping[str, Any] | None = None, roles: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Describe the effective selections, including any individual catalog refusals."""
    snapshot = _model_role_snapshot(config, overlay)
    if not isinstance(config, EffectiveModelRoles):
        config = effective_model_roles(overlay=snapshot, bundled=config)
    rows: list[dict[str, Any]] = []
    for role in TUNABLE_ROLES if roles is None else roles:
        source = "overlay" if role in snapshot.entries else "default"
        if role == CLAUDE_ROLE:
            transport = configured_claude_critic(overlay=snapshot)
            row = {"model": transport["model"], "effort": transport["effort"], "verification_status": "manual-unverified"}
        elif role in MODEL_ROLES:
            row = _codex_model_row(role, config, catalog)
        else:
            raise overlay_problem(snapshot.path, role, "role", "is unknown")
        rows.append({"role": role, "source": source, **row})
    return rows


def _model_role_snapshot(config: Mapping[str, Any] | None, overlay: OverlaySnapshot | None) -> OverlaySnapshot:
    if isinstance(config, EffectiveModelRoles):
        if overlay is not None and overlay != config.overlay:
            raise ValueError("The model role policy and its overlay snapshot disagree")
        return config.overlay
    return configured_overlay() if overlay is None else overlay


def model_selection_provenance(
    role: str, model: str, effort: str, *, config: Mapping[str, Any] | None = None,
    overlay: OverlaySnapshot | None = None,
) -> dict[str, str]:
    """Describe the actual selected binding using the same overlay snapshot."""
    snapshot = _model_role_snapshot(config, overlay)
    if role == CLAUDE_ROLE:
        status = "manual-unverified"
    elif role in MODEL_ROLES:
        try:
            status = codex_model_verification(model, effort)
        except ValueError:
            status = "unavailable"
    else:
        raise overlay_problem(snapshot.path, role, "role", "is unknown")
    source = "overlay" if role in snapshot.entries else "default"
    result = dict(role=role, model=model, effort=effort, source=source, verification_status=status)
    if snapshot.digest is not None:
        result["overlay_sha256"] = snapshot.digest
    return result


def load_policy(name: str, *, fresh: bool = False) -> dict[str, Any]:
    """A deep copy of a current policy, requested by its bare name (``routing-policy``).

    The name is canonicalized before the schema lookup and the cache, and paths or other
    spellings are refused, so no spelling of a covered file can skip its schema.
    """
    filename = canonical_policy_filename(name)
    if filename == "model-roles.yaml":
        return effective_model_roles(fresh=fresh)
    return _read_policy(filename) if fresh else copy.deepcopy(_load_policy_cached(filename))


def provider_profile(provider_key: str | None) -> dict[str, Any]:
    providers = load_policy("provider-registry").get("providers", {})
    profile = providers.get(provider_key or "")
    if not isinstance(profile, dict):
        return {}
    value = dict(profile)
    value.setdefault("key", provider_key)
    return value


def provider_metadata_for_executor(executor: dict[str, Any]) -> dict[str, Any]:
    provider = provider_profile(executor.get("provider_key"))
    return {
        "provider_key": provider.get("key"),
        "provider_family": provider.get("family"),
        "provider_trust_tier": provider.get("trust_tier"),
        "provider_retention_class": provider.get("retention_class"),
        "provider_conflict_risk_domains": provider.get("conflict_risk_domains", []),
    }


def detect_provider_conflicts(text: str, provider_registry: dict[str, Any] | None = None) -> list[str]:
    registry = provider_registry or load_policy("provider-registry")
    conflicts: list[str] = []
    for domain, terms in registry.get("conflict_risk_terms", {}).items():
        if term_hits(text, terms):
            conflicts.append(str(domain))
    return sorted(set(conflicts))


def peer_review_policy() -> dict[str, Any]:
    return load_policy("peer-review-policy")


def route_requires_peer_review(
    *,
    route: str,
    risk: str,
    share_boundary: str,
    provider_conflict_domains: list[str],
) -> bool:
    policy = peer_review_policy()
    if bool(policy.get("required_for_routes", {}).get(route)):
        return True
    if bool(policy.get("required_for_share_boundaries", {}).get(share_boundary)):
        return True
    if risk in set(policy.get("required_for_risk_levels", [])):
        return True
    return bool(provider_conflict_domains and policy.get("required_for_provider_conflict", True))


def validate_peer_review_controls(
    *,
    primary_provider_family: str | None = None,
    peer_reviews: list[dict[str, Any]] | None = None,
    minimum_peer_reviews: int | None = None,
    provider_diversity_required: bool | None = None,
) -> dict[str, Any]:
    policy_defaults = peer_review_policy().get("defaults", {})
    minimum = int(
        minimum_peer_reviews
        if minimum_peer_reviews is not None
        else policy_defaults.get("minimum_peer_reviews", 1)
    )
    diversity_required = bool(
        provider_diversity_required
        if provider_diversity_required is not None
        else policy_defaults.get("provider_diversity_required", True)
    )
    reviews = [review for review in (peer_reviews or []) if isinstance(review, dict)]
    passed = [
        review
        for review in reviews
        if str(review.get("status", "")).strip().lower() in {"passed", "pass", "approved", "complete", "completed"}
    ]
    errors: list[str] = []
    if len(passed) < minimum:
        errors.append(f"minimum peer reviews not satisfied: required={minimum} passed={len(passed)}")
    primary = (primary_provider_family or "").strip().lower()
    passed_families = {
        str(review.get("provider_family", "") or review.get("provider", "")).strip().lower()
        for review in passed
        if str(review.get("provider_family", "") or review.get("provider", "")).strip()
    }
    if diversity_required and primary:
        if not passed_families:
            errors.append("provider diversity cannot be verified: peer review provider_family missing")
        elif not any(family != primary for family in passed_families):
            errors.append("provider diversity not satisfied")
    return {
        "valid": not errors,
        "errors": errors,
        "minimum_peer_reviews": minimum,
        "passed_peer_reviews": len(passed),
        "provider_diversity_required": diversity_required,
        "primary_provider_family": primary_provider_family,
        "passed_provider_families": sorted(passed_families),
    }


def share_boundary_disclosure_stage(share_boundary: str) -> str:
    return str(boundary_config(share_boundary).get("disclosure_stage", share_boundary))


def share_boundary_requires_escalation(share_boundary: str) -> bool:
    return bool(boundary_config(share_boundary).get("requires_disclosure_escalation"))


def boundary_config(share_boundary: str) -> dict[str, Any]:
    boundaries = load_policy("share-boundaries").get("boundaries", {})
    boundary = boundaries.get(share_boundary)
    if not isinstance(boundary, dict):
        # The name is caller input that no screen has seen yet.
        digest = hashlib.sha256(str(share_boundary).encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
        raise SystemExit(f"unknown share boundary (sha256 {digest}); known: {', '.join(sorted(boundaries))}")
    return boundary


def boundary_allows_external(share_boundary: str) -> bool:
    return bool(boundary_config(share_boundary).get("allows_external"))


def load_contracting_controls() -> dict[str, Any]:
    return load_policy("contracting-controls")


def executor_external(executor_key: str) -> bool:
    executor = executor_config(executor_key, load_policy("executor-registry"))
    return bool(executor.get("external"))


def executor_dispatch_mode(executor_key: str) -> str:
    executor = executor_config(executor_key, load_policy("executor-registry"))
    return str(executor.get("dispatch_mode", ""))
