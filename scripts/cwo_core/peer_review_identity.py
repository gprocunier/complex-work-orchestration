"""Recorded peer-review model identities; shared adjudication provenance, no dispatch effects."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from typing import Any

from .adjudication import dispatch_provenance
from .errors import CWOPolicyError
from .model_identities import is_hidden_codex_model, model_family_role, reviewer_rank, role_for_model
from .model_role_overlay import ModelRoleOverlayError, validate_overlay
from .policy import (
    ASTRA_CRITIC_EXECUTOR, CLAUDE_CRITIC_EXECUTOR, bundled_claude_critic, configured_claude_critic,
    gemini_critic_efforts, load_bundled_model_roles, load_policy,
)
from .host_records import configured_store

IDENTITY_FIELDS = frozenset({"provider", "model_family", "model_id", "reasoning_effort", "dispatch_id"})
_SEPARATION_FIELDS = frozenset({"level", "executor_identity", "executor_session_id", "reviewer_session_id",
                              "executor_dispatch_sha256", "reviewer_dispatch_sha256"})
DispatchReader = Callable[[str], dict[str, Any]]
DispatchObservation = tuple[str, str, DispatchReader]
_OVERLAY_ROLES = {
    ("anthropic", "claude", "anthropic_manual", CLAUDE_CRITIC_EXECUTOR): "claude",
    ("openai", "gpt", "internal_codex", "codex_architecture_critic"): "sol",
    ("openai", "gpt", "internal_codex", ASTRA_CRITIC_EXECUTOR): "astra",
    ("openai", "gpt", "internal_codex", "internal_worker_sol"): "sol",
}


def identity_token(value: object) -> str:
    """Constrain every identity component before file selection or persistence."""
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}", value) is None:
        raise CWOPolicyError("peer-review identity requires 1..128 ASCII identity characters")
    return value


def review_identity(value: object) -> dict[str, str]:
    if type(value) is not dict or set(value) != IDENTITY_FIELDS:
        raise CWOPolicyError("peer-review identity requires provider/model_family/model_id/reasoning_effort/dispatch_id")
    identity = {name: identity_token(item) for name, item in value.items()}
    if "/" in identity["dispatch_id"]:
        raise CWOPolicyError("peer-review dispatch id must be a single file component")
    return identity


def _configured_external_review_model(provider: str, model_id: str, historical: bool) -> dict[str, Any] | None:
    if provider == "google" and model_id in gemini_critic_efforts(historical=historical):
        return {"model_family": "gemini", "stronger_than": []}
    if provider == "anthropic":
        transport = bundled_claude_critic() if historical else configured_claude_critic()
        if model_id == transport["model"] or (historical and model_id == transport.get("previous")):
            return {"model_family": "claude", "stronger_than": []}
    return None


def _bundled_codex_rank(model_id: str) -> int | None:
    config = load_bundled_model_roles()
    role = model_family_role(model_id)
    if role is None:
        return None
    entry = config["roles"][role]
    if model_id in (entry.get("current"), entry.get("pin"), entry.get("previous")):
        return reviewer_rank(role, config=config)
    return None


def registered_review_model(provider: str, model_id: str, *, historical: bool = False) -> dict[str, Any] | None:
    """Resolve family and ordering metadata for a recorded exact model."""
    if is_hidden_codex_model(model_id):
        return None
    models = load_policy("provider-registry").get("review_models", {})
    recorded = models.get(provider, {}).get(model_id)
    if configured := _configured_external_review_model(provider, model_id, historical):
        return configured
    if provider != "openai" or (historical and recorded is not None):
        return recorded
    try:
        role = None if historical else role_for_model(model_id)
        rank = _bundled_codex_rank(model_id) if historical else (reviewer_rank(role) if role else None)
    except ValueError as exc:
        raise CWOPolicyError(f"peer-review model role resolution failed: {exc}") from exc
    return {"model_family": "gpt", "reviewer_rank": rank} if rank is not None else None


def _selection_from_prepared(dispatch: dict[str, Any], read: DispatchReader) -> dict[str, Any]:
    parent = read(dispatch["prepared_record_sha256"])
    fields = ("dispatch_id", "dispatch_role", "provider", "provider_key", "executor", "request_sha256", "packet_sha256")
    if (parent.get("record_type") != "dispatch" or parent.get("stage", "prepared") != "prepared"
            or any(parent.get(field) != dispatch.get(field) for field in fields)):
        return {}
    original = parent["evaluation_metadata"].get("model_selection")
    actual = dispatch["evaluation_metadata"].get("model_selection")
    return original if type(original) is dict and original == actual else {}


def _historical_overlay_model(identity: dict[str, str], session: str, digest: str, read: DispatchReader,
                              *, executor: bool) -> dict[str, Any] | None:
    dispatch = read(digest)
    if (dispatch.get("record_type") != "dispatch" or dispatch.get("stage") != "observed" or dispatch.get("session_id") != session
            or any(dispatch.get(key) != item for key, item in identity.items())):
        return None
    role = _OVERLAY_ROLES.get((identity["provider"], identity["model_family"], dispatch.get("provider_key"),
                               dispatch.get("executor")))
    if role is None:
        return None
    selection = _selection_from_prepared(dispatch, read)
    overlay_digest = selection.get("overlay_sha256")
    if ((selection.get("source"), selection.get("role"), selection.get("model"), selection.get("effort"))
            != ("overlay", role, identity["model_id"], identity["reasoning_effort"])
            or type(overlay_digest) is not str or re.fullmatch(r"[0-9a-f]{64}", overlay_digest) is None):
        return None
    if role == "claude":
        return _historical_claude_model(dispatch, selection)
    if _observed_codex_critic(dispatch, selection, role) or (executor and _observed_ranked_worker(dispatch, selection)):
        return {"model_family": "gpt", "reviewer_rank": reviewer_rank(role, config=load_bundled_model_roles())}
    return None


def _historical_claude_model(dispatch: dict[str, Any], selection: dict[str, Any]) -> dict[str, Any] | None:
    if (dispatch["evaluation_metadata"].get("dispatch_mode") != "manual_ui"
            or selection.get("verification_status") != "manual-unverified"):
        return None
    try:
        validate_overlay({"claude": {"model": selection["model"], "effort": selection["effort"]}})
    except ModelRoleOverlayError:
        return None
    return {"model_family": "claude", "stronger_than": []}


def _observed_codex_critic(dispatch: dict[str, Any], selection: dict[str, Any], role: str) -> bool:
    metadata = dispatch["evaluation_metadata"]
    workload = metadata.get("dispatch_workload")
    if type(workload) is not dict or type(workload.get("execution")) is not dict:
        return False
    execution = workload["execution"]
    binding = (execution.get("executor"), execution.get("provider"), execution.get("model"), execution.get("effort"))
    return (metadata.get("dispatch_mode") == "main_thread_review" and selection.get("verification_status") == "listed"
            and model_family_role(selection["model"]) == role
            and workload.get("request_sha256") == dispatch.get("request_sha256")
            and binding == (dispatch["executor"], dispatch["provider_key"], selection["model"], selection["effort"]))


def _observed_ranked_worker(dispatch: dict[str, Any], selection: dict[str, Any]) -> bool:
    metadata = dispatch["evaluation_metadata"]
    if (dispatch.get("executor") != "internal_worker_sol" or dispatch.get("dispatch_role") != "executor"
            or metadata.get("dispatch_mode") != "registered-native-n1"):
        return False
    confirmation = metadata.get("model_confirmation")
    if type(confirmation) is not dict or selection.get("verification_status") != "listed":
        return False
    binding = (confirmation.get("session_id"), confirmation.get("model"), confirmation.get("effort"),
               confirmation.get("return_sha256"), confirmation.get("verification_status"))
    expected = (dispatch["session_id"], selection["model"], selection["effort"], dispatch["observation_sha256"], "confirmed")
    boundary = confirmation.get("boundary_sha256")
    return (binding == expected and model_family_role(selection["model"]) == "sol"
            and type(boundary) is str and re.fullmatch(r"[0-9a-f]{64}", boundary) is not None
            and bool(identity_token(confirmation.get("turn_id"))))


def _registered_model(identity: dict[str, str], *, historical: bool = False,
                      observation: DispatchObservation | None = None, executor: bool = False) -> dict[str, Any]:
    model = registered_review_model(identity["provider"], identity["model_id"], historical=historical)
    if model is None and historical and observation is not None:
        model = _historical_overlay_model(identity, *observation, executor=executor)
    if model is None or model["model_family"] != identity["model_family"]:
        raise CWOPolicyError("peer-review recorded model family is not registered for this provider/model")
    return model


require_registered_review_model = _registered_model


def _stronger_reviewer(executor_id: str, executor_model: dict[str, Any], reviewer_model: dict[str, Any]) -> bool:
    executor_rank, reviewer_strength = executor_model.get("reviewer_rank"), reviewer_model.get("reviewer_rank")
    if executor_rank is not None and reviewer_strength is not None:
        return reviewer_strength > executor_rank
    return executor_id in reviewer_model.get("stronger_than", [])


def separation_level(executor: dict[str, str], reviewer: dict[str, str],
                     executor_session: str, reviewer_session: str, *, historical: bool = False,
                     observations: tuple[DispatchObservation | None, DispatchObservation | None] | None = None) -> str:
    if executor["dispatch_id"] == reviewer["dispatch_id"]:
        raise CWOPolicyError("peer-review same dispatch is refused")
    if executor_session == reviewer_session:
        raise CWOPolicyError("peer-review same session is refused")
    if executor["model_id"] == reviewer["model_id"]:
        raise CWOPolicyError("peer-review same model at any effort is refused")
    own_observation, review_observation = observations or (None, None)
    executor_model = _registered_model(executor, historical=historical, observation=own_observation, executor=True)
    reviewer_model = _registered_model(reviewer, historical=historical, observation=review_observation)
    if (executor["provider"], executor["model_family"]) != (reviewer["provider"], reviewer["model_family"]):
        return "cross-family"
    if not _stronger_reviewer(executor["model_id"], executor_model, reviewer_model):
        raise CWOPolicyError("peer-review same-family reviewer is not a policy-approved stronger model")
    return "escalation"


def _recorded_dispatch(dispatch_id: str) -> tuple[dict[str, Any], dict[str, str], str]:
    """Only host-written, chain-verified records establish dispatch identity."""
    identity_token(dispatch_id)
    if "/" in dispatch_id or dispatch_id in (".", ".."):
        raise CWOPolicyError("peer-review dispatch id must be a single file component")
    record = configured_store().require_dispatch(dispatch_id)
    identity = review_identity({name: record.get(name) for name in IDENTITY_FIELDS})
    identity_token(record.get("session_id"))
    # Executor registry claims remain a consistency check when the host records
    # an executor alias. Authority is the host record and its chain event.
    if record.get("executor") is not None:
        provenance = dispatch_provenance({**{key: value for key, value in record.items() if value is not None},
            "record_type": "cwo-dispatch-record", "version": 1,
            "candidate": "host-recorded-dispatch", "return_sha256": "0" * 64})
        if provenance["known"] is not True or provenance["provider_family"] != identity["provider"]:
            raise CWOPolicyError("peer-review dispatch provenance is unresolved or conflicting")
    return record, identity, record["_record_sha256"]


recorded_dispatch = _recorded_dispatch


def require_observed_worker_return(dispatch: dict[str, Any], receipt: dict[str, Any]) -> None:
    metadata = dispatch["evaluation_metadata"]
    if (metadata.get("dispatch_mode") == "registered-native-n1" and dispatch.get("stage") == "observed"
            and dispatch.get("observation_sha256") != receipt.get("return_sha256")):
        raise CWOPolicyError("peer-review native completion does not bind the received return")


def recorded_separation(inputs: dict[str, Any], reviewer: dict[str, str], *, historical: bool = False) -> dict[str, Any]:
    store = configured_store()
    returned = hashlib.sha256(inputs["text"].encode("utf-8")).hexdigest()
    receipt = store.require_return(inputs["dispatch_id"], returned)
    own, executor, own_sha = _recorded_dispatch(inputs["dispatch_id"])
    if receipt["dispatch_record_sha256"] != own_sha:
        raise CWOPolicyError("peer-review executor dispatch return digest binding mismatch")
    require_observed_worker_return(own, receipt)
    if own.get("dispatch_role") != "executor":
        raise CWOPolicyError("peer-review executor dispatch must record the executor role")
    if inputs.get("executor") is not None and own.get("executor") != inputs["executor"]:
        raise CWOPolicyError("peer-review executor identity does not match recorded return")
    review, observed, review_sha = _recorded_dispatch(reviewer["dispatch_id"])
    if review.get("dispatch_role") != "peer-review":
        raise CWOPolicyError("peer-review reviewer dispatch must record the peer-review role")
    if observed != reviewer:
        raise CWOPolicyError("peer-review identity does not match recorded review dispatch")
    record = inputs["peer_review_record"]
    target = {"dispatch_id": inputs["dispatch_id"], "return_sha256": record["return_sha256"],
              "evaluation_sha256": record["evaluation_sha256"]}
    if review.get("review_target") != target:
        raise CWOPolicyError("peer-review recorded dispatch does not bind this exact review target")
    from .peer_review import pending_evaluation_sha256
    store.require_return(reviewer["dispatch_id"], pending_evaluation_sha256(record))
    own_session, review_session = own["session_id"], review["session_id"]
    level = separation_level(executor, observed, own_session, review_session, historical=historical,
                             observations=((own_session, own_sha, store.get), (review_session, review_sha, store.get)))
    return {"level": level, "executor_identity": executor,
        "executor_session_id": own["session_id"], "reviewer_session_id": review["session_id"],
        "executor_dispatch_sha256": own_sha, "reviewer_dispatch_sha256": review_sha}


def validate_separation(reviewer: dict[str, str], value: object, *, read_dispatch: DispatchReader | None = None) -> dict[str, Any]:
    """Bound the persisted metadata; evaluation already resolved the source files."""
    if type(value) is not dict or set(value) != _SEPARATION_FIELDS:
        raise CWOPolicyError("peer-review requires complete recorded separation metadata")
    executor = review_identity(value["executor_identity"])
    sessions = [identity_token(value[name]) for name in ("executor_session_id", "reviewer_session_id")]
    for name in ("executor_dispatch_sha256", "reviewer_dispatch_sha256"):
        if type(value[name]) is not str or re.fullmatch(r"[0-9a-f]{64}", value[name]) is None:
            raise CWOPolicyError("peer-review separation requires dispatch SHA-256 digests")
    observations = None
    if read_dispatch is not None:
        observations = ((sessions[0], value["executor_dispatch_sha256"], read_dispatch),
                        (sessions[1], value["reviewer_dispatch_sha256"], read_dispatch))
    if value["level"] != separation_level(executor, reviewer, *sessions, historical=True, observations=observations):
        raise CWOPolicyError("peer-review separation level mismatch")
    return value
