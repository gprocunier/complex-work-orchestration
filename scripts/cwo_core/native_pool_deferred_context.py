"""Stable contained pool qualification bindings and checked entry points."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .native_pool_contracts import canonical_sha256
from .native_pool_deferred_attestation import (
    DeferredAttestationError as DeferredAttestationError,
    DeferredWorkerTurnEvidence as DeferredWorkerTurnEvidence,
    ObservedExchangeDigest as ObservedExchangeDigest,
    ProvisionalWorkerStartup as ProvisionalWorkerStartup,
    QUALIFICATION_TOOL as QUALIFICATION_TOOL,
    require_deferred_attestation as require_deferred_attestation,
    require_deferred_deadline as require_deferred_deadline,
)
from .native_pool_qualification_stage import (
    ContainedPoolAdmission as ContainedPoolAdmission,
    ContainedPoolSelection as ContainedPoolSelection,
    QualificationCalibration as QualificationCalibration,
    contained_pool_child_binding_errors as contained_pool_child_binding_errors,
    contained_pool_tool_validation_active as contained_pool_tool_validation_active,
    contained_selection_binding as contained_selection_binding,
    is_claimed_contained_pool_admission as is_claimed_contained_pool_admission,
    require_contained_pool_dispatch as require_contained_pool_dispatch,
)

QUALIFICATION_MODEL = "gpt-6.2-sol"
QUALIFICATION_EFFORT = "xhigh"
QUALIFICATION_TIER = "default"
QUALIFICATION_PROFILE = "cwo-pool-contained"
QUALIFICATION_SURFACE = "connected-codex"
QUALIFICATION_ADAPTER_VERSION = "pool-contained-v1"


def contained_plan_binding(plan: Mapping[str, Any]) -> str:
    """Commit to the signed plan's prospective factory selection without issuing it."""
    return canonical_sha256({
        "scope": "stock-codex-contained-pool",
        "plan_sha256": plan["plan_sha256"],
        "runtime_adapter_path": plan["runtime_adapter_path"],
        "runtime_adapter_sha256": plan["runtime_adapter_sha256"],
        "model": QUALIFICATION_MODEL,
        "effort": QUALIFICATION_EFFORT,
        "service_tier": QUALIFICATION_TIER,
        "profile": QUALIFICATION_PROFILE,
    })
