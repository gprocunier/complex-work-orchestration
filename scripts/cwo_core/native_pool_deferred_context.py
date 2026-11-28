"""Stable contained pool qualification bindings and checked entry points."""

from __future__ import annotations

from .native_pool_deferred_attestation import (
    DeferredAttestationError as DeferredAttestationError,
    ProvisionalWorkerStartup as ProvisionalWorkerStartup,
    QUALIFICATION_TOOL as QUALIFICATION_TOOL,
    require_deferred_attestation as require_deferred_attestation,
)
from .native_pool_qualification_stage import (
    ContainedPoolAdmission as ContainedPoolAdmission,
    contained_pool_child_binding_errors as contained_pool_child_binding_errors,
    contained_pool_tool_validation_active as contained_pool_tool_validation_active,
    is_claimed_contained_pool_admission as is_claimed_contained_pool_admission,
    require_contained_pool_dispatch as require_contained_pool_dispatch,
)

QUALIFICATION_PROFILE = "cwo-pool-contained"
QUALIFICATION_SURFACE = "connected-codex"
QUALIFICATION_ADAPTER_VERSION = "pool-contained-v1"
