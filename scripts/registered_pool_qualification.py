"""Signed flat entry for the registered contained pool runtime."""

from __future__ import annotations

from cwo_core.native_pool_transaction import PLAN_VERSION, validate_transaction_plan
from cwo_core.supervision import registered_pool as _runtime
_require, _check_factory_source, _PoolParent = _runtime._require, _runtime._check_factory_source, _runtime._PoolParent


def __getattr__(name: str) -> object:
    return getattr(_runtime, name)


def build_pool_qualification_runtime(plan, *, authority_path, admission, capability=None, ordinary=None):
    """Verify the original approval and assemble the pool without side effects."""
    _require(not validate_transaction_plan(plan) and plan["version"] == PLAN_VERSION
             and plan["prelude_session_count"] == 0
             and plan["budget"]["cumulative_before"] == 0, "contained-disposable-plan-required")
    _check_factory_source(plan)
    from cwo_core.supervision.registered_pool_approval import require_ordinary_custody

    require_ordinary_custody(ordinary)
    widths = (1,) if ordinary.single_worker else (2, 3)
    _require(plan["selected_model"] == ordinary.model and len(plan["children"]) in widths,
             "contained-disposable-plan-required")
    parent = _PoolParent(plan, authority_path, admission, capability, ordinary)
    return parent.runtime(), parent.bind_limits, parent.cleanup
