"""Signed flat entry for the registered contained pool runtime."""

from __future__ import annotations

from cwo_core.native_pool_transaction import PLAN_VERSION, validate_transaction_plan
from cwo_core.supervision import registered_pool as _runtime
_require, _check_factory_source, _PoolParent = _runtime._require, _runtime._check_factory_source, _runtime._PoolParent
MODEL = _runtime.MODEL


def __getattr__(name: str) -> object:
    return getattr(_runtime, name)


def build_pool_qualification_runtime(plan, *, authority_path, admission, capability=None, ordinary=None):
    """Assemble the original runtime and stage hooks from approved input data only.

    The admission capability and connected callback receipt already exist when
    selected. This factory verifies their original bindings without issuing or
    consuming them, launching a process or changing any filesystem state.
    """
    _require(not validate_transaction_plan(plan) and plan["version"] == PLAN_VERSION and plan["selected_model"] == MODEL
             and plan["prelude_session_count"] == 0 and len(plan["children"]) in (2, 3)
             and plan["budget"]["cumulative_before"] == 0, "contained-disposable-plan-required")
    _check_factory_source(plan)
    from cwo_core.supervision.registered_pool_approval import require_ordinary_custody

    require_ordinary_custody(ordinary)
    parent = _PoolParent(plan, authority_path, admission, capability, ordinary)
    return parent.runtime(), parent.bind_limits, parent.cleanup
