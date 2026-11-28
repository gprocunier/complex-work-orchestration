"""Original offline profile adapter and method identity checks."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cwo_core import offline_validation_snapshot as _values
from .live_thread import LiveThreadAdapter

_CAPABILITIES = {"EXAMPLE_FINITE": "finite", "EXAMPLE_STDIN": "authorized-stdin"}
_METHODS = {
    name: (getattr(LiveThreadAdapter, name), isinstance(descriptor, staticmethod))
    for name, descriptor in vars(LiveThreadAdapter).items()
    if callable(getattr(LiveThreadAdapter, name))
}


class InputError(ValueError):
    """A pre-effect refusal in the finite fake adapter."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise InputError(message)


def _encode(value: object) -> bytes:
    return _values._snapshot(value, 65536)


class OfflineProfileAdapter(LiveThreadAdapter):
    """Original native driver with an explicit fake named-profile start validator."""

    def _validate_effective_boundary(self, boundary: Mapping[str, Any]) -> None:
        _profile_start(boundary, self.worktree)
        # Validate the remaining original invariants without changing the actual
        # issued request, captured boundary, response, or dispatched server.
        view = copy.deepcopy(boundary)
        request = view["thread_start"]["request"]
        for key in ("permissions", "approvalsReviewer", "ephemeral"):
            request.pop(key)
        request.update(sandbox="workspace-write" if self.mutable else "read-only", approvalPolicy="never")
        view["thread_start"]["response"]["approvalPolicy"] = "never"
        view["thread_response"]["approvalPolicy"] = "never"
        super()._validate_effective_boundary(view)


_PROFILE_VALIDATOR = OfflineProfileAdapter._validate_effective_boundary


def require_original_adapter(adapter: object) -> None:
    _need(type(adapter) is OfflineProfileAdapter, "The exact original or offline profile adapter is required.")
    for name, (original, static) in _METHODS.items():
        expected = _PROFILE_VALIDATOR if name == "_validate_effective_boundary" else original
        bound = getattr(adapter, name)
        observed = bound if static else getattr(bound, "__func__", None)
        _need(observed is expected and (static or getattr(bound, "__self__", None) is adapter),
              "Original native adapter methods and the exact offline profile validator are required.")


def _profile_start(boundary: Mapping[str, Any], worker: Path) -> str:
    request = boundary["thread_start"]["request"]
    response = boundary["thread_start"]["response"]
    _need(_encode(response) == _encode(boundary["thread_response"])
          and _encode(response.get("thread")) == _encode(boundary["thread"]),
          "Original issued response, adapter response and thread must agree before validation.")
    selected = request.get("permissions")
    _need(selected in _CAPABILITIES, "The actually issued thread requires a known named profile.")
    expected = {"model": response["model"], "allowProviderModelFallback": False,
        "permissions": selected, "approvalPolicy": "untrusted", "approvalsReviewer": "user",
        "ephemeral": True, "cwd": str(worker), "runtimeWorkspaceRoots": [str(worker)]}
    _need(_encode(request) == _encode(expected), "Actual thread selectors, approval settings or workspace differ.")
    _need(response.get("activePermissionProfile") == {"id": selected, "extends": None}
          and response.get("approvalPolicy") == "untrusted" and response.get("approvalsReviewer") == "user",
          "Actual named-profile readback or approval settings differ from the issued thread.")
    return selected
