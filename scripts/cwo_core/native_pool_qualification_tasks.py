"""Project an ordinary pool approval into phase-specific worker tasks."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .native_pool_transaction import NativePoolTransactionError

CALIBRATION_POOL_MODE = "callback-calibration"
FINDINGS_CALIBRATION_PROMPT = (
    'Calibration only. Call `cwo_finite.exec_command` exactly once with {"argv":["git","status","--short"]}. '
    'The host will decline the command to verify the tool boundary. Wait for the control turn to be interrupted.'
)


def require_ordinary_pool_condition(condition: object, reason: str) -> None:
    if not condition:
        raise NativePoolTransactionError("registered-contained-pool-" + reason)


def ordinary_pool_tasks(
    approved: Any, children: Sequence[Mapping[str, Any]], authority: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Project a signed checkout and the installed prompt for the requested phase."""
    selected = approved.children
    require_ordinary_pool_condition({row["child_id"] for row in children} == selected.keys(), "ordinary-child-set-drift")
    require_ordinary_pool_condition(
        authority["fixture_root"] == str(approved.root / "workspaces")
        and authority["host"] == dict(approved.host_inputs)
        and authority["render_request"]["control_turn_id"] == approved.control_turn_id
        and authority["spools"] == ordinary_pool_spools(approved, authority["mode"]), "ordinary-phase-scope-drift",
    )
    tasks = {}
    for row in children:
        child = selected[row["child_id"]]
        require_ordinary_pool_condition(
            (row["bead_id"], row["worktree_identity_sha256"], row["write_paths"], row["requested_model"])
            == (child.bead_id, child.worktree_identity_sha256, child.write_paths, approved.model),
            "ordinary-child-scope-drift",
        )
        tasks[row["child_id"]] = _ordinary_task(child, authority["mode"])
    return tasks


def _ordinary_task(child: Any, mode: str) -> dict[str, Any]:
    task = {"worker_slot": child.worktree.name, "prompt": child.prompt,
            "write_path": child.write_path, "expected_utf8": child.expected_utf8,
            "completion_marker": child.completion_marker}
    if child.findings_report:
        task.update(output_mode=child.output_mode, command_count_cap=child.command_count_cap,
                    report_max_bytes=child.report_max_bytes, tool_profile=child.tool_profile)
        if mode == CALIBRATION_POOL_MODE:
            task["prompt"] = FINDINGS_CALIBRATION_PROMPT
        elif "script_sha256" in (child.tool_handoff or {}):
            task["tool_handoff"] = child.tool_handoff
    elif child.patch_preimage_sha256 is not None:
        task.update(output_mode=child.output_mode, patch_preimage_sha256=child.patch_preimage_sha256)
        if (source_range := getattr(child, "source_range", None)) is not None:
            task["source_range"] = source_range
        if sections := getattr(child, "sections", ()):
            task["sections"] = sections
    elif child.new_output:
        task.update(output_mode=child.output_mode, new_output=True, tool_build=child.tool_run is not None)
    return task


def ordinary_pool_spools(approved: Any, mode: str) -> dict[str, str]:
    field = "calibration_spool" if mode == CALIBRATION_POOL_MODE else "productive_spool"
    return {child_id: str(getattr(child, field)) for child_id, child in approved.children.items()}
