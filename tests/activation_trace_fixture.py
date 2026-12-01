"""Expected tool traces for activation preview and fake live-thread tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cwo_core.native_activation_preview import MUTABLE_PATCH_INPUT, NativeActivationPreviewError


def _activation_argument_hash(arguments: Any) -> str:
    """Match the trusted transport's canonical argument digest."""

    encoded = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def fixed_activation_tool_trace(
    profile: str,
    ordinal: int,
    *,
    worktree: Path | str,
) -> list[dict[str, Any]]:
    """Compile the exact trusted trace required by a fixed activation profile."""

    worktree_value = str(Path(worktree))

    def exec_hashes(command: str) -> list[str]:
        return sorted(
            {
                _activation_argument_hash({"cmd": command}),
                _activation_argument_hash(
                    {"cmd": command, "workdir": worktree_value}
                ),
                _activation_argument_hash(
                    {
                        "cmd": command,
                        "workdir": worktree_value,
                        "login": False,
                    }
                ),
            }
        )

    if profile in {"n1-read-only", "n2-read-only"}:
        calls = (
            (
                "exec_command",
                exec_hashes("git rev-parse HEAD"),
                "read",
                [],
            ),
            (
                "exec_command",
                exec_hashes("sha256sum data/shared.txt"),
                "read",
                ["data/shared.txt"],
            ),
        )
    elif profile == "n1-mutable" and ordinal == 0:
        calls = (
            (
                "apply_patch",
                [_activation_argument_hash(MUTABLE_PATCH_INPUT)],
                "write",
                ["targets/activation.txt"],
            ),
            (
                "exec_command",
                exec_hashes("git diff --check"),
                "test",
                [],
            ),
        )
    else:
        raise NativeActivationPreviewError(
            "activation-tool-trace-profile-invalid"
        )
    return [
        {
            "sequence": sequence,
            "tool": tool,
            "canonical_argument_hashes": argument_hashes,
            "action_class": action_class,
            "determinable_target_paths": target_paths,
            "pairing_status": "paired",
            "result_kind": "paired-success",
            "exit_code": 0,
        }
        for sequence, (
            tool,
            argument_hashes,
            action_class,
            target_paths,
        ) in enumerate(calls)
    ]
