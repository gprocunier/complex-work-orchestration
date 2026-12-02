from __future__ import annotations

import hashlib
import json
import locale
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cwo_core.checked_command_process import CheckedProcessResult, run_checked_process

from .path_contract import path_components, path_within

SPEC_TYPE = "cwo-checked-command-spec"
RESULT_TYPE = "cwo-checked-command-result"
VERSION = 1
MODES = {"argv", "shell-source", "python-source"}
EXCLUDED_DIRS = {".git", ".beads", ".orchestration-audit", "__pycache__", ".pytest_cache"}


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _bytes_hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _strict_string(value: Any, path: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ValueError(f"{path} must be a string" + ("" if allow_empty else " with content"))
    return value


def _strict_bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{path} must be a boolean")
    return value


def _strict_int(value: Any, path: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{path} must be an integer >= {minimum}")
    return value


def _string_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{path} must be a list")
    return [_strict_string(item, f"{path}[{index}]", allow_empty=True) for index, item in enumerate(value)]


def _supported_version(value: Any) -> bool:
    return not isinstance(value, bool) and value == VERSION


def normalize_command_spec(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("spec must be a mapping")
    required = {
        "spec_type", "version", "command_id", "mode", "argv", "cwd", "env", "inherit_environment",
        "stdin", "source", "preflights", "mutation_intent", "allowed_paths", "timeout_seconds",
    }
    if set(value) != required:
        raise ValueError(f"spec must contain exact fields {sorted(required)}")
    if value["spec_type"] != SPEC_TYPE or not _supported_version(value["version"]):
        raise ValueError("unsupported checked-command spec type or version")
    command_id = _strict_string(value["command_id"], "command_id")
    mode = _strict_string(value["mode"], "mode")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {sorted(MODES)}")
    argv = _string_list(value["argv"], "argv")
    cwd = Path(_strict_string(value["cwd"], "cwd")).expanduser().resolve()
    if not cwd.is_dir():
        raise ValueError("cwd must be an existing directory")
    if not isinstance(value["env"], Mapping):
        raise ValueError("env must be a mapping")
    env = {_strict_string(k, "env key"): _strict_string(v, f"env.{k}", allow_empty=True) for k, v in value["env"].items()}
    inherit_environment = _strict_bool(value["inherit_environment"], "inherit_environment")
    stdin = value["stdin"]
    if stdin is not None:
        stdin = _strict_string(stdin, "stdin", allow_empty=True)
    source = value["source"]
    if mode == "argv":
        if source is not None:
            raise ValueError("argv mode requires source=null")
        if not argv:
            raise ValueError("argv mode requires at least one argv item")
    else:
        source = _strict_string(source, "source", allow_empty=True)
    if not isinstance(value["preflights"], list):
        raise ValueError("preflights must be a list")
    preflights: list[dict[str, str]] = []
    for index, item in enumerate(value["preflights"]):
        if not isinstance(item, Mapping) or set(item) != {"kind", "value"}:
            raise ValueError(f"preflights[{index}] must contain kind and value")
        kind = _strict_string(item["kind"], f"preflights[{index}].kind")
        if kind not in {"json", "json-policy", "regex"}:
            raise ValueError(f"unsupported preflight kind {kind}")
        preflights.append({"kind": kind, "value": _strict_string(item["value"], f"preflights[{index}].value", allow_empty=True)})
    mutation_intent = _strict_string(value["mutation_intent"], "mutation_intent")
    if mutation_intent not in {"none", "workspace-scoped"}:
        raise ValueError("mutation_intent must be none or workspace-scoped")
    allowed_paths = _string_list(value["allowed_paths"], "allowed_paths")
    if mutation_intent == "workspace-scoped" and not allowed_paths:
        raise ValueError("workspace-scoped mutation requires allowed_paths")
    normalized_paths: list[str] = []
    for raw_path in allowed_paths:
        # The raw root must satisfy the path contract before anything resolves
        # it: no absolute paths and no traversal, even when they land inside.
        components = path_components(raw_path)
        if components is None:
            raise ValueError(f"allowed path is not a relative contract path: {raw_path}")
        canonical = "/".join(components)
        try:
            (cwd / canonical).resolve().relative_to(cwd.resolve())
        except ValueError as exc:
            raise ValueError(f"allowed path escapes cwd: {raw_path}") from exc
        normalized_paths.append(canonical)
    timeout_seconds = _strict_int(value["timeout_seconds"], "timeout_seconds", 1)
    return {
        "spec_type": SPEC_TYPE, "version": VERSION, "command_id": command_id, "mode": mode,
        "argv": argv, "cwd": str(cwd), "env": env, "inherit_environment": inherit_environment,
        "stdin": stdin, "source": source, "preflights": preflights, "mutation_intent": mutation_intent,
        "allowed_paths": normalized_paths, "timeout_seconds": timeout_seconds,
    }


def _consume_source_operand(remaining: Any, *, attached: bool, trailing: bool) -> bool:
    """Whether consuming an option operand terminates the current cluster."""
    if not attached or not trailing:
        next(remaining, None)
    return attached


def _scan_inline_source(options: list[str], *, terminators: str, operands: str,
                        long_operands: frozenset[str], allow_plus: bool, attached_operands: bool) -> bool:
    """Scan interpreter options only, stopping at a script/module boundary."""
    remaining = iter(options)
    for option in remaining:
        if option in {"--", "-", "--help", "--version", "--help-env", "--help-xoptions", "--help-all"}:
            return False
        if not option.startswith("-") and not (allow_plus and option.startswith("+")):
            return False
        if option.startswith("--"):
            name, separator, _ = option.partition("=")
            if name in long_operands and not separator:
                next(remaining, None)
            continue
        for index, flag in enumerate(option[1:], start=1):
            if flag == "c":
                return True
            if flag in terminators:
                return False
            if flag in operands and _consume_source_operand(
                    remaining, attached=attached_operands, trailing=index < len(option) - 1):
                break
    return False


def _inline_interpreter_source(argv: list[str]) -> bool:
    """One classification/enforcement predicate with interpreter-specific grammars."""
    if not argv:
        return False
    name = Path(argv[0]).name.lower()
    if name in {"bash", "sh"}:
        # -m is job control in shells, not Python's module boundary. Shells
        # also accept +/- option clusters and rc-file options with operands.
        return _scan_inline_source(argv[1:], terminators="", operands="oO",
                                   long_operands=frozenset({"--rcfile", "--init-file"}), allow_plus=True, attached_operands=False)
    if re.fullmatch(r"python(?:[23](?:\.[0-9]+)?)?(?:d|t)?", name):
        return _scan_inline_source(argv[1:], terminators="mh?V", operands="WX",
                                   long_operands=frozenset({"--check-hash-based-pycs"}), allow_plus=False, attached_operands=True)
    return False


def classify_command_complexity(spec: Any) -> dict[str, Any]:
    normalized = normalize_command_spec(spec)
    reasons: list[str] = []
    argv = normalized["argv"]
    if normalized["mode"] != "argv":
        reasons.append("typed-source")
    if _inline_interpreter_source(argv):
        reasons.append("interpreter-inline-source")
    joined = " ".join(argv)
    if any(marker in joined for marker in ("|", ">", "<", "$(", "&&", "||", ";", "<<")):
        reasons.append("shell-metacharacters")
    quote_layers = joined.count("'") + joined.count('"')
    if quote_layers >= 4:
        reasons.append("nested-quotes")
    if normalized["preflights"]:
        reasons.append("nested-language")
    if normalized["env"]:
        reasons.append("explicit-environment")
    if normalized["mutation_intent"] != "none":
        reasons.append("mutation-command")
    return {"score": min(3, len(set(reasons))), "reasons": sorted(set(reasons)), "checked_execution_required": bool(reasons)}


SnapshotEntry = tuple[int, int, int, str | None]
WorkspaceSnapshot = tuple[tuple[int, int], dict[str, SnapshotEntry]]


def _same_scan_entry(first: os.stat_result, second: os.stat_result) -> bool:
    return (first.st_dev, first.st_ino, first.st_ctime_ns) == (
        second.st_dev, second.st_ino, second.st_ctime_ns,
    )


def _snapshot_entry(name: str, directory_fd: int) -> SnapshotEntry:
    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    digest = None
    if stat.S_ISREG(info.st_mode):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as handle:
            if not _same_scan_entry(info, os.fstat(handle.fileno())):
                raise OSError("file changed before workspace content was read")
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
    elif stat.S_ISLNK(info.st_mode):
        digest = _bytes_hash(os.fsencode(os.readlink(name, dir_fd=directory_fd)))
    if not _same_scan_entry(info, os.stat(name, dir_fd=directory_fd, follow_symlinks=False)):
        raise OSError("file changed during workspace observation")
    return info.st_mode, info.st_size, info.st_mtime_ns, digest


def _raise_scan_error(error: OSError) -> None:
    raise error


def _snapshot(root: Path) -> WorkspaceSnapshot:
    result: dict[str, SnapshotEntry] = {}
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root_fd)
        for current, dirs, files, directory_fd in os.fwalk(".", onerror=_raise_scan_error, dir_fd=root_fd):
            for name in dirs[:]:
                if name in EXCLUDED_DIRS:
                    dirs.remove(name)
                elif stat.S_ISLNK(os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode):
                    dirs.remove(name)
                    files.append(name)
            for name in files:
                path = (Path(current) / name).as_posix()
                result[path] = _snapshot_entry(name, directory_fd)
        current_root = root.lstat()
        if (info.st_dev, info.st_ino) != (current_root.st_dev, current_root.st_ino):
            raise OSError("workspace root changed during observation")
        return (info.st_dev, info.st_ino), result
    finally:
        os.close(root_fd)


def _changed(before: Mapping[str, SnapshotEntry], after: Mapping[str, SnapshotEntry]) -> list[str]:
    return sorted(key for key in set(before) | set(after) if before.get(key) != after.get(key))


def _path_allowed(path: str, allowed: list[str]) -> bool:
    return path_within(path, allowed)


def _redact(text: str, secrets: list[str]) -> str:
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return result[:4096]


def _record_process_result(
    result: dict[str, Any], process: CheckedProcessResult, encoding: str, secrets: list[str],
) -> None:
    result["execution_started"] = process.started
    result["exit_code"] = process.returncode
    if process.status != "exited":
        encoding = "utf-8"
    result["diagnostics"] = {
        stream: _redact(output.decode(encoding, errors="backslashreplace").replace("\r\n", "\n").replace("\r", "\n"), secrets)
        for stream, output in (("stdout", process.stdout), ("stderr", process.stderr))
    }
    if process.status == "exited":
        result["execution_status"] = "passed" if process.returncode == 0 else "failed"
        result["failure_class"] = None if process.returncode == 0 else "execution-failed"
    elif process.status in {"cleanup-unconfirmed", "interrupted"}:
        failure = "execution-interrupted" if process.status == "interrupted" else "process-cleanup-unconfirmed"
        result.update({"execution_status": "quarantined", "failure_class": failure, "quarantine_required": True,
                       "mutation_observation": "incomplete", "mutation_started": None})
    else:
        failures = {
            "timeout": ("failed", "execution-timeout"),
            "launch-failed": ("failed", "execution-launch-failed"),
            "supervisor-unavailable": ("blocked", "process-supervisor-unavailable"),
        }
        result["execution_status"], result["failure_class"] = failures[process.status]


def _base_result(spec: dict[str, Any], complexity: dict[str, Any]) -> dict[str, Any]:
    return {
        "result_type": RESULT_TYPE, "version": VERSION, "command_id": spec["command_id"],
        "spec_sha256": _canonical_hash(spec), "mode": spec["mode"], "complexity": complexity,
        "preflight_status": "not-run", "linter": None, "execution_status": "not-started", "exit_code": None,
        "linted_sha256": None, "executed_sha256": None, "hash_match": None,
        "execution_started": False, "mutation_started": False, "mutated_paths": [], "mutation_observation": "not-started",
        "failure_class": None, "quarantine_required": False,
        "diagnostics": {"stdout": "", "stderr": ""},
        "quoting_error_prevented": False, "avoided_retry_cycles": 0,
    }


def _prepared_argv(
    spec: dict[str, Any], result: dict[str, Any], temporary_root: Path, cwd: Path,
) -> list[str] | None:
    if spec["mode"] == "argv":
        result.update({"preflight_status": "passed", "hash_match": True})
        return list(spec["argv"])
    if spec["mode"] == "shell-source":
        artifact = temporary_root / "command.sh"
        source_bytes = spec["source"].encode("utf-8")
        artifact.write_bytes(source_bytes)
        result["linted_sha256"] = _bytes_hash(source_bytes)
        result["linter"] = "bash -n"
        try:
            lint = subprocess.run([shutil.which("bash") or "/usr/bin/bash", "-n", str(artifact)], cwd=cwd,
                                  env={}, text=True, capture_output=True, timeout=spec["timeout_seconds"])
        except (OSError, subprocess.TimeoutExpired):
            result.update({"preflight_status": "failed", "failure_class": "command-construction-failed"})
            return None
        if lint.returncode != 0:
            result.update({"preflight_status": "failed", "failure_class": "command-construction-failed", "diagnostics": {"stdout": _redact(lint.stdout, list(spec["env"].values())), "stderr": _redact(lint.stderr, list(spec["env"].values()))}, "quoting_error_prevented": True, "avoided_retry_cycles": 1})
            return None
        executable_argv = [shutil.which("bash") or "/usr/bin/bash", str(artifact), *spec["argv"]]
    else:
        artifact = temporary_root / "command.py"
        source_bytes = spec["source"].encode("utf-8")
        artifact.write_bytes(source_bytes)
        result["linted_sha256"] = _bytes_hash(source_bytes)
        result["linter"] = "py_compile"
        try:
            py_compile.compile(str(artifact), doraise=True)
        except py_compile.PyCompileError as exc:
            result.update({"preflight_status": "failed", "failure_class": "command-construction-failed", "diagnostics": {"stdout": "", "stderr": _redact(str(exc), list(spec["env"].values()))}, "quoting_error_prevented": True, "avoided_retry_cycles": 1})
            return None
        executable_argv = [sys.executable, str(artifact), *spec["argv"]]
    result["preflight_status"] = "passed"
    result["executed_sha256"] = _bytes_hash(artifact.read_bytes())
    result["hash_match"] = result["linted_sha256"] == result["executed_sha256"]
    if not result["hash_match"]:
        result.update({"execution_status": "blocked", "failure_class": "checked-executed-hash-mismatch",
                       "quarantine_required": True})
        return None
    return executable_argv


def execute_checked_command(value: Any) -> dict[str, Any]:
    try:
        spec = normalize_command_spec(value)
    except ValueError as exc:
        result = {
            "result_type": RESULT_TYPE, "version": VERSION, "command_id": str(value.get("command_id", "invalid")) if isinstance(value, Mapping) else "invalid",
            "spec_sha256": _canonical_hash(value) if isinstance(value, Mapping) else _canonical_hash({"invalid": True}),
            "mode": str(value.get("mode", "invalid")) if isinstance(value, Mapping) else "invalid",
            "complexity": {"score": 0, "reasons": [], "checked_execution_required": True},
            "preflight_status": "failed", "linter": "spec-validator", "execution_status": "not-started", "exit_code": None,
            "linted_sha256": None, "executed_sha256": None, "hash_match": None, "execution_started": False,
            "mutation_started": False, "mutated_paths": [], "mutation_observation": "not-started",
            "failure_class": "command-construction-failed",
            "quarantine_required": False, "diagnostics": {"stdout": "", "stderr": str(exc)[:4096]},
            "quoting_error_prevented": True, "avoided_retry_cycles": 1,
        }
        return result
    complexity = classify_command_complexity(spec)
    result = _base_result(spec, complexity)
    argv = spec["argv"]
    if spec["mode"] == "argv" and _inline_interpreter_source(argv):
        result.update({"preflight_status": "failed", "linter": "typed-source-policy", "failure_class": "typed-source-required", "quoting_error_prevented": True, "avoided_retry_cycles": 1})
        return result
    try:
        for preflight in spec["preflights"]:
            if preflight["kind"] in {"json", "json-policy"}:
                parsed = json.loads(preflight["value"])
                if preflight["kind"] == "json-policy" and not isinstance(parsed, Mapping):
                    raise ValueError("json-policy preflight requires an object")
            else:
                re.compile(preflight["value"])
    except (ValueError, json.JSONDecodeError, re.error, RecursionError) as exc:
        result.update({"preflight_status": "failed", "linter": "nested-language", "failure_class": "command-construction-failed", "diagnostics": {"stdout": "", "stderr": str(exc)[:4096]}, "quoting_error_prevented": True, "avoided_retry_cycles": 1})
        return result

    cwd = Path(spec["cwd"])
    environment = dict(os.environ) if spec["inherit_environment"] else {}
    environment.update(spec["env"])
    try:
        root_identity, before = _snapshot(cwd)
    except (OSError, AttributeError):
        result.update({"execution_status": "blocked", "failure_class": "workspace-observation-incomplete",
                       "mutation_observation": "incomplete"})
        return result
    with tempfile.TemporaryDirectory(prefix="cwo-checked-command-", ignore_cleanup_errors=True) as temporary:
        temporary_root = Path(temporary)
        executable_argv = _prepared_argv(spec, result, temporary_root, cwd)
        if executable_argv is None:
            return result
        encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
        command_input = spec["stdin"]
        completed = run_checked_process(
            executable_argv, cwd=cwd, env=environment,
            input_bytes=command_input.encode(encoding) if command_input is not None else None,
            timeout=spec["timeout_seconds"],
        )
        _record_process_result(result, completed, encoding, list(spec["env"].values()))
    if result["quarantine_required"] or not result["execution_started"]:
        return result
    try:
        current_identity, after = _snapshot(cwd)
        if current_identity != root_identity:
            raise OSError("workspace root changed between observations")
    except OSError:
        result.update({"execution_status": "quarantined", "failure_class": "workspace-observation-incomplete",
                       "mutation_observation": "incomplete", "mutation_started": None, "quarantine_required": True})
        return result
    result["mutation_observation"] = "workspace-only"
    mutated = _changed(before, after)
    result["mutated_paths"] = mutated
    result["mutation_started"] = bool(mutated)
    outside = [path for path in mutated if not _path_allowed(path, spec["allowed_paths"])]
    if spec["mutation_intent"] == "none" and mutated:
        outside = mutated
    if outside:
        result.update({"failure_class": "scope-violation", "quarantine_required": True, "execution_status": "quarantined"})
    return result
