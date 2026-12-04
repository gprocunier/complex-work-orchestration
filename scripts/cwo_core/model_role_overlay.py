"""Read and update the private user configuration for existing model roles."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
from uuid import uuid4

from .host_records import HostRecordError, read_host_audit_bytes
from .model_identities import MODEL_ROLES, model_family_role
from .policy_schema import strict_json_loads
from .private_artifact import artifact_path, sha256_bytes

CLAUDE_ROLE = "claude"
TUNABLE_ROLES = (*MODEL_ROLES, CLAUDE_ROLE)
ROLE_EFFORTS = {
    "sol": ("low", "medium", "high", "xhigh"),
    "astra": ("high", "xhigh"),
    "luna": ("high",),
    "terra": ("medium",),
    CLAUDE_ROLE: ("low", "medium", "high", "xhigh", "max"),
}
_MAX_BYTES = 8192
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_CLAUDE_MODEL = re.compile(r"claude-(?:opus|sonnet|haiku)-[1-9][0-9]*(?:-[0-9]+)*")


class ModelRoleOverlayError(ValueError):
    """An invalid overlay or an ineligible selection."""


@dataclass(frozen=True)
class OverlaySnapshot:
    path: Path
    entries: dict[str, dict[str, str]]
    digest: str | None


class EffectiveModelRoles(dict[str, Any]):
    """Keep overlay provenance alongside the existing policy document shape."""

    def __init__(self, bundled: Mapping[str, Any], overlay: OverlaySnapshot) -> None:
        super().__init__(bundled)
        self.overlay = overlay


_startup_model_roles: EffectiveModelRoles | None = None


def overlay_path() -> Path:
    configured = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    home = artifact_path(Path.home())
    config_root = artifact_path(configured) if configured.is_absolute() else home / ".config"
    if config_root.is_relative_to(home):
        # Resolve only the standard home anchor. The remaining path is opened without links.
        config_root = home.resolve() / config_root.relative_to(home)
    return config_root / "cwo" / "model-roles.yaml"


def configure_model_role_snapshot(config: EffectiveModelRoles | None) -> None:
    global _startup_model_roles
    _startup_model_roles = deepcopy(config)


def _startup_config_matches() -> bool:
    return _startup_model_roles is not None and _startup_model_roles.overlay.path == overlay_path()


def configured_model_roles() -> EffectiveModelRoles | None:
    """Return the captured runtime policy, when startup has selected one."""
    return deepcopy(_startup_model_roles) if _startup_config_matches() else None


def configured_overlay() -> OverlaySnapshot:
    """Keep runtime selection fixed after startup. Management commands read current bytes."""
    config = _startup_model_roles
    if config is not None and config.overlay.path == overlay_path():
        return deepcopy(config.overlay)
    return read_overlay()


def overlay_problem(path: Path, role: str, field: str, reason: str) -> ModelRoleOverlayError:
    return ModelRoleOverlayError(
        f"{path}: role {role!r} field {field!r} {reason}. "
        f"Use `cwo models set {role} MODEL` or `cwo models reset {role}`."
    )


def _validate_field(path: Path, role: str, field: str, value: str) -> None:
    if field == "effort" and value not in ROLE_EFFORTS[role]:
        raise overlay_problem(path, role, field, f"must be one of {', '.join(ROLE_EFFORTS[role])}")
    if field == "selection" and value not in ("explicit", "latest-in-family"):
        raise overlay_problem(path, role, field, "must be explicit or latest-in-family")
    if field in {"model", "pin"}:
        if role == CLAUDE_ROLE:
            if _CLAUDE_MODEL.fullmatch(value) is None:
                raise overlay_problem(path, role, field, "must be an exact, versioned Claude model ID")
        elif model_family_role(value) != role:
            raise overlay_problem(path, role, field, f"must be an exact Codex model in the {role} family")


def _validate_entry(path: Path, role: str, entry: object) -> None:
    if role not in TUNABLE_ROLES:
        raise overlay_problem(path, role, "role", "is unknown")
    if not isinstance(entry, dict) or not entry:
        raise overlay_problem(path, role, "entry", "must be a nonempty object")
    fields = {"model", "effort"} if role == CLAUDE_ROLE else {"model", "effort", "selection", "pin"}
    for field, value in entry.items():
        if field not in fields:
            raise overlay_problem(path, role, field, "is unsupported")
        if not isinstance(value, str) or not 0 < len(value) <= 128:
            raise overlay_problem(path, role, field, "must be a nonempty string of at most 128 characters")
        _validate_field(path, role, field, value)


def validate_overlay(entries: Mapping[str, Any], *, path: Path | None = None) -> None:
    target = overlay_path() if path is None else path
    if not isinstance(entries, Mapping):
        raise ModelRoleOverlayError(f"{target}: expected an object keyed by model role")
    for role, entry in entries.items():
        _validate_entry(target, role, entry)


def _open_component(parent: int, name: str, *, create: bool) -> int:
    try:
        return os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        if not create:
            raise
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        os.fsync(parent)
    except FileExistsError:
        pass
    return os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)


def _owner_private(directory: int) -> bool:
    info = os.fstat(directory)
    return info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


def _open_directory(path: Path, *, create: bool) -> int:
    directory = os.open(path.anchor, _DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            child = _open_component(directory, part, create=create)
            os.close(directory)
            directory = child
        if create and not _owner_private(directory):
            raise ModelRoleOverlayError(f"{path} must be an owner-private directory with mode 0700")
    except (OSError, ModelRoleOverlayError):
        os.close(directory)
        raise
    return directory


def _read(directory: int, path: Path) -> OverlaySnapshot:
    try:
        if not _owner_private(directory):
            os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            raise ModelRoleOverlayError(f"{path}: configuration directory must be owner-private with mode 0700")
        raw = read_host_audit_bytes(directory, path.name, _MAX_BYTES)
    except FileNotFoundError:
        return OverlaySnapshot(path, {}, None)
    except (OSError, HostRecordError) as exc:
        raise ModelRoleOverlayError(f"{path}: expected a private regular file with mode 0600: {exc}") from exc
    try:
        entries = strict_json_loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ModelRoleOverlayError(f"{path}: invalid JSON-compatible YAML: {exc}") from exc
    if not isinstance(entries, dict):
        raise ModelRoleOverlayError(f"{path}: expected an object keyed by model role")
    return OverlaySnapshot(path, entries, sha256_bytes(raw))


def read_overlay(path: Path | None = None) -> OverlaySnapshot:
    """Read private file bytes once and bind the validated entries to their digest."""
    target = artifact_path(path or overlay_path())
    try:
        # Probe absence without opening the root or the user's configuration directories.
        target.lstat()
        directory = _open_directory(target.parent, create=False)
    except FileNotFoundError:
        return OverlaySnapshot(target, {}, None)
    except (OSError, ModelRoleOverlayError) as exc:
        raise ModelRoleOverlayError(f"{target}: cannot open private configuration directory: {exc}") from exc
    try:
        result = _read(directory, target)
        validate_overlay(result.entries, path=target)
        return result
    finally:
        os.close(directory)


def _replace(directory: int, name: str, raw: bytes) -> None:
    temporary = f".model-roles-{uuid4().hex}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _apply_update(
    directory: int, target: Path, transform: Callable[[dict[str, Any]], dict[str, Any]],
    validate: Callable[[OverlaySnapshot], None] | None,
) -> OverlaySnapshot:
    current = _read(directory, target)
    entries = transform(deepcopy(current.entries))
    validate_overlay(entries, path=target)
    raw = (json.dumps(entries, indent=2, sort_keys=True) + "\n").encode("utf-8")
    candidate = OverlaySnapshot(target, entries, sha256_bytes(raw) if entries else None)
    unchanged = entries == current.entries and (entries or current.digest is None)
    if validate is not None:
        validate(current if unchanged else candidate)
    if unchanged:
        return current
    if _read(directory, target).digest != current.digest:
        raise ModelRoleOverlayError(f"{target}: changed during validation. Retry the update.")
    if entries:
        _replace(directory, target.name, raw)
    else:
        os.unlink(target.name, dir_fd=directory)
        os.fsync(directory)
    return candidate


def update_overlay(
    transform: Callable[[dict[str, Any]], dict[str, Any]], *, path: Path | None = None,
    validate: Callable[[OverlaySnapshot], None] | None = None,
) -> OverlaySnapshot:
    """Serialize the read, candidate validation and atomic publication."""
    target = artifact_path(path or overlay_path())
    try:
        directory = _open_directory(target.parent, create=True)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            return _apply_update(directory, target, transform, validate)
        finally:
            os.close(directory)
    except OSError as exc:
        raise ModelRoleOverlayError(f"{target}: unable to update private configuration: {exc}") from exc


def update_role(
    role: str, entry: dict[str, str] | None, *, path: Path | None = None,
    validate: Callable[[OverlaySnapshot], None] | None = None,
) -> OverlaySnapshot:
    target = path or overlay_path()
    if role not in TUNABLE_ROLES:
        raise overlay_problem(target, role, "role", "is unknown")

    def change(entries: dict[str, Any]) -> dict[str, Any]:
        if entry is None:
            entries.pop(role, None)
        else:
            entries[role] = entry.copy()
        return entries

    return update_overlay(change, path=target, validate=validate)
