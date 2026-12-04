"""Move legacy bundled model-role edits into the user overlay explicitly."""

from __future__ import annotations

import fcntl
import json
import os
import stat
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from check_installed_skill import read_model_roles_bytes, record_check_status
from cwo_core.model_identities import MODEL_ROLES
from cwo_core.model_role_overlay import OverlaySnapshot, update_overlay
from cwo_core.policy import effective_model_roles
from cwo_core.policy_schema import strict_json_loads


BUNDLE_NAME = "model-roles.yaml"
MODEL_FIELDS = {"current", "selection", "pin"}
MAX_STOCK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Migration:
    root: Path
    installed: bytes
    stock: bytes
    bundled: dict[str, Any]
    changes: dict[str, dict[str, Any]]

    def merge(self, entries: dict[str, Any]) -> dict[str, Any]:
        merged = dict(entries)
        for role, changes in self.changes.items():
            prior = entries.get(role, {})
            if not isinstance(prior, dict):
                raise ValueError(f"The existing overlay for {role} must be an object before migration.")
            conflicts = _migration_conflicts(prior, changes)
            if conflicts:
                raise ValueError(f"Existing overlay for {role} conflicts in {', '.join(conflicts)}. "
                                 f"Review with `cwo models show {role}` before migrating.")
            merged[role] = {**prior, **changes}
        return merged

    def validate(self, overlay: OverlaySnapshot) -> None:
        effective_model_roles(overlay=overlay, bundled=self.bundled)


def _migration_conflicts(prior: dict[str, Any], changes: dict[str, Any]) -> list[str]:
    conflicts = {key for key in changes.keys() & prior.keys() if prior[key] != changes[key]}
    if "selection" not in changes:
        return sorted(conflicts)
    if "pin" not in changes and "pin" in prior:
        conflicts.add("pin")
    if "pin" not in prior:
        if "pin" in changes and prior.get("model", changes["pin"]) != changes["pin"]:
            conflicts.add("pin")
        if "pin" in changes and prior.get("selection") == "latest-in-family":
            conflicts.add("pin")
        if "model" in prior and prior.get("selection", "explicit") != changes["selection"]:
            conflicts.add("selection")
    return sorted(conflicts)


def _projection_errors(status: dict[str, Any]) -> str:
    return ", ".join(error["code"] for error in status["errors"])


def _verify_stock(root: Path, stock: bytes) -> None:
    status = record_check_status(root, model_roles_bytes=stock)
    if status["status"] != "record-consistent":
        raise ValueError("Could not verify stock bytes against the installed version's retained projection "
                         f"({_projection_errors(status)}). Supply the exact shipped model-role policy "
                         "for this install and resolve any other installed-file drift.")


def _decode_policy(raw: bytes, path: Path) -> dict[str, Any]:
    try:
        value = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path} cannot be migrated: {exc}") from exc
    if not isinstance(value, dict) or not isinstance(value.get("roles"), dict):
        raise ValueError(f"{path} must be a model-role policy object.")
    return value


def _role_model_changes(local: dict[str, Any], stock: dict[str, Any]) -> dict[str, Any]:
    installed = {key: local.pop(key) for key in MODEL_FIELDS & local.keys()}
    shipped = {key: stock.pop(key) for key in MODEL_FIELDS & stock.keys()}
    if installed == shipped:
        return {}
    changes = {"selection": installed.get("selection")}
    if installed.get("current") != shipped.get("current"):
        changes["model"] = installed.get("current")
    if "pin" in installed:
        changes["pin"] = installed["pin"]
    return changes


def _take_effort(
    local: dict[str, Any], stock: dict[str, Any], field: str, role: str,
) -> dict[str, Any]:
    missing = object()
    installed = local.pop(field, missing)
    shipped = stock.pop(field, missing)
    if installed is missing and shipped is not missing:
        raise ValueError(f"The bundled {role} effort field was removed. Reconcile that edit before migration.")
    return {"effort": installed} if installed != shipped else {}


def _role_changes(local: dict[str, Any], stock: dict[str, Any], role: str) -> dict[str, Any]:
    local_entry = local["roles"].get(role)
    stock_entry = stock["roles"].get(role)
    if not isinstance(local_entry, dict) or not isinstance(stock_entry, dict):
        raise ValueError(f"Both policies must contain the bundled role {role}.")
    changes = _role_model_changes(local_entry, stock_entry)
    if role == "astra":
        for policy in (local, stock):
            if not isinstance(policy.get("second_opinions"), dict):
                raise ValueError("Both policies must contain the bundled second_opinions object.")
        changes.update(_take_effort(local["second_opinions"], stock["second_opinions"],
                                    "depth_reasoning_effort", role))
    else:
        changes.update(_take_effort(local_entry, stock_entry, "reasoning_effort", role))
    return changes


def _policy_changes(local_policy: dict[str, Any], stock_policy: dict[str, Any]) -> dict[str, dict[str, Any]]:
    local, stock = deepcopy(local_policy), deepcopy(stock_policy)
    changes = {role: _role_changes(local, stock, role) for role in MODEL_ROLES}
    if json.dumps(local, sort_keys=True) != json.dumps(stock, sort_keys=True):
        raise ValueError("The bundled policy contains edits outside the user model-role settings. "
                         "Reconcile those edits before migration.")
    return {role: fields for role, fields in changes.items() if fields}


def plan_migration(root: Path, stock_file: Path | None) -> Migration | None:
    if stock_file is None:
        status = record_check_status(root)
        if status["status"] == "record-consistent":
            return None
        raise ValueError("Could not establish the shipped model-role policy "
                         f"({_projection_errors(status)}). Use --stock-file with the exact shipped "
                         "policy for the installed version. A retained version 2 install record is required.")
    installed = read_model_roles_bytes(root)
    fd = os.open(stock_file.expanduser(), os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError(f"{stock_file} must be a regular file.")
        stock = handle.read(MAX_STOCK_BYTES + 1)
    if len(stock) > MAX_STOCK_BYTES:
        raise ValueError(f"{stock_file} exceeds the maximum stock policy size of {MAX_STOCK_BYTES} bytes.")
    _verify_stock(root, stock)
    if installed == stock:
        return None
    bundled = _decode_policy(stock, stock_file)
    local = _decode_policy(installed, root / "policy" / BUNDLE_NAME)
    return Migration(root, installed, stock, bundled, _policy_changes(local, bundled))


def _read_installed(directory: int) -> tuple[bytes, int]:
    fd = os.open(BUNDLE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("The installed model-role policy must be a regular file.")
        return handle.read(), info.st_mode & 0o777


def _restore(directory: int, migration: Migration) -> None:
    current, mode = _read_installed(directory)
    if current != migration.installed:
        raise ValueError("The installed model-role policy changed during migration. Review it and retry.")
    temporary = f".{BUNDLE_NAME}.{uuid4().hex}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(migration.stock)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, BUNDLE_NAME, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def apply_migration(migration: Migration) -> None:
    directory = os.open(migration.root / "policy", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        current, _ = _read_installed(directory)
        if current == migration.stock:
            return
        if current != migration.installed:
            raise ValueError("The installed model-role policy changed during migration. Review it and retry.")
        _verify_stock(migration.root, migration.stock)
        # Commit the overlay first so a failed restore still leaves the legacy values recoverable.
        if migration.changes:
            update_overlay(migration.merge, validate=migration.validate)
        _restore(directory, migration)
    finally:
        os.close(directory)
