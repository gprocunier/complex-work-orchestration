"""Owner-only ordinary withdrawal receipts for the original signed controller."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
import errno
import os
from pathlib import Path
import re
from secrets import token_hex
from typing import Any, TypeGuard

from .native_authority import canonical_ascii_json_bytes
from .policy_schema import strict_json_loads
from .private_artifact import PrivateArtifactError, PrivateDirectory


_EPISODE_FILE = "ordinary-withdrawal-episode.json"
_MAX_BYTES = 2048


def _directory_identity(directory: PrivateDirectory) -> list[int]:
    info = os.fstat(directory.descriptor)
    return [info.st_dev, info.st_ino]


def _receipt(episode: dict[str, Any], child_id: str) -> tuple[str, bytes]:
    slot = episode["children"].index(child_id)
    name = f"ordinary-withdrawal-{episode['episode']}-{slot}.json"
    return name, canonical_ascii_json_bytes({"episode": episode, "child_id": child_id}) + b"\n"


def _valid_children(children: object) -> TypeGuard[list[str]]:
    return (type(children) is list and 1 <= len(children) <= 3
            and all(type(child) is str for child in children) and len(set(children)) == len(children))


def _read_episode(directory: PrivateDirectory) -> tuple[dict[str, Any], list[str]]:
    episode = strict_json_loads(directory.read(_EPISODE_FILE, max_bytes=_MAX_BYTES).decode("ascii"))
    if type(episode) is not dict:
        raise ValueError("ordinary-withdrawal-episode-invalid")
    eligible, children = episode.pop("eligible", None), episode.get("children")
    if (episode.keys() != {"version", "episode", "directory", "pool_id", "approval_sha256", "transaction_id",
                           "pool_epoch", "contract_sha256", "children"}
            or type(episode["version"]) is not int or episode["version"] != 1
            or type(episode["episode"]) is not str or re.fullmatch(r"[a-f0-9]{32}", episode["episode"]) is None
            or episode["directory"] != _directory_identity(directory)
            or not _valid_children(children) or len(children) < 2
            or not _valid_children(eligible) or not set(eligible).issubset(children)):
        raise ValueError("ordinary-withdrawal-episode-invalid")
    return episode, eligible


def publish_withdrawal(control_root: Path, *, pool_id: str, approval_sha256: str, child_id: str) -> Path:
    """Queue an ordinary selection from the existing controller principal."""
    with PrivateDirectory.open(control_root) as directory:
        episode, eligible = _read_episode(directory)
        if (episode["pool_id"], episode["approval_sha256"]) != (pool_id, approval_sha256):
            raise ValueError("ordinary-withdrawal-approval-mismatch")
        if type(child_id) is not str or child_id not in episode["children"]:
            raise ValueError("ordinary-withdrawal-child-mismatch")
        if child_id not in eligible:
            raise ValueError("ordinary-withdrawal-child-unavailable")
        return _write_or_recover(directory, *_receipt(episode, child_id), sync_retained=True)


def _write_or_recover(directory: PrivateDirectory, name: str, data: bytes, *, sync_retained: bool = False) -> Path:
    try:
        return directory.write(name, data)
    except PrivateArtifactError as error:
        path = directory.path / name
        # Publication can leave the complete content linked after a directory sync failure.
        with suppress(OSError, PrivateArtifactError):
            recoverable = not sync_retained or getattr(error, "retained_artifact", None) == path
            if recoverable and directory.read(name, max_bytes=_MAX_BYTES) == data:
                if sync_retained:
                    os.fsync(directory.descriptor)
                return path
        raise


def _live_poller(directory: PrivateDirectory, episode: dict[str, Any], scope: ExitStack) -> Callable[[frozenset[str]], str | None]:
    seen: set[str] = set()
    retried: set[str] = set()
    last_snapshot: bytes | None = None
    requested_snapshot: bytes | None = None
    retry_pending = False

    def retire() -> bool:
        try:
            if last_snapshot is not None and directory.read(_EPISODE_FILE, max_bytes=_MAX_BYTES) == last_snapshot:
                os.unlink(_EPISODE_FILE, dir_fd=directory.descriptor)
        except (OSError, PrivateArtifactError) as error:
            return not (isinstance(cause := error.__cause__ or error, OSError) and cause.errno == errno.EIO)
        return True

    def take(child_id: str) -> bool:
        if child_id in seen:
            return False
        name, expected = _receipt(episode, child_id)
        if directory.contains(name) is not True:
            return False
        try:
            received: bytes | None = directory.read(name, max_bytes=_MAX_BYTES)
        except (OSError, PrivateArtifactError) as error:
            if (child_id not in retried and isinstance(cause := error.__cause__ or error, OSError)
                    and cause.errno == errno.EIO):
                retried.add(child_id)
                return False
            received = None
        seen.add(child_id)
        return received == expected

    def poll(eligible: frozenset[str]) -> str | None:
        nonlocal last_snapshot, requested_snapshot, retry_pending
        available = [child_id for child_id in episode["children"] if child_id in eligible]
        snapshot = canonical_ascii_json_bytes({**episode, "eligible": available}) + b"\n" if available else None
        changed = snapshot != requested_snapshot
        requested_snapshot = snapshot
        if changed or retry_pending:
            retry_pending = changed
            if snapshot == last_snapshot or retire():
                # The first publication attempt can still fail after a retirement retry.
                retry_pending = changed or snapshot != last_snapshot
                last_snapshot = snapshot
                with suppress(PrivateArtifactError):
                    if snapshot is not None:
                        _write_or_recover(directory, _EPISODE_FILE, snapshot)
                    retry_pending = False
        return next((child_id for child_id in available if take(child_id)), None)

    scope.callback(retire)
    return poll


@contextmanager
def open_withdrawal_receipts(
    control_root: Path, *, pool_id: str, approval_sha256: str, transaction_id: str,
    pool_epoch: str, contract_sha256: str, child_ids: tuple[str, ...],
) -> Iterator[Callable[[frozenset[str]], str | None] | None]:
    """Publish only while eligible, and read one slot per child from the pinned directory."""
    with ExitStack() as scope:
        take = None
        try:
            directory = scope.enter_context(PrivateDirectory.open(control_root))
            episode = {"version": 1, "episode": token_hex(16), "directory": _directory_identity(directory),
                       "pool_id": pool_id, "approval_sha256": approval_sha256, "transaction_id": transaction_id,
                       "pool_epoch": pool_epoch, "contract_sha256": contract_sha256, "children": list(child_ids)}
            take = _live_poller(directory, episode, scope)
        except (OSError, PrivateArtifactError):
            scope.close()
        yield take
