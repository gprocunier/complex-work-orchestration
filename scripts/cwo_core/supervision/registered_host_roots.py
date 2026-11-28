"""Path checks for the registered launcher's private and visible roots."""

from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path

from .transport.errors import OfflineHostError

_RUNTIME = (Path("/usr"), Path("/lib"), Path("/lib64"))


class HostRootBoundaryError(ValueError):
    """A protected root intersects a registered child-visible directory mount."""


def canonical_host_path(value: str | os.PathLike[str]) -> Path:
    raw = os.fspath(value)
    if not isinstance(raw, str) or not raw or len(raw) > 4096 or "\0" in raw:
        raise OfflineHostError("A bounded directory path is required.")
    if not os.path.isabs(raw) or os.path.normpath(raw) != raw or os.path.realpath(raw) != raw:
        raise OfflineHostError("Directory paths must be absolute and canonical without symlinks.")
    return Path(raw)


def host_path_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def require_private_roots(
    paths: Iterable[str | os.PathLike[str]], *, visible_paths: Iterable[str | os.PathLike[str]] = (),
) -> None:
    """Refuse mount intersections while leaving directory state checks to callers.

    Runtime aliases are resolved on each check. Private inputs must pass the
    bounded absolute canonical path check. Callers validate directory state
    when they use each root, including a lazy ledger root.
    """
    visible = (*_RUNTIME, *(canonical_host_path(value) for value in visible_paths))
    visible += tuple(Path(os.path.realpath(root)) for root in visible)
    for value in paths:
        path = canonical_host_path(value)
        if any(host_path_within(path, root) or host_path_within(root, path) for root in visible):
            raise HostRootBoundaryError("Protected roots intersect registered child directory mounts.")
