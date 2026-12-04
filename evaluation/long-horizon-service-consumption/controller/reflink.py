"""Capture a frozen tree on a filesystem with file cloning support."""

from collections.abc import Callable
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import stat
from time import monotonic

from .substrate import Scope

_FICLONE = 0x40049409
_DIRECTORIES = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@dataclass(frozen=True)
class RejectedEntry:
    path: str
    kind: str


@dataclass(frozen=True)
class Snapshot:
    rejected: tuple[RejectedEntry, ...]
    source_modes: dict[str, int]


def _display(relative: Path) -> str:
    return os.fsencode(relative).decode("utf-8", "backslashreplace")


def _clone_file(
    parent: int, name: str, destination: Path, expected: os.stat_result
) -> None:
    source = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    try:
        opened = os.fstat(source)
        if opened != expected:
            raise ValueError("file changed inside a frozen capture")
        mode = 0o600 | (opened.st_mode & 0o100)
        fd = os.open(
            destination, os.O_WRONLY | os.O_NOFOLLOW | os.O_EXCL | os.O_CREAT, mode
        )
        try:
            fcntl.ioctl(fd, _FICLONE, source)
        finally:
            os.close(fd)
    finally:
        os.close(source)


def _copy_entries(
    base: int,
    destination: Path,
    remaining: Callable[[], bool],
) -> Snapshot:
    device = os.fstat(base).st_dev
    rejected = []
    modes = {}
    for directory, children, files, parent in os.fwalk(
        dir_fd=base, follow_symlinks=False, onerror=_raise_walk
    ):
        if not remaining():
            raise TimeoutError("reflink capture exceeded the freeze budget")
        relative = Path(directory)
        for name in children[:]:
            item = relative / name
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                children.remove(name)
                rejected.append(RejectedEntry(_display(item), "symbolic link"))
                continue
            if info.st_dev != device:
                raise ValueError("capture crossed a filesystem boundary")
            modes[_display(item)] = stat.S_IMODE(info.st_mode)
            (destination / item).mkdir(mode=0o700)
        for name in files:
            if not remaining():
                raise TimeoutError("reflink capture exceeded the freeze budget")
            item = relative / name
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                rejected.append(RejectedEntry(_display(item), _entry_type(info)))
                continue
            if info.st_dev != device:
                raise ValueError("capture crossed a filesystem boundary")
            modes[_display(item)] = stat.S_IMODE(info.st_mode)
            _clone_file(parent, name, destination / item, info)
    return Snapshot(
        tuple(sorted(rejected, key=lambda entry: (entry.path, entry.kind))), modes
    )


def _entry_type(info: os.stat_result) -> str:
    if stat.S_ISREG(info.st_mode):
        return "hard link"
    if stat.S_ISLNK(info.st_mode):
        return "symbolic link"
    return "special file"


def _raise_walk(failure: OSError) -> None:
    raise failure


def snapshot_reflink(scope: Scope, source: Path, destination: Path) -> Snapshot:
    """Reflink permitted files from one quiescent filesystem, including WALs.

    The destination is a private, fresh staging tree. Callers publish a seal
    only after the complete clone succeeds and retain rejected entry names in
    the checkpoint manifest. Failure leaves partial staging as evidence.
    """
    if source.resolve(strict=True) != source or destination.resolve() != destination:
        raise ValueError("capture paths must be canonical")
    if destination.is_relative_to(source):
        raise ValueError("capture must live outside the contestant tree")
    base = os.open(source, _DIRECTORIES)
    try:
        destination.mkdir(mode=0o700)
        with scope.frozen():
            deadline = monotonic() + 4.0
            return _copy_entries(base, destination, lambda: monotonic() <= deadline)
    finally:
        os.close(base)
