"""Bounded, descriptor-relative reads and writes used by registered host custody."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import os
import re
import stat

from cwo_core import workspace_capture
from .registered_host_roots import canonical_host_path
from .transport.errors import OfflineHostError

_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextmanager
def preserve_cleanup_failure(cleanup: Callable[[], object],
                             note: Callable[[BaseException, BaseException, str], None],
                             message: str) -> Iterator[None]:
    """Propagate cleanup failure only when the protected operation succeeded."""
    try:
        yield
    except BaseException as primary:
        try:
            cleanup()
        except BaseException as secondary:
            note(primary, secondary, message)
        raise
    else:
        cleanup()


@contextmanager
def _directory(value):
    path = canonical_host_path(value)
    descriptor = os.open("/", _FLAGS)
    try:
        for part in path.parts[1:]:
            following = os.open(part, _FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
        yield descriptor
    finally:
        os.close(descriptor)


def _identity(path):
    with _directory(path) as descriptor:
        info = os.fstat(descriptor)
        return [info.st_dev, info.st_ino, info.st_mode]


def _relative(value):
    if type(value) is not str or not value or len(value) > 240 or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value):
        raise OfflineHostError("Output paths must use simple relative file names.")
    if any(part in {".", "..", ".git"} for part in value.split("/")):
        raise OfflineHostError("Output paths cannot traverse directories or name Git metadata.")
    return value


def _read(root, relative, cap):
    parts = _relative(relative).split("/")
    with _directory(root) as descriptor:
        current = os.dup(descriptor)
        try:
            for part in parts[:-1]:
                following = os.open(part, _FLAGS, dir_fd=current)
                os.close(current)
                current = following
            kind, data, before = workspace_capture.read_at(current, parts[-1], cap)
            if kind != "file" or before is None or before.st_nlink != 1:
                raise OfflineHostError("A single regular file is required.")
            after = os.stat(parts[-1], dir_fd=current, follow_symlinks=False)
            if _file_mark(before) != _file_mark(after) or len(data) != after.st_size:
                raise OfflineHostError("The file changed during its bounded read.")
            return data
        finally:
            os.close(current)


def _file_mark(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _immutable_read(root, name, cap):
    if stat.S_IMODE(os.lstat(root / name).st_mode) != 0o400:
        raise OfflineHostError("Immutable artifact files must retain their read-only mode.")
    return _read(root, name, cap)


def _write_new(path, data, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise OfflineHostError("The durable write made no progress.")
            view = view[count:]
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _sync(directory):
    with _directory(directory) as descriptor:
        os.fsync(descriptor)
