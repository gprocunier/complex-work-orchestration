"""Arm-agnostic VM restore, cgroup custody and bounded snapshot transfer."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
from time import monotonic, sleep
from typing import BinaryIO

from .identity import digest_file, is_digest

_CGROUP2 = 0x63677270
_DRAIN_SECONDS = 5.0
_KILL_SECONDS = 5.0
_CHUNK_BYTES = 1024 * 1024
_NAME_PREFIX = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*-")


@dataclass(frozen=True)
class SubstrateConfig:
    """Names and restore command supplied by the trusted evaluator adapter."""

    restore_wrapper: Path
    golden_name_prefix: str
    scope_name_prefix: str

    def __post_init__(self) -> None:
        if not self.restore_wrapper.is_absolute():
            raise ValueError("restore wrapper must be absolute")
        if not all(
            _NAME_PREFIX.fullmatch(prefix)
            for prefix in (self.golden_name_prefix, self.scope_name_prefix)
        ):
            raise ValueError(
                "substrate name prefixes must use lowercase alphanumeric segments "
                "and end in a hyphen"
            )


def restore_golden(config: SubstrateConfig, name: str) -> None:
    """Run a restore that verifies base bytes and the backing image before boot."""
    prefix = re.escape(config.golden_name_prefix)
    if not re.fullmatch(rf"{prefix}[1-9][0-9]*", name):
        raise ValueError(
            "restore requires a numbered image in the configured namespace"
        )
    subprocess.run(
        ("sudo", "-n", str(config.restore_wrapper), "restore", name),
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=150,
    )


def _filesystem(path: Path) -> int:
    result = subprocess.check_output(
        ("stat", "-f", "-c", "%t", "--", str(path)), text=True, timeout=5
    )
    return int(result.strip(), 16)


class Scope:
    """Retain an open descriptor to the evaluator-created cgroup instance."""

    def __init__(self, root: Path, config: SubstrateConfig) -> None:
        prefix = re.escape(config.scope_name_prefix)
        if (
            not re.fullmatch(rf"{prefix}[a-z0-9-]+\.(?:scope|slice)", root.name)
            or root.resolve(strict=True) != root
        ):
            raise ValueError(
                "cgroup must be a canonical unit in the configured namespace"
            )
        if _filesystem(root) != _CGROUP2:
            raise ValueError("expected a cgroup v2 mount")
        self.path = root
        self.descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(self.descriptor)
        self.identity = (info.st_dev, info.st_ino)

    def __enter__(self) -> "Scope":
        return self

    def __exit__(self, *_exception: object) -> None:
        os.close(self.descriptor)

    def _verify_instance(self) -> None:
        info = self.path.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_dev, info.st_ino) != self.identity
        ):
            raise ValueError("cgroup instance changed")

    def _write(self, filename: str, value: str) -> None:
        self._verify_instance()
        fd = os.open(filename, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=self.descriptor)
        with os.fdopen(fd, "w") as stream:
            stream.write(value + "\n")

    def _wait(self, field: str, expected: str, deadline: float) -> None:
        while monotonic() <= deadline:
            self._verify_instance()
            fd = os.open(
                "cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.descriptor
            )
            with os.fdopen(fd) as stream:
                states = dict(line.split() for line in stream)
            if states.get(field) == expected:
                return
            sleep(min(0.020, max(0.0, deadline - monotonic())))
        raise TimeoutError(f"cgroup {field} did not settle")

    @contextmanager
    def frozen(self, seconds: float = 5.0) -> Iterator[None]:
        if not 0 < seconds <= 10:
            raise ValueError("freeze requires a short finite deadline")
        deadline = monotonic() + seconds
        try:
            self._write("cgroup.freeze", "1")
            self._wait("frozen", "1", deadline)
            yield
            if monotonic() > deadline:
                raise TimeoutError("snapshot missed the frozen interval")
        finally:
            self._write("cgroup.freeze", "0")
            self._wait("frozen", "0", monotonic() + seconds)

    def retire(self, term: Callable[[signal.Signals], None]) -> None:
        """Signal through the same service invocation, then kill recursively."""
        self._verify_instance()
        try:
            term(signal.SIGTERM)
            self._wait("populated", "0", monotonic() + _DRAIN_SECONDS)
        except TimeoutError:
            pass
        finally:
            self._write("cgroup.kill", "1")
            self._wait("populated", "0", monotonic() + _KILL_SECONDS)


def snapshot_subvolume(scope: Scope, source: Path, destination: Path) -> None:
    """Create one detached read-only snapshot of a dedicated subvolume."""
    if source.resolve(strict=True) != source or destination.resolve() != destination:
        raise ValueError("snapshot paths must be canonical")
    if destination.exists() or destination.is_relative_to(source):
        raise ValueError(
            "snapshot destination must be new and outside the contestant tree"
        )
    with scope.frozen():
        subprocess.run(
            (
                "btrfs",
                "subvolume",
                "snapshot",
                "-r",
                "--",
                str(source),
                str(destination),
            ),
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=4,
        )


@dataclass(frozen=True)
class Transfer:
    size: int
    sha256: str


def stream_snapshot(
    source: BinaryIO,
    destination: Path,
    expected: Transfer,
    *,
    chunk_bytes: int = _CHUNK_BYTES,
) -> Transfer:
    """Verify a complete stream before making it visible as a captured file.

    The source owner supplies the independently measured complete manifest.
    There is no fixed cap on the tree size. Each read has a strict chunk bound.
    The caller sets the transport deadline and available storage in preflight.
    """
    if (
        not 0 < chunk_bytes <= _CHUNK_BYTES
        or expected.size < 0
        or not is_digest(expected.sha256)
    ):
        raise ValueError("invalid snapshot transfer contract")
    digest = sha256()
    measured = 0
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            while content := source.read(
                min(chunk_bytes, expected.size - measured + 1)
            ):
                measured += len(content)
                if measured > expected.size:
                    raise ValueError("snapshot stream exceeds its manifest")
                digest.update(content)
                stream.write(content)
            report = Transfer(measured, digest.hexdigest())
            if report != expected:
                raise ValueError("snapshot stream differs from its manifest")
            stream.flush()
            os.fsync(stream.fileno())
            if digest_file(temporary) != expected.sha256:
                raise ValueError("snapshot capture failed subsequent readback")
            os.link(temporary, destination)
        finally:
            temporary.unlink()
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return report


@dataclass(frozen=True)
class Pause:
    start_ns: int
    end_ns: int
    category: str
    blocked_all_work: bool


_PAUSE_CATEGORIES = frozenset(
    {
        "provider_429",
        "provider_5xx",
        "actuator",
        "required_review",
        "evaluator_transfer",
    }
)


def working_duration(start_ns: int, end_ns: int, pauses: Iterable[Pause]) -> int:
    """Subtract the union of verified periods when all contestant work was blocked."""
    if not 0 <= start_ns <= end_ns:
        raise ValueError("invalid working interval")
    intervals = []
    for pause in pauses:
        if (
            pause.category not in _PAUSE_CATEGORIES
            or not 0 <= pause.start_ns <= pause.end_ns
        ):
            raise ValueError("invalid pause evidence")
        if (
            pause.blocked_all_work
            and pause.start_ns < end_ns
            and pause.end_ns > start_ns
        ):
            intervals.append((max(start_ns, pause.start_ns), min(end_ns, pause.end_ns)))
    excluded = 0
    through = start_ns
    for start, end in sorted(intervals):
        excluded += max(0, end - max(start, through))
        through = max(through, end)
    return end_ns - start_ns - excluded
