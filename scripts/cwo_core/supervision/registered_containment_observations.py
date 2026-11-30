"""Bounded startup and cleanup observations for registered N1 containment."""
from __future__ import annotations

import os
import select
import time
from typing import NamedTuple

from cwo_core.protocol_frames import decode_protocol_frame
from .transport.errors import OfflineHostError


def _need(condition: object, message: str) -> None:
    if not condition:
        raise OfflineHostError(message)


def _launcher_argv(launcher, arguments, command):
    # Bubblewrap's argument file carries options; COMMAND must be real argv.
    return [launcher, '--args', str(arguments), '--', *command]


def namespace_options(launcher: str, readonly: tuple[str, ...], block: int, info: int) -> list[str]:
    argv = [launcher, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--clearenv', '--block-fd', str(block), '--info-fd', str(info)]
    for path in readonly:
        argv.extend(('--ro-bind', path, path))
    return argv


def _namespace_info_bytes(descriptor, *, startup_deadline: float | None = None):
    """Read the one closed startup-info stream under one total budget."""
    deadline, raw = time.monotonic() + 5, bytearray()
    if startup_deadline is not None:
        deadline = min(deadline, startup_deadline)
    while True:
        remaining = deadline - time.monotonic()
        _need(remaining > 0 and select.select([descriptor], [], [], remaining)[0],
              "Namespace startup observation timed out.")
        chunk = os.read(descriptor, 4097 - len(raw))
        _need(time.monotonic() < deadline, "Namespace startup observation timed out.")
        if not chunk:
            _need(bool(raw), "Namespace startup report closed before a complete object.")
            return bytes(raw)
        raw.extend(chunk)
        _need(len(raw) <= 4096, "Namespace startup report exceeds its bound.")


def _namespace_info(descriptor, *, startup_deadline: float | None = None):
    raw = _namespace_info_bytes(descriptor, startup_deadline=startup_deadline)
    try:
        info = decode_protocol_frame(raw)
    except (ValueError, RecursionError) as exc:
        raise OfflineHostError("Namespace startup report is not one complete bounded JSON object.") from exc
    _need(type(info) is dict, "Namespace startup report must be one JSON object.")
    return info


class CleanupObservation(NamedTuple):
    """One caller's immutable observation of the original cleanup owner."""

    kind: str
    physical_contained: bool
    termination_recorded: bool


class TerminationObservationError(OfflineHostError):
    """A bounded observer failed independently of the effect owner's result."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


launcher_argv = _launcher_argv
namespace_info_bytes = _namespace_info_bytes
namespace_info = _namespace_info
