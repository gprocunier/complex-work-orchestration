"""Run a checked command under a dedicated Linux child subreaper."""

from __future__ import annotations

import ctypes
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

_CLEANUP_SECONDS = 1.0
_RECEIPT_SECONDS = 2.0
_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
_STATUSES = {"exited", "timeout", "supervisor-unavailable", "launch-failed", "cleanup-unconfirmed"}


@dataclass(frozen=True)
class CheckedProcessResult:
    status: str
    started: bool
    returncode: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""


def run_checked_process(
    argv: list[str], *, cwd: Path, env: dict[str, str], input_bytes: bytes | None, timeout: int,
) -> CheckedProcessResult:
    try:
        settings_fd = os.memfd_create("cwo-checked-settings", os.MFD_CLOEXEC)
    except (OSError, AttributeError):
        return CheckedProcessResult("supervisor-unavailable", False)
    with os.fdopen(settings_fd, "wb") as settings, tempfile.TemporaryFile() as receipt:
        deadline = time.monotonic() + timeout
        settings.write(json.dumps({"argv": argv, "env": env, "deadline": deadline, "parent": os.getpid()}).encode())
        settings.seek(0)
        supervisor = None
        try:
            supervisor = subprocess.Popen(
                [sys.executable, "-I", "-S", str(Path(__file__).resolve()),
                 str(settings.fileno()), str(receipt.fileno())],
                cwd=cwd, env={}, stdin=subprocess.PIPE if input_bytes is not None else None,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(settings.fileno(), receipt.fileno()), start_new_session=True,
            )
            remaining = max(0.0, deadline - time.monotonic())
            stdout, stderr = supervisor.communicate(input_bytes, timeout=remaining + _CLEANUP_SECONDS + _RECEIPT_SECONDS)
        except subprocess.TimeoutExpired as exc:
            return CheckedProcessResult("cleanup-unconfirmed", True, stdout=exc.stdout or b"", stderr=exc.stderr or b"")
        except KeyboardInterrupt:
            return CheckedProcessResult("interrupted", supervisor is not None)
        except (OSError, ValueError):
            status = "cleanup-unconfirmed" if supervisor is not None else "supervisor-unavailable"
            return CheckedProcessResult(status, supervisor is not None)
        finally:
            if supervisor is not None:
                _release_supervisor(supervisor)

        receipt.seek(0)
        return _read_supervisor_receipt(supervisor.returncode, receipt.read(1024), stdout, stderr)


def _read_supervisor_receipt(
    exit_code: int | None, receipt: bytes, stdout: bytes, stderr: bytes,
) -> CheckedProcessResult:
    try:
        status, started, code = json.loads(receipt)
        if (exit_code != 0 or type(status) is not str or status not in _STATUSES
                or type(started) is not bool or (code is not None and type(code) is not int)):
            raise ValueError("invalid supervisor receipt")
    except (ValueError, TypeError):
        return CheckedProcessResult("cleanup-unconfirmed", True, stdout=stdout, stderr=stderr)
    return CheckedProcessResult(status, started, code, stdout, stderr)


def _release_supervisor(supervisor: subprocess.Popen[bytes]) -> None:
    try:
        if supervisor.poll() is None:
            supervisor.terminate()
            try:
                supervisor.wait(timeout=_CLEANUP_SECONDS + _RECEIPT_SECONDS)
            except subprocess.TimeoutExpired:
                supervisor.kill()
                supervisor.wait()
    finally:
        for stream in (supervisor.stdin, supervisor.stdout, supervisor.stderr):
            if stream is not None:
                with suppress(OSError):
                    stream.close()


def _adopt_children() -> Path:
    if sys.platform != "linux":
        raise OSError("Linux child supervision is unavailable")
    children = Path("/proc/self/task") / str(os.getpid()) / "children"
    children.read_bytes()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    for request, value in ((_PR_SET_CHILD_SUBREAPER, 1), (_PR_SET_PDEATHSIG, signal.SIGTERM)):
        if libc.prctl(request, value, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "cannot enable child supervision")
    return children


def _terminate_children(children: Path) -> bool:
    deadline = time.monotonic() + _CLEANUP_SECONDS
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if time.monotonic() >= deadline:
            return False
        if pid:
            continue
        try:
            # Only this single-threaded supervisor reaps these direct children.
            # Their PIDs remain reserved until the next wait, even if they exit.
            for child in children.read_bytes().split():
                try:
                    os.kill(int(child), signal.SIGKILL)
                except OSError:
                    # An inaccessible child cannot prevent signals to its siblings.
                    pass
        except (OSError, ValueError):
            return False
        time.sleep(0.01)


def _wait_for_command(
    process: subprocess.Popen[bytes], deadline: float, interrupted: Callable[[], bool],
) -> int | None:
    while not interrupted():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            return process.wait(timeout=min(remaining, 0.05))
        except subprocess.TimeoutExpired:
            pass
    return None


def _supervise(settings_fd: int, receipt_fd: int) -> tuple[str, bool, int | None]:
    os.set_inheritable(receipt_fd, False)
    with os.fdopen(settings_fd, "rb") as handle:
        settings = json.load(handle)
    stopping = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        children = _adopt_children()
    except (OSError, AttributeError):
        return "supervisor-unavailable", False, None
    if stopping or os.getppid() != settings["parent"] or time.monotonic() >= settings["deadline"]:
        return "timeout", False, None

    try:
        process = subprocess.Popen(settings["argv"], env=settings["env"], start_new_session=True)
    except (OSError, ValueError):
        return "launch-failed", False, None
    try:
        code = _wait_for_command(process, settings["deadline"], lambda: stopping)
        status = "exited" if code is not None else "timeout"
    except OSError:
        status, code = "cleanup-unconfirmed", None
    finally:
        clean = _terminate_children(children)
    if not clean:
        status = "cleanup-unconfirmed"
    return status, True, code


if __name__ == "__main__":
    settings_fd, receipt_fd = map(int, sys.argv[1:])
    result = _supervise(settings_fd, receipt_fd)
    with os.fdopen(receipt_fd, "w") as receipt:
        json.dump(result, receipt)
