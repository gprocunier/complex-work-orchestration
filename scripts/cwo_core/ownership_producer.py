"""Retained ownership for offline adapters and bounded Linux children.

No default cleanup path consumes these reports. This cooperative adapter does
not provide production authority, hostile writer protection or tree containment.
"""

from __future__ import annotations

import ctypes
import errno
import math
import os
import re
import select
import signal
import stat
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol
from weakref import WeakKeyDictionary

from . import atomic_spawn
from .process_identity import (
    MAX_GRACE_SECONDS,
    ProcAdapter,
    ProcessIdentity,
    ProcStat,
    TrustedRegistration,
    canonical_workspace,
    identity_mismatches,
    observe_identity,
    observe_identity_with_stat,
    parse_proc_stat,
)

MAX_MIN_AGE_SECONDS = 365 * 24 * 60 * 60
PID_LIMIT = 4194304
MAX_UPTIME_SECONDS = 10**12
_LIVE_STATES = {"R", "S", "D", "T", "t", "W", "K", "P", "I"}


class OfflineProcAdapter(Protocol):
    """Fake operations only; birth claims transfer one handle to one writer."""

    offline_only: bool

    def claim_writer(self, writer: object) -> bool: ...
    def claim_spawn(self, pid: int, descriptor: int, writer: object) -> bool: ...
    def offline_supported(self) -> tuple[bool, str]: ...
    def read_text(self, relative: str) -> str: ...
    def readlink(self, relative: str) -> str: ...
    def own_pid_namespace(self) -> str: ...
    def pidfd_pid(self, descriptor: int) -> int | None: ...
    def uptime_seconds(self) -> float: ...
    def clock_ticks(self) -> int: ...
    def send_signal(self, descriptor: int, signum: int) -> None: ...
    def wait_exit(self, descriptor: int, timeout_seconds: float) -> bool: ...
    def close(self, descriptor: int) -> None: ...


@dataclass(frozen=True)
class ExpectedSpawn:
    session_id: str
    workspace: str
    executable: str
    uid: int
    boot_id: str
    pid_namespace: str


@dataclass(frozen=True, eq=False)
class OfflineSession:
    """An in-memory receipt; registration fields alone cannot replay it."""

    registration: TrustedRegistration


class CleanupCapability:
    """Opaque, in-process selection of one original producer receipt.

    Constructing or copying this object supplies no authority. Only an entry
    issued by the original implementation is admitted by the registry below.
    """

    __slots__ = ("__weakref__",)


@dataclass(frozen=True)
class _CleanupBinding:
    issuer: Any
    receipt: Any
    registration: TrustedRegistration
    registration_method: Callable
    terminate_method: Callable


_CLEANUP_BINDINGS: WeakKeyDictionary = WeakKeyDictionary()


def _issue_cleanup_capability(issuer, receipt, registration_method, terminate_method):
    """Trusted implementation hook; callbacks are original class definitions.

    Public callers use the original producer/controller's factory. No public
    input selects an issuer callback or creates a binding from record fields.
    """
    registration = registration_method(issuer, receipt)
    if type(registration) is not TrustedRegistration:
        return None
    capability = CleanupCapability()
    _CLEANUP_BINDINGS[capability] = _CleanupBinding(
        issuer, receipt, registration, registration_method, terminate_method,
    )
    return capability


def cleanup_registration(capability: object, *, issuer: object) -> TrustedRegistration | None:
    """Return the issuer's retained in-memory registration projection.

    This nonconsuming lookup is not fresh OS attestation. The original issuer
    performs fresh identity, context and ancestry checks during termination.
    """
    if type(capability) is not CleanupCapability:
        return None
    binding = _CLEANUP_BINDINGS.get(capability)
    if binding is None or binding.issuer is not issuer:
        return None
    registration = binding.registration_method(binding.issuer, binding.receipt)
    return registration if registration is binding.registration else None


def terminate_cleanup_capability(capability: object, *, issuer: object, pid: int, session_id: str,
                                 workspace: str, grace_seconds: float,
                                 min_age_seconds: float, allow_kill: bool) -> dict[str, Any]:
    """Consume one valid selection and delegate through its original issuer."""
    registration = cleanup_registration(capability, issuer=issuer)
    if registration is None:
        return {"outcome": "invalid-capability", "signals": []}
    if (registration.pid, registration.session_id, registration.workspace) != (pid, session_id, workspace):
        return {"outcome": "identity-mismatch", "reason": "cleanup-context-mismatch", "signals": []}
    if not _duration(grace_seconds, MAX_GRACE_SECONDS) or not _duration(min_age_seconds, MAX_MIN_AGE_SECONDS) or type(allow_kill) is not bool:
        return {"outcome": "invalid-request", "signals": []}
    binding = _CLEANUP_BINDINGS.pop(capability, None)
    if binding is None:
        return {"outcome": "invalid-capability", "signals": []}
    return binding.terminate_method(binding.issuer, binding.receipt, grace_seconds=grace_seconds,
                                    min_age_seconds=min_age_seconds, allow_kill=allow_kill)


@dataclass(frozen=True)
class _Live:
    session: Any
    registration: TrustedRegistration
    descriptor: int
    expected: ExpectedSpawn
    identity: ProcessIdentity


class _Refusal(Exception):
    def __init__(self, outcome: str, reason: str, **detail: Any) -> None:
        super().__init__(reason)
        self.outcome = outcome
        self.reason = reason
        self.detail = detail


class _ObservedZombie(ValueError):
    def __init__(self, reason: str, identity: ProcessIdentity, stat: ProcStat) -> None:
        super().__init__(reason)
        self.identity = identity
        self.stat = stat


def _offline_report(outcome: str, signals: list[str] | None = None, **detail: Any) -> dict[str, Any]:
    return {
        "outcome": outcome, "signals": list(signals or []), **detail,
        "offline_only": True, "production_authority": False,
        "default_cleanup_consumer": "none",
    }


def _integer(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _token(value: object) -> bool:
    if not isinstance(value, str) or not 0 < len(value) <= 256:
        return False
    return value.isascii() and not any(char.isspace() or char == "\0" for char in value)


def _offline_path(value: object) -> bool:
    return isinstance(value, str) and canonical_workspace(value) and "\0" not in value


def _duration(value: object, maximum: float) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return 0 <= value <= maximum and (isinstance(value, int) or math.isfinite(value))


def _validate_spec(expected: ExpectedSpawn) -> None:
    if type(expected) is not ExpectedSpawn:
        raise ValueError("A controller ExpectedSpawn is required.")
    if not all(_token(value) for value in (expected.session_id, expected.boot_id, expected.pid_namespace)):
        raise ValueError("Controller session, boot and namespace values must be valid.")
    if not all(_offline_path(value) for value in (expected.workspace, expected.executable)):
        raise ValueError("Controller paths must be absolute and normalized.")
    if not _integer(expected.uid, 0, 2**32 - 1):
        raise ValueError("Controller uid must be a bounded integer.")


# Shared checks used by the offline producer and the OS-owned child controller.
OwnershipRefusal = _Refusal
integer_in_range = _integer
is_bounded_duration = _duration
validate_expected_spawn = _validate_spec


def _registration(identity: ProcessIdentity, expected: ExpectedSpawn, name: str) -> TrustedRegistration:
    return TrustedRegistration(
        pid=identity.pid, boot_id=expected.boot_id, pid_namespace=expected.pid_namespace,
        start_ticks=identity.start_ticks, executable=expected.executable, uid=expected.uid,
        workspace=expected.workspace, session_id=expected.session_id, producer=name,
    )


def _same_registration(left: TrustedRegistration, right: TrustedRegistration) -> bool:
    if type(left) is not TrustedRegistration:
        return False
    return all(
        type(value) is type(getattr(left, name)) and value == getattr(left, name)
        for name, value in vars(right).items()
    )


class _IdentityReads:
    """Check producer closure around every fake identity read."""

    def __init__(self, adapter: OfflineProcAdapter, call: Callable) -> None:
        self._adapter = adapter
        self._call = call

    def read_text(self, relative: str) -> str:
        return self._call(self._adapter.read_text, relative)

    def readlink(self, relative: str) -> str:
        return self._call(self._adapter.readlink, relative)


class _RetainedOwnershipProducer:
    """Share retained handle checks without granting a public backend adapter."""

    _report = staticmethod(_offline_report)
    _session_type = OfflineSession
    _mode = "offline"
    _kind = "fake"
    _settle_observed_exit = False

    def __init__(self, adapter: OfflineProcAdapter, *, controller_pid: int, name: str) -> None:
        methods = (
            "claim_writer", "claim_spawn", "offline_supported", "read_text", "readlink",
            "own_pid_namespace", "pidfd_pid", "uptime_seconds", "clock_ticks",
            "send_signal", "wait_exit", "close",
        )
        if getattr(adapter, "offline_only", False) is not True:
            raise ValueError("An explicitly offline fake adapter is required.")
        if not all(callable(getattr(adapter, method, None)) for method in methods):
            raise ValueError("The offline adapter is missing a required operation.")
        if not _integer(controller_pid, 1, PID_LIMIT) or not _token(name):
            raise ValueError("A valid independent offline controller is required.")
        self._writer = object()
        if adapter.claim_writer(self._writer) is not True:
            raise ValueError("The offline process table already has an ownership writer.")
        self._initialize(adapter, controller_pid, name)

    def _initialize(self, adapter: Any, controller_pid: int, name: str) -> None:
        self._adapter = adapter
        self._controller_pid = controller_pid
        self._name = name
        self._live: dict[int, _Live] = {}
        self._seen_sessions: set[str] = set()
        self._claimed: set[int] = set()
        self._released: set[int] = set()
        self._state = "idle"
        self._pending_session: str | None = None
        self._reads = _IdentityReads(adapter, self._call)

    def register_from_spawn(
        self, expected: ExpectedSpawn, spawn: Callable[[ExpectedSpawn], tuple[int, int]],
    ) -> dict[str, Any]:
        """Call a fake spawn once; only a claimed birth handle enters the registry."""
        try:
            _validate_spec(expected)
            if not callable(spawn):
                raise ValueError("A fake spawn callback is required.")
        except ValueError as exc:
            return self._report("invalid-request", reason=str(exc))
        return self._capture(lambda: self._register_once(expected, spawn), [])

    def _register_once(self, expected: ExpectedSpawn, spawn: Callable) -> dict[str, Any]:
        self._ensure_open()
        self._check_session(expected.session_id)
        self._enter("registering")
        self._pending_session = expected.session_id
        try:
            return self._spawn(expected, spawn)
        finally:
            self._leave()

    def _ensure_open(self) -> None:
        if self._state == "closed":
            raise _Refusal("producer-closed", f"The {self._mode} producer is closed.")

    def _check_session(self, session_id: str) -> None:
        if session_id in self._seen_sessions or session_id == self._pending_session:
            raise _Refusal("duplicate-session", f"The {self._kind} session is already reserved or used.")

    def _enter(self, state: str) -> None:
        self._ensure_open()
        if self._state != "idle":
            raise _Refusal("producer-busy", f"Another {self._mode} operation is in progress.")
        self._state = state

    def _leave(self) -> None:
        self._pending_session = None
        if self._state != "closed":
            self._state = "idle"

    def _reserved(self, expected: ExpectedSpawn) -> None:
        self._ensure_open()
        if (self._state, self._pending_session) != ("registering", expected.session_id):
            raise _Refusal("invalid-session", f"The {self._kind} registration reservation is no longer active.")

    def _call(self, operation: Callable, *arguments: Any) -> Any:
        self._ensure_open()
        result = operation(*arguments)
        self._ensure_open()
        return result

    def _spawn(self, expected: ExpectedSpawn, spawn: Callable) -> dict[str, Any]:
        self._capability()
        self._ancestors()
        self._reserved(expected)
        self._seen_sessions.add(expected.session_id)
        result = spawn(expected)
        if type(result) is not tuple or len(result) != 2:
            raise _Refusal("invalid-spawn", f"The {self._kind} spawn must return a PID and its birth handle.")
        pid, descriptor = result
        self._adopt(pid, descriptor)
        return self._using(descriptor, lambda: self._register(pid, descriptor, expected), [])

    def _adopt(self, pid: int, descriptor: int) -> None:
        if not _integer(pid, 1, PID_LIMIT) or not _integer(descriptor, 0, 2**31 - 1):
            raise _Refusal("invalid-spawn", "The fake PID or handle is malformed.")
        if descriptor in self._claimed:
            raise _Refusal("invalid-spawn", "The lifetime handle was already claimed.")
        if self._adapter.claim_spawn(pid, descriptor, self._writer) is not True:
            raise _Refusal("invalid-spawn", "No unclaimed fake birth handle matches this spawn.")
        self._claimed.add(descriptor)

    def _register(self, pid: int, descriptor: int, expected: ExpectedSpawn) -> dict[str, Any]:
        self._reserved(expected)
        if any(entry.identity.pid == pid for entry in self._live.values()):
            raise _Refusal("duplicate-target", f"A live session already holds this {self._kind} PID.")
        identity = self._observe(pid, descriptor)
        registration = _registration(identity, expected, self._name)
        session = self._session_type(registration)
        entry = _Live(session, registration, descriptor, expected, identity)
        self._verified(entry)
        self._reserved(expected)
        self._live[id(session)] = entry
        return self._report("registered", session=session)

    def terminate(
        self, session: OfflineSession, *, grace_seconds: float,
        min_age_seconds: float = 0.0, allow_kill: bool = False,
    ) -> dict[str, Any]:
        """Consume one valid receipt; every signal and wait use its retained handle."""
        limits = (("grace_seconds", grace_seconds, MAX_GRACE_SECONDS),
                  ("min_age_seconds", min_age_seconds, MAX_MIN_AGE_SECONDS))
        for label, value, maximum in limits:
            if not _duration(value, maximum):
                return self._report("invalid-request", reason=f"{label} is outside its finite bounds.")
        if type(allow_kill) is not bool:
            return self._report("invalid-request", reason="allow_kill must be Boolean.")
        signals: list[str] = []
        return self._capture(
            lambda: self._consume(session, grace_seconds, min_age_seconds, allow_kill, signals), signals,
        )

    def _lookup(self, session: OfflineSession) -> _Live:
        entry = self._live.get(id(session))
        if type(session) is not self._session_type or entry is None:
            raise _Refusal("invalid-session", f"No live receipt from this {self._mode} producer matches.")
        if entry.session is not session or session.registration is not entry.registration:
            raise _Refusal("invalid-session", f"The {self._mode} receipt has been altered.")
        return entry

    def owned_registration(self, receipt: object) -> TrustedRegistration | None:
        """Observe an original receipt without probing, consuming or signalling."""
        if self._state != "idle":
            return None
        try:
            entry = _RetainedOwnershipProducer._lookup(self, receipt)
            expected = _registration(entry.identity, entry.expected, self._name)
            return entry.registration if _same_registration(entry.registration, expected) else None
        except (_Refusal, AttributeError, TypeError, ValueError):
            return None

    def cleanup_capability(self, receipt: object) -> CleanupCapability | None:
        return _issue_cleanup_capability(self, receipt, _RetainedOwnershipProducer.owned_registration,
                                         _RetainedOwnershipProducer.terminate)

    def _consume(
        self, session: OfflineSession, grace: float, minimum: float, kill: bool, signals: list[str],
    ) -> dict[str, Any]:
        self._enter("terminating")
        try:
            entry = self._lookup(session)
            self._live.pop(id(session))
            return self._using(entry.descriptor, lambda: self._act(entry, grace, minimum, kill, signals), signals)
        finally:
            self._leave()

    def _capability(self) -> None:
        supported, reason = self._call(self._adapter.offline_supported)
        if supported is not True:
            raise _Refusal("unavailable", reason)

    def _bound(self, pid: int, descriptor: int, *, allow_already_exited: bool = True) -> None:
        bound = self._call(self._adapter.pidfd_pid, descriptor)
        if allow_already_exited and type(bound) is int and bound == -1:
            raise _Refusal("already-exited", "The retained handle reports that its original process exited.")
        if not _integer(bound, 1, PID_LIMIT):
            raise _Refusal("identity-unavailable", "The retained handle has no valid visible PID.")
        if bound != pid:
            raise _Refusal("identity-mismatch", "The retained handle is bound to another PID.")

    def _stat(self, pid: int, *, observed: ProcessIdentity | None = None) -> ProcStat:
        stat = parse_proc_stat(self._reads.read_text(f"{pid}/stat"))
        if stat.pid != pid or not _integer(stat.ppid, 0, PID_LIMIT):
            raise ValueError(f"The {self._kind} stat PID or parent is invalid.")
        valid_ticks = _integer(stat.start_ticks, 0, 2**63 - 1)
        if valid_ticks and stat.state in _LIVE_STATES:
            return stat
        reason = f"The {self._kind} process has no valid live start identity."
        if valid_ticks and stat.state == "Z" and observed is not None:
            raise _ObservedZombie(reason, observed, stat)
        raise ValueError(reason)

    def _observe(self, pid: int, descriptor: int) -> ProcessIdentity:
        observed, _ = self._observe_target(pid, descriptor)
        return observed

    def _observe_target(self, pid: int, descriptor: int) -> tuple[ProcessIdentity, bool]:
        self._bound(pid, descriptor)
        observed, initial = observe_identity_with_stat(pid, self._reads)
        live_child = (self._settle_observed_exit and self._state == "terminating"
                      and initial.state in _LIVE_STATES and initial.ppid == self._controller_pid
                      and _integer(initial.start_ticks, 0, 2**63 - 1))
        stat = self._stat(pid, observed=observed if live_child else None)
        self._bound(pid, descriptor)
        if stat.start_ticks != observed.start_ticks or not _integer(observed.uid, 0, 2**32 - 1):
            raise ValueError(f"The {self._kind} process fields are inconsistent.")
        if not all(_token(value) for value in (observed.boot_id, observed.pid_namespace)):
            raise ValueError(f"The {self._kind} boot or namespace identity is malformed.")
        if not all(_offline_path(value) for value in (observed.cwd, observed.executable)):
            raise ValueError(f"The {self._kind} process paths are malformed.")
        return observed, live_child and stat.ppid == self._controller_pid

    def _ancestors(self) -> set[int]:
        result: set[int] = set()
        current = self._controller_pid
        for _ in range(256):
            if current == 0:
                return result
            if current in result:
                raise ValueError(f"The {self._kind} controller ancestry is cyclic.")
            result.add(current)
            current = self._stat(current).ppid
        raise ValueError(f"The {self._kind} controller ancestry exceeds the {self._mode} limit.")

    def _verified(self, entry: _Live) -> ProcessIdentity:
        if not _same_registration(entry.registration, _registration(entry.identity, entry.expected, self._name)):
            raise _Refusal("invalid-session", "The stored registration no longer matches its spawn specification.")
        if self._call(self._adapter.own_pid_namespace) != entry.registration.pid_namespace:
            raise _Refusal("identity-mismatch", "The controller namespace does not match the registration.")
        observed = self._observe(entry.identity.pid, entry.descriptor)
        self._verify_observation(entry, observed)
        return observed

    def _verify_observation(self, entry: _Live, observed: ProcessIdentity, *, allow_already_exited: bool = True) -> None:
        reasons = identity_mismatches(entry.registration, observed)
        if observed.cwd != entry.expected.workspace:
            reasons.append("exact-workspace-mismatch")
        if reasons:
            raise _Refusal("identity-mismatch", f"The {self._kind} identity differs from the controller specification.", reasons=reasons)
        if observed.pid in self._ancestors():
            raise _Refusal("protected", f"The target is the {self._kind} controller or one of its ancestors.")
        self._bound(observed.pid, entry.descriptor, allow_already_exited=allow_already_exited)

    def _age(self, identity: ProcessIdentity) -> float:
        uptime = self._call(self._adapter.uptime_seconds)
        ticks = self._call(self._adapter.clock_ticks)
        if not _duration(uptime, MAX_UPTIME_SECONDS) or not _integer(ticks, 1, 10**9):
            raise ValueError(f"The {self._kind} process clock is invalid.")
        age = uptime - identity.start_ticks / ticks
        if age < 0:
            raise ValueError(f"The {self._kind} process start is later than uptime.")
        return age

    def _act(self, entry: _Live, grace: float, minimum: float, kill: bool, signals: list[str]) -> dict[str, Any]:
        self._capability()
        steps = [(signal.SIGTERM, "SIGTERM")]
        if kill:
            steps.append((signal.SIGKILL, "SIGKILL"))
        for signum, label in steps:
            identity = self._verified(entry)
            age = self._age(identity)
            if not signals and age < minimum:
                return self._report("not-stale", signals, age_seconds=age)
            self._verified(entry)
            self._signal(entry.descriptor, signum, label, signals)
            if self._wait(entry.descriptor, grace, label):
                return self._report("terminated" if label == "SIGTERM" else "killed", signals)
        return self._report("still-running", signals)

    def _signal(self, descriptor: int, signum: int, label: str, signals: list[str]) -> None:
        self._ensure_open()
        try:
            self._adapter.send_signal(descriptor, signum)
        except ProcessLookupError:
            raise _Refusal("terminated" if signals else "exited-before-signal", f"The original {self._kind} process exited.")
        except PermissionError as exc:
            raise _Refusal("permission-denied", str(exc), stage=label) from exc
        except OSError as exc:
            outcome = "unavailable" if exc.errno == errno.ENOSYS else "signal-failed"
            raise _Refusal(outcome, str(exc), stage=label, errno=exc.errno) from exc
        signals.append(label)
        self._ensure_open()

    def _wait(self, descriptor: int, grace: float, label: str) -> bool:
        try:
            exited = self._call(self._adapter.wait_exit, descriptor, grace)
            if type(exited) is not bool:
                raise ValueError(f"The {self._kind} exit observation must be Boolean.")
            return exited
        except (OSError, ValueError, OverflowError) as exc:
            raise _Refusal("wait-failed", str(exc), stage=label) from exc

    def _capture(self, action: Callable, signals: list[str]) -> dict[str, Any]:
        try:
            return action()
        except _Refusal as exc:
            outcome = "terminated" if signals and exc.outcome == "already-exited" else exc.outcome
            return self._report(outcome, signals, reason=exc.reason, **exc.detail)
        except PermissionError as exc:
            return self._report("permission-denied", signals, reason=str(exc))
        except (OSError, ValueError, TypeError, OverflowError, ZeroDivisionError) as exc:
            return self._report("identity-unavailable", signals, reason=str(exc))

    def _using(self, descriptor: int, action: Callable, signals: list[str]) -> dict[str, Any]:
        try:
            report = self._capture(action, signals)
        except BaseException:
            self._release(descriptor)
            raise
        if report["outcome"] != "registered":
            error = self._release(descriptor)
            if error is not None:
                report["close_error"] = error
        return report

    def _release(self, descriptor: int) -> str | None:
        if descriptor in self._released:
            return None
        self._released.add(descriptor)
        try:
            self._adapter.close(descriptor)
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"
        return None

    def _release_entries(self, entries: list[_Live]) -> list[dict[str, str]]:
        errors = []
        interruption: BaseException | None = None
        for entry in entries:
            try:
                error = self._release(entry.descriptor)
            except BaseException as exc:
                if interruption is None:
                    interruption = exc
                continue
            if error is not None:
                errors.append({"session_id": entry.registration.session_id, "error": error})
        if interruption is not None:
            raise interruption
        return errors

    def close(self) -> dict[str, Any]:
        """Release remaining handles once and report cleanup failures."""
        self._state = "closed"
        entries = list(self._live.values())
        self._live.clear()
        return self._report("closed", close_errors=self._release_entries(entries))


class OfflineOwnershipProducer(_RetainedOwnershipProducer):
    """Retain birth handles in one private registry for one fake controller."""


MAX_CHILDREN = 64
MAX_ARGUMENTS = 64
MAX_TEXT_BYTES = 4096
MAX_ARGV_BYTES = 32768


@dataclass(frozen=True, eq=False)
class OwnedChildReceipt:
    """An object receipt; its fields do not grant process authority."""

    registration: TrustedRegistration


@dataclass
class _Birth:
    child: Any = None
    pid: int | None = None
    descriptor: int | None = None
    claimed: bool = False
    closed: bool = False
    releasing: bool = False
    release_pending: bool = False
    active_operation: str | None = None
    active_thread: int | None = None
    status_waiting: bool = False
    signal_count: int = 0
    release_errors: list[str] = field(default_factory=list)
    registered: bool = False
    finished: bool = False
    exit_confirmed: bool = False
    reaped: bool = False
    reaping: bool = False
    reap_authorized: bool = False
    receipt: OwnedChildReceipt | None = None
    creation: str = "child-created"


def _report(outcome: str, signals: list[str] | None = None, **detail: Any) -> dict[str, Any]:
    if "session" in detail:
        detail["receipt"] = detail.pop("session")
    return {
        "outcome": outcome, "signals": list(signals or []), **detail,
        "offline_only": False, "experimental": True, "cooperative": True,
        "production_authority": False, "default_cleanup_consumer": "none",
        "registration_persistence": "memory-only",
    }


def _note(primary: BaseException, detail: object) -> None:
    try:
        primary.add_note(f"Ownership cleanup: {detail}")
    except BaseException:
        pass


def _annotate(primary: BaseException, report: dict[str, Any]) -> None:
    try:
        primary.ownership_report = report
    except BaseException:
        pass


def _details(error: BaseException) -> list[str]:
    try:
        message = f"{type(error).__name__}: {error}"
    except BaseException:
        message = "Ownership cleanup failed; diagnostic text is unavailable."
    try:
        notes = [note for note in getattr(error, "__notes__", ()) if type(note) is str]
    except BaseException:
        notes = ["Ownership cleanup notes are unavailable."]
    return [message, *notes]


def _cleanup(actions: list[Callable[[], Any]]) -> tuple[list[str], BaseException | None]:
    errors = []
    interruption = None
    for action in actions:
        try:
            action()
        except Exception as exc:
            errors.extend(_details(exc))
        except BaseException as exc:
            if interruption is None:
                interruption = exc
            else:
                _note(interruption, exc)
    return errors, interruption


def _text(value: object, maximum: int = MAX_TEXT_BYTES) -> bool:
    if type(value) is not str or "\0" in value:
        return False
    try:
        return len(value.encode("utf-8")) <= maximum
    except UnicodeError:
        return False


def _path(value: object) -> bool:
    return _text(value) and canonical_workspace(value) and not value.startswith("//")


def _freeze(session_id: object, argv: object, workspace: object, executable: str) -> tuple:
    if type(session_id) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", session_id) is None:
        raise ValueError("The session ID must contain 1 to 128 plain ASCII identifier characters.")
    if type(argv) not in (list, tuple):
        raise ValueError("Arguments must be an exact plain list or tuple.")
    arguments = tuple(argv)
    if not 1 <= len(arguments) <= MAX_ARGUMENTS or not all(_text(arg) for arg in arguments):
        raise ValueError("Arguments must contain 1 to 64 bounded plain text values.")
    if sum(len(arg.encode("utf-8")) + 1 for arg in arguments) > MAX_ARGV_BYTES:
        raise ValueError("The complete argument list exceeds its byte limit.")
    if arguments[0] != executable or not _path(workspace):
        raise ValueError("Arguments must use the selected executable and an exact canonical workspace.")
    return session_id, arguments, workspace


class _Sigaction(ctypes.Structure):
    """Read only the qualified Linux C library signal layout."""

    _fields_ = [
        ("handler", ctypes.c_void_p),
        ("mask", ctypes.c_ulong * 16),
        ("flags", ctypes.c_int),
        ("restorer", ctypes.c_void_p),
    ]


def _sigchld_profile() -> tuple[bool, str]:
    """Refuse automatic status collection before a child can be bound."""
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        return False, "The child signal disposition must retain child exit status."
    try:
        if (
            os.uname().machine != "x86_64"
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or not os.confstr("CS_GNU_LIBC_VERSION").startswith("glibc ")
        ):
            return False, "The native child signal layout is not qualified."
        current = _Sigaction()
        query = ctypes.CDLL(None, use_errno=True).sigaction
        query.argtypes = [ctypes.c_int, ctypes.POINTER(_Sigaction), ctypes.POINTER(_Sigaction)]
        query.restype = ctypes.c_int
        if query(signal.SIGCHLD, None, ctypes.byref(current)) != 0:
            return False, f"The native child signal profile is unavailable: errno {ctypes.get_errno()}."
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        return False, f"The native child signal profile is unavailable: {exc}"
    if current.handler is not None or current.flags & 2:
        return False, "The child profile has a handler or automatic status collection."
    return True, "The default child signal profile retains exit status."


class _LinuxBackend(ProcAdapter):
    """Create children with an atomic birth handle retained by this backend."""

    def __init__(self) -> None:
        super().__init__()
        self._lifecycle_lock = threading.RLock()
        self.controller_pid = os.getpid()
        self._owner = None
        self._owned: dict[int, _Birth] = {}
        self.births: list[_Birth] = []
        self._unavailable: str | None = None

    def claim_writer(self, writer: object) -> bool:
        if self._owner is not None:
            return False
        self._owner = writer
        return True

    def supported(self) -> tuple[bool, str]:
        if self._unavailable is not None:
            return False, self._unavailable
        required = ((os, "pidfd_open"), (signal, "pidfd_send_signal"), (select, "poll"), (os, "waitid"))
        if sys.platform != "linux" or not all(callable(getattr(module, name, None)) for module, name in required):
            return False, "Required Linux child handle methods are unavailable."
        if not all(hasattr(os, name) for name in ("P_PIDFD", "WEXITED", "WNOHANG", "WNOWAIT", "CLD_EXITED", "CLD_KILLED", "CLD_DUMPED")):
            return False, "Required child handle wait constants are unavailable."
        if os.getpid() != self.controller_pid:
            return False, "The controller cannot be used after a process fork."
        try:
            if int(self.readlink("self")) != self.controller_pid:
                return False, "The proc view does not match the controller PID namespace."
        except (OSError, ValueError) as exc:
            return False, f"The controller proc view is unavailable: {exc}"
        return self._creation_profile()

    def _creation_profile(self) -> tuple[bool, str]:
        supported, reason = _sigchld_profile()
        return self._atomic_supported() if supported else (supported, reason)

    def _atomic_supported(self) -> tuple[bool, str]:
        return atomic_spawn.supported()

    def _require_lifecycle(self) -> None:
        supported, reason = self.supported()
        if supported is not True:
            self._unavailable = reason
            raise _Refusal("unavailable", reason)

    def _operation(self, label: str, action: Callable, *arguments: Any) -> Any:
        try:
            return action(*arguments)
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EPERM, errno.EACCES, errno.EINVAL):
                self._unavailable = f"{label} is unavailable: {_details(exc)[0]}"
            raise

    def _mapped_birth(self, birth: _Birth) -> bool:
        return (
            self._owned.get(birth.descriptor) is birth
            and any(item is birth for item in self.births)
        )

    def _retained(self, birth: _Birth) -> bool:
        return (
            birth.descriptor is not None and not birth.closed
            and self._mapped_birth(birth)
        )

    def _reap_allowed(self, birth: _Birth) -> bool:
        return (
            self._retained(birth) and birth.reap_authorized
            and not birth.reaped and self._unavailable is None
        )

    def eligible(self, birth: _Birth) -> bool:
        return self._reap_allowed(birth) and not birth.releasing

    def _require_birth(self, descriptor: int) -> _Birth:
        birth = self._owned.get(descriptor)
        if birth is None or not self.eligible(birth):
            raise _Refusal("ownership-lost", "The original child handle no longer grants lifecycle authority.")
        return birth

    def _begin_operation(self, birth: _Birth, kind: str, *, releasing: bool = False) -> None:
        if not self._reap_allowed(birth) or (birth.releasing and not releasing):
            raise _Refusal("ownership-lost", "The original child handle no longer grants lifecycle authority.")
        if birth.active_operation is not None:
            raise _Refusal("producer-busy", "Another operation already retains this child handle.")
        birth.active_operation = kind
        birth.active_thread = threading.get_ident()
        birth.reaping = kind == "reap"

    def _start_operation(self, descriptor: int, kind: str) -> _Birth:
        with self._lifecycle_lock:
            birth = self._require_birth(descriptor)
            self._begin_operation(birth, kind)
            return birth

    def _check_operation(self, birth: _Birth, kind: str) -> None:
        with self._lifecycle_lock:
            if (
                not self._reap_allowed(birth) or birth.active_operation != kind
                or birth.active_thread != threading.get_ident()
            ):
                raise _Refusal("ownership-lost", "The original active child handle no longer grants lifecycle authority.")

    def send_signal(self, descriptor: int, signum: int) -> None:
        self._signal_operation(self._start_operation(descriptor, "signal"), signum)

    def _signal_operation(self, birth: _Birth, signum: int) -> None:
        primary = None
        try:
            self._require_lifecycle()
            self._check_operation(birth, "signal")
            self._operation("Child handle signalling", super().send_signal, birth.descriptor, signum)
            with self._lifecycle_lock:
                birth.signal_count += 1
        except BaseException as exc:
            primary = exc
            raise
        finally:
            self._finish_operation(birth, primary)

    def wait_exit(self, descriptor: int, timeout_seconds: float) -> bool:
        return self._exit_operation(self._start_operation(descriptor, "wait"), timeout_seconds)

    def _exit_operation(self, birth: _Birth, timeout_seconds: float) -> bool:
        primary = None
        try:
            self._require_lifecycle()
            self._check_operation(birth, "wait")
            exited = self._operation("Child handle exit wait", super().wait_exit, birth.descriptor, timeout_seconds)
            if exited is True:
                with self._lifecycle_lock:
                    birth.exit_confirmed = True
            return exited
        except BaseException as exc:
            primary = exc
            raise
        finally:
            self._finish_operation(birth, primary)

    def controller_uid(self) -> int:
        return os.getuid()

    def canonical(self, path: str, directory: bool) -> str:
        if os.path.realpath(path, strict=True) != path:
            raise ValueError("The selected path must already be absolute and canonical.")
        mode = os.stat(path).st_mode
        matches_path_type = stat.S_ISDIR if directory else stat.S_ISREG
        if not matches_path_type(mode):
            raise ValueError("The selected path has the wrong file type.")
        if not directory and not os.access(path, os.X_OK):
            raise PermissionError("The selected executable is not executable.")
        return path

    def spawn(self, birth: _Birth, argv: tuple[str, ...], executable: str, workspace: str) -> tuple[int, int]:
        self._require_lifecycle()
        self._spawn_atomic(birth, argv, executable, workspace)
        self._require_lifecycle()
        return birth.pid, birth.descriptor

    def _spawn_atomic(self, birth: _Birth, argv: tuple[str, ...], executable: str, workspace: str) -> None:
        self._operation("Atomic child creation", atomic_spawn.spawn,
                        executable, argv, workspace, lambda child: self._retain_atomic(birth, child))

    def _retain_atomic(self, birth: _Birth, child: atomic_spawn.AtomicChild) -> None:
        if type(child) is not atomic_spawn.AtomicChild:
            raise _Refusal("invalid-spawn", "An original atomic child result is required.")
        with self._lifecycle_lock:
            # The helper still owns this original result until validation
            # succeeds, so its refusal path closes an unclaimed handle once.
            descriptor = child._descriptor
            if not _integer(descriptor, 0, 2**31 - 1) or descriptor in self._owned:
                raise _Refusal("invalid-spawn", "The created child has no distinct birth handle.")
            descriptor = child.transfer_handle()
            birth.child, birth.descriptor = child, descriptor
            birth.creation = "atomic-spawn-returned"
            self.births.append(birth)
            self._owned[descriptor] = birth
            birth.reap_authorized = True
        pid = self.pidfd_pid(descriptor)
        if pid == -1:
            raise _Refusal("already-exited", "The atomically created child has exited.")
        if not _integer(pid, 1, PID_LIMIT):
            raise _Refusal("identity-unavailable", "The atomic child handle has no visible PID.")
        birth.pid = child.pid = pid

    def claim_spawn(self, pid: int, descriptor: int, writer: object) -> bool:
        birth = self._owned.get(descriptor)
        if writer is not self._owner or birth is None or birth.pid != pid:
            return False
        if birth.claimed or birth.closed:
            return False
        birth.claimed = True
        return True

    def _close_fd(self, descriptor: int) -> None:
        super().close(descriptor)

    def _release_birth(self, birth: _Birth) -> None:
        with self._lifecycle_lock:
            if birth.active_operation is not None:
                birth.releasing = True
                birth.release_pending = True
                return
            descriptor = birth.descriptor
            retained = self._retained(birth)
            birth.closed = True
            birth.reap_authorized = False
            if retained:
                self._owned.pop(descriptor)
        if retained:
            self._close_fd(descriptor)

    def close(self, descriptor: int) -> None:
        with self._lifecycle_lock:
            birth = self._owned.get(descriptor)
        self._close_owned(birth)

    def _close_owned(self, birth: _Birth | None) -> None:
        with self._lifecycle_lock:
            if birth is None or not self._retained(birth) or birth.releasing:
                return
            birth.releasing = True
            if birth.active_operation is not None:
                birth.release_pending = True
                return
        self._release_owned(birth)

    def _release_owned(self, birth: _Birth, *, reap: bool = True) -> None:
        actions = []
        if reap:
            actions.append(lambda: self._reap(birth, releasing=True))
        actions.append(lambda: self._release_birth(birth))
        try:
            if not reap:
                self._release_birth(birth)
                return
            errors, interruption = _cleanup(actions)
            if interruption is not None:
                for error in errors:
                    _note(interruption, error)
                raise interruption
            if errors:
                raise RuntimeError("; ".join(errors))
        finally:
            with self._lifecycle_lock:
                birth.releasing = False

    def _wait_child(self, birth: _Birth, options: int) -> Any:
        self._begin_status_wait(birth)
        try:
            self._require_lifecycle()
            self._check_operation(birth, "reap")
            return self._status_result(birth, options)
        finally:
            with self._lifecycle_lock:
                birth.status_waiting = False

    def _begin_status_wait(self, birth: _Birth) -> None:
        with self._lifecycle_lock:
            self._check_operation(birth, "reap")
            if birth.status_waiting:
                raise _Refusal("producer-busy", "A child status callback is already active.")
            birth.status_waiting = True

    def _status_result(self, birth: _Birth, options: int) -> Any:
        try:
            return self._operation(
                "Child handle status wait", os.waitid, os.P_PIDFD, birth.descriptor, options,
            )
        except OSError as exc:
            if exc.errno == errno.ECHILD:
                with self._lifecycle_lock:
                    birth.reap_authorized = False
            raise

    @staticmethod
    def _exit_code(birth: _Birth, result: Any) -> int:
        if result.si_pid != birth.pid or result.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
            raise ValueError("The retained child exit observation is inconsistent.")
        if not _integer(result.si_status, 0, 255):
            raise ValueError("The retained child exit status is invalid.")
        return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status

    def _reap_once(self, birth: _Birth) -> None:
        result = self._wait_child(birth, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is None:
            return
        self._exit_pid(birth, result)
        self._exit_code(birth, result)
        birth.exit_confirmed = True
        result = self._wait_child(birth, os.WEXITED | os.WNOHANG)
        birth.reap_authorized = False
        if result is None:
            raise ValueError("The retained child exit status was no longer available for collection.")
        birth.child.returncode = self._exit_code(birth, result)
        birth.reaped = True

    @staticmethod
    def _exit_pid(birth: _Birth, result: Any) -> None:
        # An atomic child can exit before fdinfo exposes its PID. Only an
        # observation from this already retained wait handle supplies it.
        if birth.pid is None and _integer(result.si_pid, 1, PID_LIMIT):
            birth.pid = birth.child.pid = result.si_pid

    def _finish_operation(self, birth: _Birth, primary: BaseException | None) -> None:
        with self._lifecycle_lock:
            kind = birth.active_operation
            birth.active_operation = None
            birth.active_thread = None
            birth.reaping = False
            if not birth.release_pending:
                return
            birth.release_pending = False
        try:
            self._release_owned(birth, reap=kind != "reap")
        except BaseException as exc:
            details = _details(exc)
            with self._lifecycle_lock:
                birth.release_errors.extend(details)
            if primary is not None:
                if kind == "reap" and isinstance(primary, Exception) and not isinstance(exc, Exception):
                    _note(exc, primary)
                    raise
                _note(primary, exc)
                return
            if kind != "reap" and isinstance(exc, Exception):
                return
            raise

    def reap(self, birth: _Birth) -> None:
        self._reap(birth)

    def _reap(self, birth: _Birth, *, releasing: bool = False) -> None:
        with self._lifecycle_lock:
            if not self._reap_allowed(birth) or birth.child is None or birth.active_operation is not None:
                return
            if birth.releasing and not releasing:
                return
            self._begin_operation(birth, "reap", releasing=releasing)
        primary = None
        try:
            self._reap_once(birth)
        except BaseException as exc:
            primary = exc
            raise
        finally:
            self._finish_operation(birth, primary)

    def _close_unusable(self, birth: _Birth) -> None:
        if self._retained(birth) and (not birth.registered or not self.eligible(birth)):
            self._close_owned(birth)

    def cleanup(self, births: list[_Birth]) -> tuple[list[str], BaseException | None]:
        actions = []
        for birth in births:
            birth.finished = True
            actions.append(lambda item=birth: self.reap(item))
            actions.append(lambda item=birth: self._close_unusable(item))
        return _cleanup(actions)


    def take_release_errors(self, births: list[_Birth]) -> list[str]:
        """Snapshot retained birth diagnostics without consuming another report's evidence."""
        errors = []
        with self._lifecycle_lock:
            for birth in births:
                errors.extend(birth.release_errors)
        return errors


class _LinuxEngine(_RetainedOwnershipProducer):
    _session_type = OwnedChildReceipt
    _report = staticmethod(_report)
    _mode = "experimental"
    _kind = "observed"

    def __init__(self, backend: _LinuxBackend, executable: str, *, settle_observed_exit: bool = False) -> None:
        self._writer = object()
        if backend.claim_writer(self._writer) is not True:
            raise ValueError("The controller backend already has an ownership writer.")
        self._initialize(backend, backend.controller_pid, "linux-owned-child-experiment")
        self._executable = executable
        self._settle_observed_exit = settle_observed_exit

    def _enter(self, state: str) -> None:
        with self._adapter._lifecycle_lock:
            super()._enter(state)

    def _leave(self) -> None:
        with self._adapter._lifecycle_lock:
            super()._leave()

    def _consume(
        self, session: OwnedChildReceipt, grace: float, minimum: float, kill: bool, signals: list[str],
    ) -> dict[str, Any]:
        self._enter("terminating")
        try:
            with self._adapter._lifecycle_lock:
                entry = self._lookup(session)
                self._live.pop(id(session))
                birth = next((item for item in self._adapter.births if item.receipt is session), None)
                if birth is None or self._adapter._owned.get(entry.descriptor) is not birth:
                    raise _Refusal("ownership-lost", "The receipt no longer retains its original child handle.")
            return self._using(
                entry.descriptor, lambda: self._act(entry, grace, minimum, kill, signals),
                signals, birth=birth,
            )
        finally:
            self._leave()

    def _signal(self, descriptor: int, signum: int, label: str, signals: list[str]) -> None:
        with self._adapter._lifecycle_lock:
            birth = self._adapter._owned.get(descriptor)
            count = birth.signal_count if birth is not None else 0
        try:
            super()._signal(descriptor, signum, label, signals)
        finally:
            if birth is not None and birth.signal_count != count and label not in signals:
                signals.append(label)

    def _act(self, entry: _Live, grace: float, minimum: float, kill: bool, signals: list[str]) -> dict[str, Any]:
        # A completed wait belongs to the original birth. Cleanup still reaps
        # it through the same handle before containment can be confirmed.
        if self._settle_observed_exit and self._verified_birth(entry).exit_confirmed:
            return self._report("already-exited", signals)
        try:
            return super()._act(entry, grace, minimum, kill, signals)
        except (FileNotFoundError, _ObservedZombie) as exc:
            if (self._settle_observed_exit and not signals and self._observed_natural_exit(entry, exc)
                    and self._wait_for_natural_exit(entry, grace)):
                return self._report("already-exited", signals)
            raise

    def _observed_natural_exit(self, entry: _Live, exc: FileNotFoundError | _ObservedZombie) -> bool:
        registration = entry.registration
        if isinstance(exc, FileNotFoundError):
            if exc.errno != errno.ENOENT:
                return False
            if exc.filename == f"/proc/{registration.pid}/exe":
                return True
            return (exc.filename == f"/proc/{registration.pid}/cwd"
                    and self._cwd_exit_corroborated(entry))
        stat = exc.stat
        if (stat.pid, stat.ppid, stat.start_ticks) != (registration.pid, self._controller_pid, registration.start_ticks):
            return False
        # A zombie can appear after the complete identity read. Finish checking
        # that identity, controller ancestry and pidfd binding before any wait.
        self._verify_observation(entry, exc.identity, allow_already_exited=False)
        return True

    def _cwd_exit_corroborated(self, entry: _Live) -> bool:
        # Linux can remove cwd after the earlier exe read but before pidfd readiness.
        # The same bound child must now be missing its executable link.
        pid = entry.registration.pid
        try:
            self._bound(pid, entry.descriptor, allow_already_exited=False)
            try:
                self._reads.readlink(f"{pid}/exe")
            except FileNotFoundError as missing:
                if missing.errno == errno.ENOENT and missing.filename == f"/proc/{pid}/exe":
                    self._bound(pid, entry.descriptor, allow_already_exited=False)
                    return True
        except (_Refusal, OSError, ValueError):
            pass
        return False

    def _wait_for_natural_exit(self, entry: _Live, grace: float) -> bool:
        birth = self._verified_birth(entry)
        if (not birth.registered or birth.receipt is not entry.session
                or birth.pid != entry.registration.pid or birth.signal_count):
            return False
        stage = "natural-exit"
        if not self._wait(entry.descriptor, grace, stage):
            # A later cleanup reap must not turn the expired wait into a settlement.
            raise _Refusal("wait-failed", "The retained child natural exit wait expired.", stage=stage)
        return True

    def _wait(self, descriptor: int, grace: float, label: str) -> bool:
        self._ensure_open()
        try:
            exited = self._adapter.wait_exit(descriptor, grace)
            if type(exited) is not bool:
                raise ValueError("The retained child exit observation must be Boolean.")
            if exited:
                return True
            self._ensure_open()
            return False
        except (OSError, ValueError, OverflowError) as exc:
            raise _Refusal("wait-failed", str(exc), stage=label) from exc

    def spawn_owned(self, request: tuple, birth: _Birth) -> dict[str, Any]:
        return self._capture(lambda: self._reserve(request, birth), [])

    def _reserve(self, request: tuple, birth: _Birth) -> dict[str, Any]:
        session_id, argv, workspace = request
        self._ensure_open()
        self._check_session(session_id)
        self._enter("registering")
        self._pending_session = session_id
        try:
            if len(self._seen_sessions) >= MAX_CHILDREN:
                raise _Refusal("capacity-refused", "The controller epoch has reached its child attempt limit.")
            self._capability()
            executable = self._call(self._adapter.canonical, self._executable, False)
            workspace = self._call(self._adapter.canonical, workspace, True)
            context = self._context()
            expected = ExpectedSpawn(session_id, workspace, executable, context.uid, context.boot_id, context.pid_namespace)
            _validate_spec(expected)
            return self._spawn(expected, lambda spec: self._adapter.spawn(birth, argv, executable, workspace))
        finally:
            self._leave()

    def _context(self):
        observed = observe_identity(self._controller_pid, self._reads)
        if observed.uid != self._call(self._adapter.controller_uid):
            raise _Refusal("identity-mismatch", "The controller UID observation is inconsistent.")
        if observed.pid_namespace != self._call(self._adapter.own_pid_namespace):
            raise _Refusal("identity-mismatch", "The controller namespace observation is inconsistent.")
        return observed

    def _capability(self) -> None:
        supported, reason = self._call(self._adapter.supported)
        if supported is not True:
            raise _Refusal("unavailable", reason)

    def _adopt(self, pid: int, descriptor: int) -> None:
        if not _integer(pid, 1, PID_LIMIT) or not _integer(descriptor, 0, 2**31 - 1):
            raise _Refusal("invalid-spawn", "The controller birth result is malformed.")
        if self._adapter.claim_spawn(pid, descriptor, self._writer) is not True:
            raise _Refusal("invalid-spawn", "No unclaimed controller birth matches this handle.")

    def _observe(self, pid: int, descriptor: int):
        identity, live_child = self._observe_target(pid, descriptor)
        self._bound(pid, descriptor)
        stat_value = self._stat(pid, observed=identity if live_child else None)
        self._bound(pid, descriptor)
        if stat_value.ppid != self._controller_pid or stat_value.start_ticks != identity.start_ticks:
            raise _Refusal("identity-mismatch", "The target is not the observed direct child of this controller.")
        return identity

    def _verified_birth(self, entry: _Live) -> _Birth:
        birth = self._adapter._require_birth(entry.descriptor)
        if birth.receipt is not None and birth.receipt is not entry.session:
            raise _Refusal("ownership-lost", "The receipt does not retain this exact child birth.")
        return birth

    def _verified(self, entry):
        self._verified_birth(entry)
        context = self._context()
        wanted = entry.expected
        if (context.boot_id, context.pid_namespace, context.uid) != (wanted.boot_id, wanted.pid_namespace, wanted.uid):
            raise _Refusal("identity-mismatch", "The independent controller context changed.")
        return super()._verified(entry)

    def _register(self, pid: int, descriptor: int, expected: ExpectedSpawn) -> dict[str, Any]:
        with self._adapter._lifecycle_lock:
            self._ensure_open()
            birth = self._adapter._require_birth(descriptor)
        report = super()._register(pid, descriptor, expected)
        return self._commit_birth(birth, report)

    def _commit_birth(self, birth: _Birth, report: dict[str, Any]) -> dict[str, Any]:
        with self._adapter._lifecycle_lock:
            try:
                self._ensure_open()
                if self._adapter._require_birth(birth.descriptor) is not birth:
                    raise _Refusal("ownership-lost", "Registration lost its exact retained child birth.")
            except BaseException:
                self._live.pop(id(report["receipt"]), None)
                raise
            birth.registered = True
            birth.receipt = report["receipt"]
            return report

    def _using_birth(self, descriptor: int, birth: _Birth | None) -> _Birth | None:
        return self._adapter._owned.get(descriptor) if birth is None else birth

    def _using(self, descriptor: int, action: Callable, signals: list[str], *, birth: _Birth | None = None) -> dict[str, Any]:
        birth = self._using_birth(descriptor, birth)
        try:
            report = self._capture(action, signals)
        except BaseException as primary:
            errors, interruption = _cleanup([lambda: self._adapter._close_owned(birth)])
            for error in errors:
                _note(primary, error)
            if interruption is not None:
                _note(primary, interruption)
            _annotate(primary, self._report("interrupted", signals))
            raise
        if report["outcome"] != "registered":
            errors, interruption = _cleanup([lambda: self._adapter._close_owned(birth)])
            if errors:
                report["close_error"] = errors[0]
            if interruption is not None:
                _annotate(interruption, report)
                raise interruption
        return report

    def close(self) -> dict[str, Any]:
        with self._adapter._lifecycle_lock:
            self._state = "closed"
            self._live.clear()
            births = list(self._adapter.births)
        errors, interruption = _cleanup([lambda item=birth: self._adapter._close_owned(item) for birth in births])
        report = self._report("closed", close_errors=errors)
        if interruption is not None:
            _annotate(interruption, report)
            for error in errors:
                _note(interruption, error)
            raise interruption
        return report


class LinuxOwnedChildController:
    """Own bounded direct children and issue one-use in-memory receipts."""

    def __init__(self, executable: str) -> None:
        if not _path(executable):
            raise ValueError("Select one absolute canonical executable path as plain bounded text.")
        self._executable = executable
        self._lock = threading.RLock()
        self._busy = False
        self._backend = _LinuxBackend()
        self._engine = _LinuxEngine(self._backend, executable)

    def _facts(self, birth: _Birth) -> dict[str, Any]:
        return {
            "child_creation": birth.creation if birth.child is not None else "not-observed",
            "child_pid": birth.pid,
            "registration_committed": birth.registered,
            "child_exit_confirmed": birth.exit_confirmed,
            "child_reaped": birth.reaped,
            "receipt_available": (
                birth.receipt is not None and id(birth.receipt) in self._engine._live
                and self._backend.eligible(birth)
            ),
        }

    def _retire_unusable(self, report: dict[str, Any]) -> None:
        for birth in self._backend.births:
            if birth.receipt is not None and not self._backend.eligible(birth):
                self._engine._live.pop(id(birth.receipt), None)
        receipt = report.get("receipt")
        if receipt is not None and id(receipt) not in self._engine._live:
            report.pop("receipt")
            if report["outcome"] == "registered":
                report["outcome"] = "unavailable" if self._backend._unavailable else "ownership-lost"
                report["reason"] = self._backend._unavailable or "The retained child lifecycle is no longer eligible."

    def _complete(self, action: Callable, births: list[_Birth]) -> dict[str, Any]:
        report = None
        primary = None
        try:
            report = action()
        except BaseException as exc:
            primary = exc
        errors, interruption = self._backend.cleanup(births)
        retained_errors = self._backend.take_release_errors(births)
        errors.extend(retained_errors)
        if report is None:
            report = getattr(primary, "ownership_report", _report("interrupted"))
        with self._backend._lifecycle_lock:
            self._retire_unusable(report)
            if len(births) == 1:
                report.update(self._facts(births[0]))
            elif births:
                report["children"] = [self._facts(birth) for birth in births]
        if errors:
            report["cleanup_errors"] = errors
        if retained_errors:
            report["retained_cleanup_errors"] = retained_errors
        if primary is None:
            primary = interruption
        elif interruption is not None:
            _note(primary, interruption)
        if primary is not None:
            for error in errors:
                _note(primary, error)
            _annotate(primary, report)
            raise primary
        return report

    def _run(self, action: Callable, births: list[_Birth]) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                outcome = "producer-closed" if self._engine._state == "closed" else "producer-busy"
                return _report(outcome, reason="A controller operation is already active or closed.")
            self._busy = True
        try:
            return self._complete(action, births)
        finally:
            with self._lock:
                self._busy = False

    def spawn_owned(self, session_id: str, argv: list[str] | tuple[str, ...], workspace: str) -> dict[str, Any]:
        """Freeze the request, create a child directly and bind its birth handle."""
        try:
            request = _freeze(session_id, argv, workspace, self._executable)
        except ValueError as exc:
            return _report("invalid-request", reason=str(exc))
        birth = _Birth()
        return self._run(lambda: self._engine.spawn_owned(request, birth), [birth])

    def terminate(self, receipt: OwnedChildReceipt, grace_seconds: float, min_age_seconds: float = 0, allow_kill: bool = False) -> dict[str, Any]:
        """Consume one receipt and use only its original handle for signals."""
        limits = ((grace_seconds, MAX_GRACE_SECONDS), (min_age_seconds, MAX_MIN_AGE_SECONDS))
        if any(type(value) not in (int, float) or not _duration(value, maximum) for value, maximum in limits):
            return _report("invalid-request", reason="Durations must be plain finite numbers within their limits.")
        if type(allow_kill) is not bool:
            return _report("invalid-request", reason="allow_kill must be Boolean.")
        with self._lock:
            births = [birth for birth in self._backend.births if birth.receipt is receipt]
        return self._run(lambda: self._engine.terminate(
            receipt, grace_seconds=grace_seconds, min_age_seconds=min_age_seconds, allow_kill=allow_kill,
        ), births)

    def owned_registration(self, receipt: OwnedChildReceipt) -> TrustedRegistration | None:
        """Observe an original live receipt without consuming lifecycle authority."""
        with self._lock, self._backend._lifecycle_lock:
            if self._busy:
                return None
            registration = self._engine.owned_registration(receipt)
            birth = next((item for item in self._backend.births if item.receipt is receipt), None)
            if birth is None or not self._backend.eligible(birth):
                return None
            return registration

    def cleanup_capability(self, receipt: OwnedChildReceipt):
        """Issue only from this original controller and opaque receipt."""
        return _issue_cleanup_capability(self, receipt,
            LinuxOwnedChildController.owned_registration, LinuxOwnedChildController.terminate)

    def close(self) -> dict[str, Any]:
        """Reap only through retained handles, then release them without signals."""
        with self._lock:
            births = [birth for birth in self._backend.births if birth.registered or birth.finished]
        return self._complete(self._engine.close, births)
