"""One protected pool worker's original Linux namespaces and registered writer."""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import secrets
import stat
from threading import Lock, RLock, get_ident
from time import monotonic, monotonic_ns
from types import MappingProxyType, SimpleNamespace, TracebackType
from typing import TYPE_CHECKING

from cwo_core import native_live_availability as availability
from cwo_core.host_records import configured_store, open_owner_private_directory
from .registered_host_roots import canonical_host_path
from cwo_core.maintenance_authority import maintenance_state_descriptor
from cwo_core.native_pool_qualification_patch import (
    MAX_POOL_PATCH_SOURCE_BYTES as MAX_POOL_PATCH_SOURCE_BYTES,
    POOL_PATCH_FILE_NAME as _FILE,
    POOL_PATCH_PATH as _PATCH_PATH,
    POOL_PATCH_PATH_MAX_BYTES as _MAX_PATCH_PATH_BYTES,
    POOL_PATCH_STAT_FIELDS as _PATCH_STAT_FIELDS,
    PatchSourceRange,
    apply_pool_patch,
    patch_target_mark as _patch_mark,
    pin_patch_parent as _patch_parent,
    pool_patch_path,
    read_patch_target as _read_patch_target,
    read_pool_patch_file as read_pool_patch_file,
    render_pool_patch_prompt as render_pool_patch_prompt,
)
from cwo_core.native_tool_isolation import CONTAINED_POOL_WRITER as CONTAINED_POOL_WRITER
from cwo_core.native_pool_admission import canonical_admission_sha256
from cwo_core.outbound_screen import OutboundRefused, require_clean, screen_outbound
from cwo_core.worker_findings import MAX_COMMAND_COUNT
from cwo_core.worker_patch import MAX_WORKER_PATCH_BYTES, WorkerPatchError, build_host_worker_diff, encode_worker_replacement
from cwo_core.worker_sections import MAX_SECTION_FILE_BYTES, Section, encode_section_replacements, splice_sections
from . import offline_host_files as native, registered_containment as n1
from . import registered_n1_qualification as qualification
from . import registered_pool_configuration as config
from . import registered_findings_commands as findings
from .registered_pool_configuration import PoolPatchRefused
from .registered_pool import original_worker_login as _require_original_worker, require_original_writer as _require_original_writer

if TYPE_CHECKING:
    from .transport.app_server import PoolWriterRequest

require = config.require
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}')
_PATCH_STAGING_NAME = r'\.cwo-patch-[0-9a-f]{32}'
_SHA256 = re.compile(r'[0-9a-f]{64}')
_MAX_WRITE_BYTES = 2048
_CALIBRATION_CLOSE_PHASES = (
    'archive_us', 'monitor_exit_reap_us', 'namespace_exit_us', 'broker_close_us',
    'termination_receipt_us', 'lease_release_us',
    'lease_home_check_us', 'lease_projection_cleanup_us', 'lease_projection_receipt_us',
    'lease_interlock_release_us', 'lease_release_receipt_us', 'protocol_close_us',
)
_CALIBRATION_CLOSE_MAX_US = 3_600_000_000
_CALIBRATION_CLOSE_TIMES = ContextVar('calibration_close_times', default=None)


_REQUEST_OWNER_PINS = ContextVar[dict[str, tuple[str, str] | None] | None]('request_owner_pins', default=None)
_REQUEST_OWNER_LOCK = Lock()


@contextmanager
def bind_verified_request_owner(
    worker_id: str, executable: Path, digest: str, *additional: tuple[str, Path, str],
) -> Iterator[None]:
    """Bind independently verified executable pins for one launch per original worker."""
    require(_REQUEST_OWNER_PINS.get() is None, 'The verified request owner selection is already active.')
    pins: dict[str, tuple[str, str] | None] = {}
    for child_id, path, sha in ((worker_id, executable, digest), *additional):
        require(type(child_id) is str and _ID.fullmatch(child_id) is not None and child_id not in pins
                and type(sha) is str and _SHA256.fullmatch(sha) is not None,
                'The verified request owner selection differs.')
        pins[child_id] = (str(canonical_host_path(path)), sha)
    token = _REQUEST_OWNER_PINS.set(pins)
    try:
        yield
    finally:
        with _REQUEST_OWNER_LOCK:
            pins.clear()
        _REQUEST_OWNER_PINS.reset(token)


_WRITTEN = 'fixed qualification file written\n'
_WRITER = """import base64,json,os,sys
flags=os.O_DIRECTORY|os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW
root=os.open('.',flags)
try:
 parts=sys.argv[1].split('/')
 for part in parts[:-1]:
  following=os.open(part,flags,dir_fd=root)
  os.close(root)
  root=following
 info=os.fstat(root)
 if len(sys.argv)==4:
  assert [info.st_dev,info.st_ino,info.st_mode,info.st_uid]==json.loads(sys.argv[3])
 content=base64.b64decode(sys.stdin.read() if len(sys.argv)==4 else sys.argv[2],validate=True)
 fd=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=root)
 try:
  assert os.write(fd,content)==len(content)
  os.fsync(fd)
 finally:
  os.close(fd)
 os.fsync(root)
finally:
 os.close(root)
print('fixed qualification file written')
"""
# The retained child receives this program as a single bounded argument.
_PATCH_WRITER_HEADER = "import base64, hashlib, json, os, re, stat, sys\n\n"
_PATCH_WRITER_BODY = f"""
ENCODED_LIMIT = 4 * ((LIMIT + 2) // 3)
FIELDS = {_PATCH_STAT_FIELDS!r}
PIN_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC

def require(condition):
    if not condition:
        raise ValueError

def mark(info):
    return tuple(getattr(info, name) for name in FIELDS)

def open_parent(parts):
    flags = os.O_RDONLY | os.O_DIRECTORY | PIN_FLAGS
    parent = os.open(".", flags)
    try:
        for part in parts[:-1]:
            following = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = following
            info = os.fstat(parent)
            require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022)
        return parent
    except BaseException:
        os.close(parent)
        raise

def read_current(root, path, expected_mark, expected_sha):
    pinned = os.open(path, os.O_PATH | PIN_FLAGS, dir_fd=root)
    try:
        info = os.fstat(pinned)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o7022 and mark(info) == expected_mark)
        with open("/proc/self/fd/%d" % pinned, "rb") as current:
            before = current.read(LIMIT + 1)
            require(mark(os.fstat(current.fileno())) == expected_mark)
        require(len(before) <= LIMIT and hashlib.sha256(before).hexdigest() == expected_sha)
        return info
    finally:
        os.close(pinned)

def replace_current(root, path, data, info, temporary, identity):
    pinned = os.open(temporary, os.O_PATH | PIN_FLAGS, dir_fd=root)
    try:
        staged_info = os.fstat(pinned)
        require((staged_info.st_dev, staged_info.st_ino) == identity and stat.S_ISREG(staged_info.st_mode)
                and staged_info.st_uid == os.geteuid() and staged_info.st_gid == info.st_gid
                and staged_info.st_nlink == 1 and staged_info.st_size == 0)
        with open("/proc/self/fd/%d" % pinned, "wb") as staged:
            require(staged.write(data) == len(data))
            staged.flush()
            os.fchmod(staged.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(staged.fileno())
        require(mark(os.stat(path, dir_fd=root, follow_symlinks=False)) == mark(info))
        current = os.stat(temporary, dir_fd=root, follow_symlinks=False)
        require(os.path.samestat(current, staged_info) and current.st_nlink == 1)
        os.replace(temporary, path, src_dir_fd=root, dst_dir_fd=root)
        os.fsync(root)
    finally:
        os.close(pinned)

def main():
    path, before_sha, after_sha, raw_mark, temporary = sys.argv[1:]
    require(len(path) <= {_MAX_PATCH_PATH_BYTES} and re.fullmatch({_PATCH_PATH.pattern!r}, path) is not None)
    require(re.fullmatch({_PATCH_STAGING_NAME!r}, temporary) is not None)
    header = sys.stdin.buffer.readline(128)
    require(re.fullmatch(rb"[0-9]+ [0-9]+\\n", header) is not None)
    identity = tuple(map(int, header.split()))
    encoded = sys.stdin.buffer.read(ENCODED_LIMIT + 1)
    require(len(encoded) <= ENCODED_LIMIT)
    data = base64.b64decode(encoded, validate=True)
    require(len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == after_sha)
    parts = path.split("/")
    parent = open_parent(parts)
    try:
        name = parts[-1]
        info = read_current(parent, name, tuple(json.loads(raw_mark)), before_sha)
        replace_current(parent, name, data, info, temporary, identity)
    finally:
        os.close(parent)

try:
    main()
except (OSError, ValueError):
    raise SystemExit("The checked patch writer refused.") from None
print({_WRITTEN!r}, end="")
"""
_PATCH_WRITER = _PATCH_WRITER_HEADER + f'LIMIT = {MAX_WORKER_PATCH_BYTES}' + _PATCH_WRITER_BODY
_SECTION_PATCH_WRITER = _PATCH_WRITER_HEADER + f'LIMIT = {MAX_SECTION_FILE_BYTES}' + _PATCH_WRITER_BODY


@contextmanager
def measure_calibration_close_phase(phase: str | None) -> Iterator[None]:
    timings = _CALIBRATION_CLOSE_TIMES.get()
    if timings is None or phase is None:
        yield
        return
    started = monotonic_ns()
    try:
        yield
    finally:
        elapsed_us = max(0, (monotonic_ns() - started + 999) // 1000)
        timings[phase] = min(_CALIBRATION_CLOSE_MAX_US, (timings[phase] or 0) + elapsed_us)


@contextmanager
def collect_calibration_close_timings() -> Iterator[tuple[int, Mapping[str, int | None]]]:
    timings: dict[str, int | None] = dict.fromkeys(_CALIBRATION_CLOSE_PHASES)
    token = _CALIBRATION_CLOSE_TIMES.set(timings)
    try:
        yield _CALIBRATION_CLOSE_MAX_US, MappingProxyType(timings)
    finally:
        _CALIBRATION_CLOSE_TIMES.reset(token)


def _route_available():
    availability.require_registered_contained_pool_live()
    availability.require_registered_n1_live()


def _directory_identity(path):
    identity = native._identity(path)
    info = path.stat(follow_symlinks=False)
    require(identity == [info.st_dev, info.st_ino, info.st_mode] and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) & 0o022 == 0, 'A privately owned worker directory is required.')
    return tuple(identity)


def _confirm_view(root, source, *, readonly):
    view = root / source.relative_to('/')
    require(os.path.samestat(view.lstat(), source.lstat()), 'The contained mount is a different filesystem object.')
    observed = bool(os.statvfs(view).f_flag & os.ST_RDONLY)
    require(observed is readonly, 'The contained filesystem access differs from its required mode.')


def _writer_bytes(path: str, text: str) -> bytes:
    require(type(path) is str and _FILE.fullmatch(path) is not None and type(text) is str,
            'The fixed writer requires one ordinary worktree file and exact text.')
    data = text.encode('utf-8')
    require(0 < len(data) <= _MAX_WRITE_BYTES, 'The fixed writer text exceeds its allowance.')
    return data


encode_pool_writer_text = _writer_bytes


def _stat_patch_staging(directory: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _remove_patch_staging(directory: int, name: str, descriptor: int) -> None:
    observed = _stat_patch_staging(directory, name)
    if observed is not None:
        require(os.path.samestat(observed, os.fstat(descriptor)) and observed.st_nlink == 1,
                'The original patch staging entry changed.')
        os.unlink(name, dir_fd=directory)
    os.fsync(directory)


@dataclass(frozen=True, slots=True)
class _PreparedPatch:
    content: bytes
    preimage_sha256: str
    request_sha256: str
    diff_sha256: str
    target_mark: tuple[int, ...]
    mode: int


def _close_streams(process):
    if process is not None:
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()


def _settle_lifetime(lifetime: n1.RetainedNamespace | None) -> None:
    if lifetime is not None:
        try:
            if lifetime.receipt is not None and not lifetime.termination_recorded:
                lifetime.settle_termination()
        finally:
            _close_streams(lifetime.process)


class WriterReleaseWithheld(ValueError):
    """The checked original authorizer withheld its current physical release."""

    def __init__(self, containment: PoolWorkerContainment, authorization: object,
                 release: Callable[[], None]) -> None:
        super().__init__('The ordinary stop withheld the original writer gate.')
        self.containment = containment
        self.authorization = authorization
        self.release = release


@dataclass(frozen=True, slots=True)
class WriterRetiredBeforeRelease:
    """The original unopened writer was reaped and its termination recorded."""

    containment: PoolWorkerContainment
    lifetime: _PoolLifetime
    authorization: object
    pending: PoolWriterRequest


class _PoolLoginMount(qualification.ManagedLoginMount):
    """A direct pool-only login bind with leased, operation-local projections."""

    _SPOOL = Path('/cwo/pool-spool')
    _RUNTIME = Path('/cwo/pool-runtime')

    def __init__(self, home, configuration_files, record):
        super().__init__(home)
        self._config_files, self._record = configuration_files, record
        self._pins = ExitStack()
        self._directory_fd = self._planned = None
        self._existing, self._owned = {}, {}
        self._pending = None

    @staticmethod
    def _entry_identity(info):
        return info.st_dev, info.st_ino, info.st_mode, info.st_uid

    def _layout(self, spool, directory):
        existing = {}
        for name in self._projections(spool):
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if (name not in qualification._DIRECTORY_PROJECTIONS or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()):
                return None
            existing[name] = self._entry_identity(info)
        return existing

    def compatible(self, spool):
        with maintenance_state_descriptor(open_owner_private_directory(self.home)) as directory:
            self._planned = self._layout(spool, directory)
        return self._planned is not None

    def _alias(self, spool, source):
        if source.is_relative_to(spool):
            return self._SPOOL / source.relative_to(spool)
        return self._RUNTIME / source.relative_to(spool.parent / 'managed-runtime')

    def _pin(self, name):
        return self._pins.enter_context(maintenance_state_descriptor(os.open(
            name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._directory_fd)))

    def _check_home(self):
        with maintenance_state_descriptor(open_owner_private_directory(self.home)) as directory:
            info = os.fstat(directory)
            require((info.st_dev, info.st_ino) == self.identity
                    and os.path.samestat(info, os.fstat(self._directory_fd)),
                    'The original pool login directory changed.')

    def _mount_evidence(self):
        owned = {name: list(self._entry_identity(os.fstat(fd))) for name, (fd, _) in self._owned.items()}
        preserved = {name: list(self._entry_identity(os.fstat(fd))) for name, fd in self._existing.items()}
        return {'owned': owned, 'preserved': preserved}

    def prepare(self, spool):
        self._directory_fd = self._pins.enter_context(maintenance_state_descriptor(open_owner_private_directory(self.home)))
        self._check_home()
        require(self._layout(spool, self._directory_fd) == self._planned,
                'The original pool login projection layout changed.')
        (spool.parent / 'managed-runtime').mkdir(mode=0o700)
        for name, source in self._projections(spool).items():
            if name in (*qualification._SESSION_STORES, *qualification._DIRECTORY_PROJECTIONS):
                source.mkdir(mode=0o700, exist_ok=True)
            if name in self._planned:
                fd = self._pin(name)
                require(self._entry_identity(os.fstat(fd)) == self._planned[name],
                        'An original pool login directory projection changed.')
                self._existing[name] = fd
            else:
                self._create_link(name, self._alias(spool, source))
        os.fsync(self._directory_fd)
        self._record('login-projections-prepared', self._mount_evidence())

    def _create_link(self, name, target):
        self._pending = name
        try:
            os.symlink(target, name, dir_fd=self._directory_fd)
        except OSError:
            self._pending = None
            raise
        self._owned[name] = (self._pin(name), target)
        self._pending = None
        self._check_link(name)

    def _check_entry(self, name, fd):
        current = os.stat(name, dir_fd=self._directory_fd, follow_symlinks=False)
        require(self._entry_identity(current) == self._entry_identity(os.fstat(fd)),
                'An original pool login projection entry changed.')

    def _check_link(self, name):
        fd, target = self._owned[name]
        self._check_entry(name, fd)
        require(stat.S_ISLNK(os.fstat(fd).st_mode)
                and os.readlink(name, dir_fd=self._directory_fd) == str(target),
                'An original pool login projection target changed.')

    def options(self, spool):
        runtime = spool.parent / 'managed-runtime'
        login = qualification.LOGIN_MOUNT
        options = ['--bind', str(self.home), str(login), '--bind', str(spool), str(self._SPOOL),
                   '--bind', str(runtime), str(runtime), '--bind', str(runtime), str(self._RUNTIME),
                   '--setenv', 'CODEX_SQLITE_HOME', str(runtime)]
        for name in self._existing:
            options += ['--bind', str(runtime / name), str(login / name)]
        for name in self._config_files:
            options += ['--ro-bind', str(spool / name), str(self._SPOOL / name)]
        return options

    def confirm(self, root, spool):
        self._check_home()
        _, auth = self._observe_home()
        view = root / qualification.LOGIN_MOUNT.relative_to('/')
        require(os.path.samestat(view.stat(), os.fstat(self._directory_fd))
                and not os.statvfs(view).f_flag & os.ST_RDONLY
                and qualification._file_identity((view / 'auth.json').lstat()) == auth,
                'The app server does not have the original private pool login bind.')
        for name, source in self._projections(spool).items():
            projected = view / name
            if name in self._existing:
                self._check_entry(name, self._existing[name])
            else:
                self._check_link(name)
                target = self._alias(spool, source)
                require(projected.readlink() == target, 'The original pool login projection was shadowed.')
                projected = root / target.relative_to('/')
            if source.exists():
                require(os.path.samestat(projected.lstat(), source.lstat()),
                        'The original pool login projection source changed.')
            else:
                require(not os.path.lexists(projected), 'The original pool login projection was shadowed.')
        for name in self._config_files:
            alias = root / self._SPOOL.relative_to('/') / name
            require(os.path.samestat(alias.stat(), (spool / name).stat())
                    and bool(os.statvfs(alias).f_flag & os.ST_RDONLY),
                    'The original pool login configuration alias is not read-only.')

    def retire(self):
        with self._pins:
            with measure_calibration_close_phase('lease_projection_cleanup_us'):
                require(self._pending is None, 'An original pool login projection was not retained.')
                if self._directory_fd is None:
                    return
                self._check_home()
                for name, fd in self._existing.items():
                    self._check_entry(name, fd)
                for name in self._owned:
                    self._check_link(name)
                evidence = self._mount_evidence()
                for name in self._owned:
                    self._check_link(name)
                    os.unlink(name, dir_fd=self._directory_fd)
                os.fsync(self._directory_fd)
            with measure_calibration_close_phase('lease_projection_receipt_us'):
                self._record('login-projections-retired', evidence)


class _PoolLifetime(n1.RetainedNamespace):
    """Use the original retained process, namespace gate and provider relay."""

    readonly = False

    def __init__(self, worker: PoolWorkerContainment | SimpleNamespace, role: str, command: Sequence[str], *,
                 startup_deadline: float | None = None, request_owner_epoch: str | None = None):
        super().__init__(worker, role=role)
        self._selected_command = tuple(command)
        self._startup_deadline = startup_deadline
        self.request_owner_epoch = request_owner_epoch
        self.gate_released = False
        self._withheld_release: WriterReleaseWithheld | None = None

    def _terminate_monitor(self):
        with measure_calibration_close_phase('monitor_exit_reap_us'):
            return super()._terminate_monitor()

    def _stop_namespace(self):
        with measure_calibration_close_phase('namespace_exit_us'):
            super()._stop_namespace()

    def _close_provider_network(self, primary=None):
        with measure_calibration_close_phase('broker_close_us'):
            super()._close_provider_network(primary)

    def _managed_mount(self):
        return self.factory._managed_login if self.role == 'appserver' else None

    def _provider_network_selected(self):
        return self.role == 'appserver'

    def _provider_network_mounts(self) -> list[str]:
        arguments = super()._provider_network_mounts()
        if self.request_owner_epoch is not None:
            require(self.role == 'appserver' and type(self.provider_network) is n1.provider_network.ProviderBroker,
                    'The verified request owner requires the original provider broker.')
            binding = {'workerId': self.factory.operation_id, 'wireEpoch': self.request_owner_epoch}
            arguments += ['--setenv', 'CODEX_MANAGED_REQUEST_OWNER', json.dumps(binding, separators=(',', ':'))]
        return arguments

    def require_launched_request_owner(self, process: n1.ProtocolPipeChild) -> n1.provider_network.ProviderBroker:
        """Verify the original process, stdio and broker after initialize."""
        require(self.role == 'appserver' and self.gate_released and self.process is process
                and self.factory._appserver is self and self.request_owner_epoch is not None
                and process.poll() is None, 'The verified request owner process is unavailable.')
        self.require_namespace_protocol_child(process, self._require_request_owner_image)
        broker = self.provider_network
        require(type(broker) is n1.provider_network.ProviderBroker
                and not any(hasattr(broker, name) for name in ('census', 'begin_seal', 'poll_seal')),
                'The verified request owner requires the original unbound provider broker.')
        return broker

    def _require_request_owner_image(self, path: Path) -> None:
        _, digest, identity = self.factory._executables[0]

        def mark(info: os.stat_result) -> tuple[int, int, int, int]:
            return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

        with path.open('rb') as image:
            before = os.fstat(image.fileno())
            require(mark(before) == identity and file_digest(image, 'sha256').hexdigest() == digest,
                    'The original request owner executable differs.')
            after = path.stat()
            require(mark(after) == identity and before.st_ctime_ns == after.st_ctime_ns,
                    'The original request owner executable changed during observation.')

    def _require_launch_command(self, command):
        self.factory.require_effect()
        require(tuple(command) == self._selected_command, 'The original contained command changed.')

    def _preflight_qualification_schema(self):
        if self.role == 'appserver':
            spec = self.factory.spec
            self.factory._schema_check.require_current(spec['executable'], spec['executable_sha256'])
            self.factory.require_effect()

    def _preflight_tool_launch(self, tool_call, deadline, tool_decision):
        if self.role == 'tool':
            self.factory.require_writer(tool_call, deadline)

    def _publish_pending_lifetime(self):
        # The worker retains the lifetime before spawning the original child.
        pass

    def _confirm_login_mount(self, root):
        super()._confirm_login_mount(root)
        worker = self.factory
        _confirm_view(root, worker.host.worker, readonly=self.role == 'appserver' or self.readonly)
        _confirm_view(root, worker.host.worker / '.git', readonly=True)
        if self.role == 'appserver':
            _confirm_view(root, worker.home, readonly=False)
            for name in worker.spec['configuration_files']:
                _confirm_view(root, worker.home / name, readonly=True)
        elif worker.home is not None:
            n1._not_exposed(root, worker.home)

    def _release_command(self, descriptor, observation, tool_call, deadline):
        self._managed_mount_started = self._managed_mount() is not None
        require(os.write(descriptor, b'1') == 1, 'The original namespace setup was not released.')
        self._confirm_mounts()
        self.factory.require_effect()
        appserver = self.role == 'appserver'
        require((self.provider_network is not None) is appserver, 'The original provider relay selection differs.')
        facts = {
            **observation, 'filesystem_ready': True, 'worktree_readonly': appserver or self.readonly,
            'network': 'registered-provider-tunnel' if appserver else 'isolated',
            'managed_login_projection': appserver,
            'peer_worktrees_hidden': len(self.factory._peer_worktrees),
        }
        if appserver:
            facts['owner_identity_sha256'] = self.factory._owner_identity(observation, self._namespace_birth)
        self.factory.record('findings-command-contained' if self.readonly else self.role + '-contained', facts)
        if appserver:
            self.factory.require_effect()
            self._open_gate()
        elif self.readonly:
            self._release_readonly_gate(self._open_gate)
            require(self.gate_released, 'The approved read-only gate was not released.')
        else:
            self._release_writer_gate(tool_call, deadline)

    def _open_gate(self):
        require(not self.gate_released, 'The original command gate was already released.')
        require(self._startup_deadline is None or monotonic() < self._startup_deadline,
                'The original command gate deadline expired.')
        descriptor = self.process.stdin.fileno()
        os.set_blocking(descriptor, False)
        require(os.write(descriptor, b'1') == 1, 'The original command gate was not released.')
        self.gate_released = True

    def _release_writer_gate(self, call, deadline):
        owner = get_ident()
        pending = True
        attempted = False

        def release():
            nonlocal attempted
            require(pending and owner == get_ident(), 'The original callback no longer owns its writer gate.')
            attempted = True
            self.factory.require_writer(call, deadline)
            self._open_gate()

        try:
            call.authorize(release)
        except WriterReleaseWithheld as failure:
            if (not attempted and type(failure) is WriterReleaseWithheld and self.role == 'tool'
                    and not self.gate_released and failure.containment is self.factory
                    and failure.authorization is call.authorize and failure.release is release
                    and self.factory._writer is self and self.factory._call is call):
                self._withheld_release = failure
            raise
        finally:
            pending = False
        require(self.gate_released, 'The original registered callback did not release its writer.')

    def awaiting_writer_release(self) -> bool:
        return (self.role == 'tool' and self.namespace_handle is not None and self.receipt is not None
                and not self.gate_released and not self.contained and self.process is not None
                and self.process.poll() is None)

    def _confirmed_withheld_retirement(self, failure: WriterReleaseWithheld) -> bool:
        if self._withheld_release is not failure or self.receipt is None or self.gate_released:
            return False
        observations, pending, failed, termination_error, contained, recorded, _ = self.observation_snapshot()
        return bool(observations and not pending and not failed and not termination_error and contained and recorded)


class _WriterCall:
    def __init__(self, call_id, authorize):
        self.call_id = call_id
        self.authorize = authorize


class _FindingsLifetime(_PoolLifetime):
    """Prepare the credential-free command mount and replace the input gate with EOF."""

    readonly = True
    _settle_observed_exit = True

    def __init__(self, worker: PoolWorkerContainment | SimpleNamespace, role: str, command: Sequence[str], *,
                 startup_deadline: float, require_current: Callable[[], None],
                 release_gate: Callable[[Callable[[], None]], None]):
        super().__init__(worker, role, command, startup_deadline=startup_deadline)
        self._check, self._release_readonly_gate = require_current, release_gate
        self.cleanup_complete = False

    def _preflight_tool_launch(self, tool_call: object, deadline: object, tool_decision: object) -> None:
        self.require_current_findings()

    def require_current_findings(self) -> None:
        if monotonic() >= self._startup_deadline:
            raise findings.FindingsCommandRefused('Read-only command deadline exceeded.')
        self._check()

    def _confirm_mounts(self) -> None:
        super()._confirm_mounts()
        rows = (Path('/proc') / str(self._namespace_pid) / 'mountinfo').read_text().splitlines()
        require(bool(rows) and all('ro' in row.split()[5].split(',') for row in rows),
                'The original findings command mounts differ.')

    def _command(self, command: list[str], home: Path, block: int, info: int) -> list[str]:
        spec = self.factory.spec
        return findings.readonly_launch_args(spec['launcher'], spec['validator'], str(self.factory.host.worker),
                                             n1._RUNTIME, block, info)

    def _bootstrap_command(self, command: list[str]) -> list[str]:
        return findings.bootstrap_command(self.factory.spec['validator'], command, scripted=self._scripted)

    def execute(self, command: findings.FindingsCommand, call_id: str) -> findings.FindingsCommandResult:
        self._scripted = command.scripted
        deadline = self._startup_deadline
        try:
            try:
                process = self.launch(list(command.argv), self.factory.home, deadline=deadline)
                code, output = findings.read_command_output(process, deadline, self.require_current_findings)
            finally:
                _settle_lifetime(self)
                self.cleanup_complete = self.contained and self.termination_recorded
        except findings.FindingsOutputLimitRefused:
            # A capture overrun can settle only a literal command with a released gate and confirmed teardown.
            if not command.scripted and self.gate_released and self.cleanup_complete:
                raise findings.FindingsSettledOutputLimitRefused() from None
            raise
        return findings.screened_result(call_id, command, code, output)


def run_host_tool(*, worktree: Path, tool: findings.PinnedTool, spec: Mapping[str, str], operation_id: str,
                  deadline: float, protected_roots: tuple[Path, ...], require_current: Callable[[], None],
                  release_gate: Callable[[str, Callable[[], None]], None],
                  record: Callable[[str, dict[str, object]], None]) -> dict[str, object]:
    """Run a settled tool under the original controller's host-only authority."""
    require(type(tool) is findings.PinnedTool and tool.result == 'host', 'The approved host tool is required.')
    for phase in ('check', 'run'):
        require_current()
        factory = SimpleNamespace(spec=spec, host=SimpleNamespace(worker=worktree), home=None,
                                  server=None, operation_id=f'{operation_id}-{phase}', _peer_worktrees=(),
                                  require_effect=require_current, _protected_roots=lambda: protected_roots,
                                  record=lambda stage, details: record(stage, {**details, 'phase': phase}))
        command = tool.command(tool.arguments(phase), spec['validator'])
        lifetime = _FindingsLifetime(factory, 'tool', command.argv,
                                     startup_deadline=min(deadline, monotonic() + findings.COMMAND_SECONDS),
                                     require_current=require_current, release_gate=lambda gate: release_gate(phase, gate))
        tool.observe(lifetime.execute(command, f'host-{phase}'))
    return tool.receipt()


class PoolWorkerContainment:
    """One original worker. A protected parent supplies the effect and callback checks."""

    def __init__(self, *, worker_id, worktree, spool, login_slot, executable, executable_sha256,
                 launcher, launcher_sha256, validator, validator_sha256, protected_roots,
                 write_path, expected_utf8, require_effect, peer_worktrees=(), model_catalog=None,
                 patch_preimage_sha256: str | None = None, whole_file: bool = False,
                 findings_command_cap: int | None = None, new_output: bool = False, tool_build: bool = False,
                 pinned_tool: findings.PinnedTool | None = None, source_range: PatchSourceRange | None = None,
                 sections: tuple[Section, ...] = ()):
        require(type(worker_id) is str and _ID.fullmatch(worker_id) is not None,
                'The original protected worker and effect check are required.')
        login_home, login_homes, self._selection, self._schema_check = _require_original_worker(
            require_effect, worker_id, worktree, spool, login_slot)
        _route_available()
        require(isinstance(login_home, Path), 'The original configured worker login is required.')
        self._authorize_effect = require_effect
        self.operation_id = worker_id
        self.host = SimpleNamespace(worker=canonical_host_path(worktree))
        self.home = n1._private(spool)
        self._custody = n1._private(self.home.parent)
        self._peer_worktrees = tuple(canonical_host_path(path) for path in peer_worktrees)
        self._protected = (*tuple(canonical_host_path(path) for path in protected_roots), *self._peer_worktrees)
        self.host_records = configured_store()
        self._slot = login_slot
        self._worker_login = self._select_worker_login(login_home, login_homes)
        self._login_homes = login_homes
        self._login_home, self._lease_home, *extra_login_roots = self._worker_login.protected_roots()
        self._protected += tuple(extra_login_roots)
        self._login_identity = _directory_identity(self._login_home)
        self._paths = (self.host.worker, self.host.worker / '.git', self.home, self._custody)
        self._identities = tuple(_directory_identity(path) for path in self._paths)
        self._paths_disjoint()
        self._executables = self._pin_executables(((executable, executable_sha256),
                                                    (launcher, launcher_sha256), (validator, validator_sha256)))
        self._catalog = self._select_catalog(model_catalog)
        self.findings_command_cap = findings_command_cap
        self.pinned_tool = pinned_tool
        require(pinned_tool is None or (findings_command_cap is not None and pinned_tool.result == 'findings'),
                'The pinned tool requires an approved findings assignment.')
        if findings_command_cap is not None:
            require(type(findings_command_cap) is int and 1 <= findings_command_cap <= MAX_COMMAND_COUNT
                    and write_path is expected_utf8 is patch_preimage_sha256 is None and not any((whole_file, new_output, sections))
                    and self._catalog is not None, 'Findings require their bounded read-only configuration and catalog.')
        self._configure_spec(section_edit=bool(sections))
        self._output_path = write_path
        self._patch_preimage_sha256 = patch_preimage_sha256
        self._whole_file = whole_file
        self._source_range = source_range
        self._sections = sections
        self._section_names = tuple(section.name for section in sections)
        self._patch_file_limit = MAX_SECTION_FILE_BYTES if sections else MAX_WORKER_PATCH_BYTES
        self._new_output, self._tool_build = new_output, tool_build
        self._new_parent = self._new_request = None
        self._output = None if findings_command_cap is not None else self._select_output(expected_utf8)
        self._workspace_capture_guard = Lock()
        self._patch_staging_retired = True
        self.server = self._managed_login = self._managed_lease = self._managed_lifetime = None
        self._appserver = self._writer = self._call = self._findings_lifetime = None
        self._closed = self._failed = False
        self._lock, self._record_lock = RLock(), Lock()
        self._records = []
        self._receipt_root = self._custody / 'containment-receipts'
        self._receipt_identity = None
        self._configured = False

    def _select_output(self, expected_utf8: str | None) -> bytes | None:
        require(self._source_range is None or (self._patch_preimage_sha256 is not None and not self._whole_file),
                'An excerpt requires the original unified-diff writer.')
        require(not self._sections or (self._patch_preimage_sha256 is not None and not self._whole_file
                                      and self._source_range is None and not self._new_output),
                'Named sections require the original section writer.')
        if self._new_output:
            require(self._whole_file and self._patch_preimage_sha256 is expected_utf8 is None
                    and pool_patch_path(self._output_path), 'A new whole file requires one exact absent path.')
            return None
        if self._patch_preimage_sha256 is None:
            return _writer_bytes(self._output_path, expected_utf8)
        require(expected_utf8 is None
                and type(self._patch_preimage_sha256) is str
                and _SHA256.fullmatch(self._patch_preimage_sha256) is not None
                and pool_patch_path(self._output_path),
                'The checked patch requires the original path and preimage digest.')
        return None

    @property
    def production_live(self):
        return self._worker_login is not None

    @staticmethod
    def _select_worker_login(home, homes: tuple[Path, ...]):
        state = canonical_host_path(qualification.worker_login_state())
        return qualification.pool_worker_login_mount(canonical_host_path(home), state, homes)

    def _pin_executables(self, selections):
        pins = tuple(n1._file(path) for path, _ in selections)
        protected = (self.host.worker, self._custody, *self._protected_roots())
        for pin, (_, digest) in zip(pins, selections):
            self._require_private_executable(pin[0], protected)
            require(digest == pin[1], 'An original executable differs from its protected selection.')
        return pins

    @staticmethod
    def _require_private_executable(executable, roots):
        for root in set(roots):
            n1._disjoint((Path(executable), root))

    def _select_catalog(self, selection) -> bytes | None:
        if selection is None:
            return None
        require(type(selection) is tuple and len(selection) == 2, 'The optional model catalog needs bytes and a pin.')
        raw, digest = selection
        config.require_trimmed_model_catalog(raw, digest, model=self._selection[0])
        return raw

    def _configure_spec(self, *, section_edit: bool) -> None:
        keys = ('executable', 'launcher', 'validator')
        spec = {key: pin[0] for key, pin in zip(keys, self._executables)}
        spec.update({key + '_sha256': pin[1] for key, pin in zip(keys, self._executables)})
        self._files = config.configuration_files(self.host.worker, self.home, self._selection, catalog=self._catalog,
                                                 section_edit=section_edit)
        config.require_named_deny_policy(self.host.worker, self._files['config.toml'], section_edit=section_edit)
        self.spec = MappingProxyType(dict(spec, configuration_files=tuple(self._files)))

    def _paths_disjoint(self):
        broad = (self.host.worker, self._custody)
        n1._disjoint(broad)
        for root in self._protected_roots():
            n1._disjoint((*broad, root))
            self._reject_aliased_root(root)
        n1.require_private_roots((*broad, *self._protected_roots()))
        self._require_private_login_roots(broad)

    def _require_private_login_roots(self, worker_roots):
        peers = (*worker_roots, *self._protected, self.host_records.state_root)
        for home, others in ((self._login_home, (*peers, self._lease_home)), (self._lease_home, peers)):
            require(not any(qualification._login_overlap(home, root) for root in others),
                    'The worker login and its interlock must be separate from other protected roots.')

    def _reject_aliased_root(self, root):
        try:
            info = root.stat(follow_symlinks=False)
        except FileNotFoundError:
            return
        identity = (info.st_dev, info.st_ino)
        require(all(identity != pinned[:2] for pinned in self._identities),
                'The worker or spool aliases a protected filesystem object.')

    def _protected_roots(self):
        return (*self._protected, self._lease_home, self._login_home, self.host_records.state_root)

    def require_effect(self):
        _route_available()
        require(not self._closed and not self._failed, 'The original worker is no longer open.')
        original = _require_original_worker(self._authorize_effect, self.operation_id, self.host.worker, self.home, self._slot, self)
        require(original[:2] == (self._login_home, self._login_homes), 'The original configured worker login changed.')
        require(original[2] == self._selection, 'The original worker model, effort or service tier changed.')
        require(original[3] is self._schema_check, 'The original executable schema check changed.')
        require((self.host.worker, self.home) == (self._paths[0], self._paths[2])
                and tuple(_directory_identity(path) for path in self._paths) == self._identities,
                'An original contained directory changed.')
        self._worker_login._require_original_home()
        self._paths_disjoint()
        require(tuple(n1._file(pin[0]) for pin in self._executables) == self._executables,
                'An original contained executable changed.')
        if self._configured:
            self._require_configuration()

    def _require_configuration(self):
        for name, expected in self._files.items():
            require(native._immutable_read(self.home, name, len(expected) + 1) == expected,
                    'The original contained configuration changed.')

    def _prepare_home(self):
        n1._cold_spool(self.home, False)
        self._receipt_root.mkdir(mode=0o700)
        self._receipt_identity = _directory_identity(self._receipt_root)
        native._sync(self._custody)
        self._managed_lease = self._worker_login.claim()
        (self.home / 'rules').mkdir(mode=0o700)
        for name, value in self._files.items():
            path = self.home / name
            native._write_new(path, value, 0o400)
            native._sync(path.parent)
        self._prepare_login_projection()
        self._configured = True

    def _prepare_login_projection(self):
        direct = _PoolLoginMount(self._login_home, self.spec['configuration_files'], self.record)
        if direct.compatible(self.home):
            self._managed_login = direct
        else:
            self._managed_login = self._worker_login
        require(self._managed_login.identity == self._login_identity[:2], 'The original pool login directory changed.')
        self._managed_login.prepare(self.home)

    def _take_provider_access_token(self):
        return None

    def launch_appserver(self):
        """Return the private stdio pipes of the original contained app server."""
        with self._lock:
            self.require_effect()
            require(self._appserver is None, 'The original pool app server cannot be started twice.')
            try:
                self._prepare_home()
                command = [self.spec['executable'], 'app-server', '--stdio']
                self._appserver = _PoolLifetime(self, 'appserver', command,
                                                request_owner_epoch=self._request_owner_epoch())
                return self._appserver.launch(command, self.home)
            except BaseException as error:
                self._failed = True
                self._close_preserving(error)
                raise

    def _request_owner_epoch(self) -> str | None:
        pins = _REQUEST_OWNER_PINS.get()
        if pins is None:
            return None
        with _REQUEST_OWNER_LOCK:
            if self.operation_id not in pins:
                return None
            worker = self._authorize_effect.__self__
            if worker.parent.calibration_only or worker.parent._ordinary.single_worker or worker.findings_mode:
                return None
            require(pins[self.operation_id] == self._executables[0][:2],
                    'The verified request owner differs from the signed executable.')
            pins[self.operation_id] = None
        return secrets.token_hex(32)

    def thread_start_selectors(self):
        return config.thread_start_selectors(self.host.worker, self._selection,
                                             patch_mode=self._patch_preimage_sha256 is not None or self._new_output, whole_file=self._whole_file,
                                             findings_mode=self.findings_command_cap is not None, section_names=self._section_names)

    def require_thread_start(self, params):
        require(type(params) is dict and n1._snapshot(self.thread_start_selectors()) == n1._snapshot(params),
                'The original contained thread selectors differ.')

    def require_thread_readback(self, response):
        self.require_effect()
        config.require_thread_readback(self.host.worker, response, self._selection)
        self.record('named-profile-config', {'id': config.PROFILE, 'managed_login_access': 'deny'})

    def require_turn_selectors(self, params, *, thread_id) -> None:
        config.require_turn_selectors(params, thread_id=thread_id, selection=self._selection)

    def _owner_identity(self, observation, birth):
        return n1.canonical_sha256({'worker_id': self.operation_id, 'worktree': str(self.host.worker),
            'worktree_identity': self._identities[0], 'spool_identity': self._identities[2],
            'executable_sha256': self.spec['executable_sha256'], 'namespace_birth': birth, **observation})

    @property
    def owner_identity_sha256(self):
        """Original retained app-server identity for the startup and tool joins."""
        with self._record_lock:
            started = next((row['observation'] for row in self._records if row['stage'] == 'appserver-contained'), None)
            require(started is not None and self._appserver.gate_released, 'Original app-server identity is unavailable.')
            return started['owner_identity_sha256']

    def rollout_path(self, path, *, thread_id):
        """Map the app server's private login path to the original host spool."""
        return qualification.ManagedLoginMount._project_rollout(self.home, path, thread_id)

    def require_writer(self, call, deadline):
        self.require_effect()
        self._remaining(deadline)
        require(self.findings_command_cap is None and self._call is call and self._appserver.gate_released
                and self._appserver.process.poll() is None,
                'The original writer callback or app-server lifetime changed.')

    def run_findings_command(self, pending: PoolWriterRequest) -> findings.FindingsCommandResult:
        """Run one admitted literal command and settle its namespace before reporting."""
        with self._lock:
            self.require_effect()
            require(self.findings_command_cap is not None and self._findings_lifetime is None
                    and self._writer is None, 'The original findings command is unavailable.')
            worker = self._authorize_effect.__self__
            wire = worker.wire
            require(wire is not None and wire.factory is worker, 'The original findings wire is unavailable.')
            wire.claim_findings_launch(pending)
            params = pending.params
            command = self.findings_command(params['arguments'])
            call_id = findings.canonical_call_id(params['callId'])
            deadline = min(worker.limits.deadline, monotonic() + findings.COMMAND_SECONDS)

            def release(gate: Callable[[], None]) -> None:
                def authorized() -> None:
                    if 'paired_approval' in worker.parent._ordinary._scope:
                        claim, = worker.parent.receipt['claims']
                        issue = worker.parent.read_bead(claim['bead_id'])
                        require(canonical_admission_sha256(dict(issue)) == claim['post_show_sha256'],
                                'The original paired run Bead changed before command release.')
                    wire.release_findings_gate(pending, deadline, gate)

                if self.pinned_tool is None:
                    authorized()
                else:
                    self.pinned_tool.release(authorized)

            lifetime = _FindingsLifetime(self, 'tool', command.argv, startup_deadline=deadline,
                                         require_current=lambda: wire.require_current_findings(pending),
                                         release_gate=release)
            self._findings_lifetime = lifetime
            try:
                result = lifetime.execute(command, call_id)
            finally:
                if lifetime.cleanup_complete:
                    self._findings_lifetime = None
            if self.pinned_tool is not None:
                self.pinned_tool.observe(result)
            return result

    def findings_command(self, arguments: object) -> findings.FindingsCommand:
        if self.pinned_tool is None:
            return findings.command_arguments(arguments, self.host.worker)
        return self.pinned_tool.command(arguments, self.spec['validator'])

    def _settle_findings_command(self) -> None:
        lifetime = self._findings_lifetime
        self._settle(lifetime)
        require(lifetime is None or (lifetime.contained and lifetime.termination_recorded),
                'The original findings command cleanup is unresolved.')
        self._findings_lifetime = None

    @staticmethod
    def _remaining(deadline):
        remaining = deadline - monotonic()
        require(remaining > 0, 'The original writer callback deadline expired.')
        return min(remaining, 30)

    def run_writer(self, call_id, *, authorize, deadline):
        """Perform the sole checked write after the parent authorizes the one-shot gate."""
        with self._lock:
            self.require_effect()
            _require_original_writer(self._authorize_effect, authorize, call_id, deadline)
            require(type(call_id) is str and _ID.fullmatch(call_id) is not None
                    and self._call is None and self._appserver is not None
                    and type(deadline) in (int, float), 'The original one-shot writer callback is required.')
            appserver = self._appserver
            self._call = _WriterCall(call_id, authorize)
            try:
                if self._new_output:
                    return self._run_fresh_writer(authorize.pending, deadline)
                if self._patch_preimage_sha256 is None:
                    return self._run_writer(deadline)
                self._remaining(deadline)
                pending = authorize.pending
                return self._run_writer(deadline, self._prepare_patch(
                    pending.params['arguments'], pending.request_sha256, deadline))
            except BaseException as error:
                if type(error) is WriterReleaseWithheld:
                    retired = self._retire_unreleased_writer(error, appserver, deadline)
                    if retired is not None:
                        return retired
                self._failed = True
                if isinstance(error, PoolPatchRefused):
                    self._close_preserving(error, lambda failure=error: authorize.retain_patch_refusal(failure), 'Patch refusal observation')
                self._close_preserving(error)
                raise

    def _retire_unreleased_writer(self, error: WriterReleaseWithheld, appserver: _PoolLifetime,
                                  deadline: float) -> WriterRetiredBeforeRelease | None:
        writer, call = self._writer, self._call
        if type(writer) is not _PoolLifetime or call is None:
            return None
        retired = None

        def dispose_writer() -> None:
            nonlocal retired
            if writer.factory is not self or not writer._confirmed_withheld_retirement(error):
                return
            self._settle(writer)
            if (writer is self._writer and call is self._call and error.authorization is call.authorize
                    and self._original_appserver_available(appserver, deadline)):
                writer._withheld_release = None
                retired = WriterRetiredBeforeRelease(self, writer, call.authorize, call.authorize.pending)

        self._close_preserving(error, dispose_writer, 'Unreleased writer cleanup')
        return retired

    def _original_appserver_available(self, appserver: _PoolLifetime, deadline: float) -> bool:
        return (appserver is self._appserver and not self._closed and not self._failed
                and appserver.gate_released and not appserver._ending and appserver.process is not None
                and appserver.process.poll() is None and monotonic() < deadline)

    def _run_fresh_writer(self, pending: PoolWriterRequest, deadline: float) -> bytes:
        content = pending.params['arguments']['content']
        try:
            self._output = encode_worker_replacement(content)
            require(0 < len(self._output) <= findings.MAX_TOOL_BYTES, 'The new file must contain bounded UTF-8 text.')
            screened = screen_outbound(self._output, surface='registered pool replacement',
                                       fresh_python_tool=self._tool_build and self._output_path.endswith('.py'))
        except WorkerPatchError:
            raise PoolPatchRefused('new whole-file output failed validation') from None
        except OutboundRefused:
            raise PoolPatchRefused('whole-file output failed screening') from None
        if screened.findings:
            raise PoolPatchRefused('whole-file output failed screening')
        self._new_request = pending.request_sha256
        guard = self._workspace_capture_guard
        require(guard.acquire(timeout=self._remaining(deadline)), 'The new writer workspace capture did not settle.')
        try:
            with _patch_parent(self.host.worker, self._output_path,
                               worktree_identity=self._identities[0]) as (directory, name):
                require(_stat_patch_staging(directory, name) is None, 'The signed new-file path is already present.')
                info = os.fstat(directory)
                self._new_parent = (info.st_dev, info.st_ino, info.st_mode, info.st_uid)
                return self._run_writer(deadline)
        finally:
            guard.release()

    def _prepare_patch(self, arguments: object, request_sha256: object, deadline: float) -> _PreparedPatch:
        field = 'sections' if self._sections else 'content' if self._whole_file else 'diff'
        require(type(arguments) is dict and arguments.keys() == {field}
                and type(request_sha256) is str and _SHA256.fullmatch(request_sha256) is not None,
                'The checked patch requires the original bounded callback.')
        source_cap = MAX_POOL_PATCH_SOURCE_BYTES if self._whole_file else self._patch_file_limit
        before, info = _read_patch_target(self.host.worker, self._output_path, deadline=deadline, maximum_bytes=source_cap)
        preimage_sha256 = sha256(before).hexdigest()
        require(preimage_sha256 == self._patch_preimage_sha256, 'The checked patch preimage changed.')
        if self._sections:
            content, diff = self._prepare_section_patch(before, arguments)
        else:
            content, diff = self._prepare_legacy_patch(before, arguments[field])
        return _PreparedPatch(content, preimage_sha256, request_sha256, sha256(diff.encode('utf-8')).hexdigest(),
                              _patch_mark(info), stat.S_IMODE(info.st_mode))

    def _prepare_section_patch(self, before: bytes, arguments: dict) -> tuple[bytes, str]:
        try:
            replacements = encode_section_replacements(arguments, self._section_names)
            for replacement in replacements.values():
                require_clean(replacement, surface='registered pool replacement')
            content, diff = splice_sections(self._output_path, before, self._sections, replacements)
            require_clean(diff, surface='registered pool host diff')
        except OutboundRefused:
            raise PoolPatchRefused('section output failed screening') from None
        except WorkerPatchError as failure:
            raise PoolPatchRefused(str(failure)) from failure
        return content, diff

    def _prepare_legacy_patch(self, before: bytes, replacement: str) -> tuple[bytes, str]:
        diff = replacement
        try:
            if self._whole_file:
                diff = build_host_worker_diff(self._output_path, before, diff)
                require_clean(replacement, surface='registered pool replacement')
                require_clean(diff, surface='registered pool host diff')
            content = apply_pool_patch(diff, self._output_path, before, host_generated=self._whole_file,
                                       source_range=self._source_range)
        except OutboundRefused:
            raise PoolPatchRefused('whole-file output failed screening') from None
        except WorkerPatchError as failure:
            raise PoolPatchRefused(str(failure)) from failure
        require(not self._whole_file or content.decode('utf-8') == replacement,
                'The checked diff differs from the complete replacement.')
        return content, diff

    def _writer_command(self, patch: _PreparedPatch | None, stage_name: str | None) -> tuple[list[str], str]:
        command = [self.spec['validator'], '-I', '-S', '-c']
        if patch is None:
            if self._new_output:
                command += [_WRITER, self._output_path, '-', json.dumps(self._new_parent)]
                return command, b64encode(self._output).decode('ascii')
            command += [_WRITER, self._output_path, b64encode(self._output).decode('ascii')]
            return command, ''
        program = _SECTION_PATCH_WRITER if self._sections else _PATCH_WRITER
        command += [program, self._output_path, patch.preimage_sha256,
                    sha256(patch.content).hexdigest(), json.dumps(patch.target_mark, separators=(',', ':')), stage_name]
        # Only the host supplies these checked bytes after the one-byte gate.
        return command, b64encode(patch.content).decode('ascii')

    def _run_writer(self, deadline, patch: _PreparedPatch | None = None):
        stage_name = None if patch is None else '.cwo-patch-' + secrets.token_hex(16)
        command, stdin = self._writer_command(patch, stage_name)
        self._writer = _PoolLifetime(self, 'tool', command)
        process = self._writer.launch(command, self.home, tool_call=self._call, deadline=deadline)
        if stage_name is None:
            stdout = self._communicate_writer(process, stdin, deadline)
            self._settle(self._writer)
        else:
            stdout = self._run_staged_patch(process, stdin, stage_name, patch.target_mark, deadline)
        self.record('writer-output', self._verify_writer_output(patch, deadline))
        return stdout.encode()

    def _communicate_writer(self, process: n1._PipeChild, stdin: str, deadline: float) -> str:
        stdout, stderr = process.communicate(stdin, self._remaining(deadline))
        require(process.poll() == 0 and stdout == _WRITTEN and stderr == '',
                'The fixed writer did not report successful completion.')
        return stdout

    def _run_staged_patch(self, process: n1._PipeChild, stdin: str, name: str,
                          target_mark: tuple[int, ...], deadline: float) -> str:
        # The authorized child waits for input while the parent acquires the
        # worktree guard. Each scan still captures the complete admitted tree.
        self.require_effect()
        guard = self._workspace_capture_guard
        with ExitStack() as capture:
            require(guard.acquire(timeout=self._remaining(deadline)), 'The checked patch workspace capture did not settle.')
            capture.callback(guard.release)
            with _patch_parent(self.host.worker, self._output_path,
                               worktree_identity=self._identities[0]) as (directory, target):
                current = os.stat(target, dir_fd=directory, follow_symlinks=False)
                require(_patch_mark(current) == target_mark, 'The checked patch target changed before staging.')
                self._remaining(deadline)
                flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                descriptor = os.open(name, flags, 0o600, dir_fd=directory)
                self._patch_staging_retired = False
                try:
                    return self._communicate_staged_patch(process, stdin, deadline, directory, name, descriptor, capture)
                finally:
                    os.close(descriptor)

    def _communicate_staged_patch(self, process: n1._PipeChild, stdin: str, deadline: float,
                                  directory: int, name: str, descriptor: int, capture: ExitStack) -> str:
        def retire(_kind: type[BaseException] | None, primary: BaseException | None,
                   _traceback: TracebackType | None) -> None:
            self._close_preserving(primary, lambda: self._retire_patch_staging(directory, name, descriptor),
                                   'Contained patch staging cleanup')

        with ExitStack() as staging:
            staging.push(retire)
            info = os.fstat(descriptor)
            stdout = self._communicate_writer(process, f'{info.st_dev} {info.st_ino}\n' + stdin, deadline)
            # Compare can resume during retirement once replacement removed the staging name.
            require(_stat_patch_staging(directory, name) is None, 'The checked patch writer left its staging entry.')
            capture.close()
            return stdout

    def _retire_patch_staging(self, directory: int, name: str, descriptor: int) -> None:
        try:
            self._settle(self._writer)
        finally:
            if self._writer.termination_recorded:
                _remove_patch_staging(directory, name, descriptor)
                self._patch_staging_retired = True
        require(self._patch_staging_retired, 'The original patch writer retirement is unresolved.')

    def _verify_writer_output(self, patch: _PreparedPatch | None, deadline: float) -> dict[str, str]:
        target = self.host.worker
        path = self._output_path
        observation = {'call_id': self._call.call_id, 'path': path}
        if self._new_output:
            content = read_pool_patch_file(target, path, deadline=deadline)
            require(content == self._output, 'The original worktree does not contain the checked new file.')
            observation['request_sha256'] = self._new_request
        elif patch is None:
            content = self._output
            require(native._read(target, path, _MAX_WRITE_BYTES) == content,
                    'The original worktree does not contain the fixed writer output.')
        else:
            content, info = _read_patch_target(target, path, deadline=deadline, maximum_bytes=self._patch_file_limit)
            require(content == patch.content and stat.S_IMODE(info.st_mode) == patch.mode,
                    'The original worktree does not contain the checked patch output.')
            observation.update(patch_preimage_sha256=patch.preimage_sha256, request_sha256=patch.request_sha256,
                               diff_sha256=patch.diff_sha256)
        return {**observation, 'content_sha256': sha256(content).hexdigest()}

    def record(self, stage, observation):
        phase = 'termination_receipt_us' if stage == 'appserver-terminated' else None
        with self._record_lock, measure_calibration_close_phase(phase):
            require(_directory_identity(self._receipt_root) == self._receipt_identity,
                    'The original containment receipt directory changed.')
            index = len(self._records)
            require(index < 256, 'The contained worker receipt bound was exceeded.')
            row = {'stage': stage, 'observation': deepcopy(observation)}
            native._write_new(self._receipt_root / f'{index:04d}.json', n1._snapshot(row), 0o400)
            native._sync(self._receipt_root)
            self._records.append(row)

    _settle = staticmethod(_settle_lifetime)

    def _release_login(self):
        if self._managed_lease is None:
            return
        lifetime = self._managed_lifetime
        require(lifetime is None or not lifetime._managed_mount_started or lifetime.termination_recorded,
                'The original managed-login namespace cleanup is unresolved.')
        with measure_calibration_close_phase('lease_release_us'):
            with measure_calibration_close_phase('lease_home_check_us'):
                self._worker_login._require_original_home()
            if self._managed_login is not None:
                phase = 'lease_projection_cleanup_us' if self._managed_login is self._worker_login else None
                with measure_calibration_close_phase(phase):
                    self._managed_login.retire()
            with measure_calibration_close_phase('lease_interlock_release_us'):
                self._worker_login.release(self._managed_lease)
            self._managed_lease = None
            with measure_calibration_close_phase('lease_release_receipt_us'):
                self.record('login-released', {'slot': self._slot})

    def _close_preserving(self, primary: BaseException | None, cleanup: Callable[[], object] | None = None,
                          label: str = 'Contained worker cleanup') -> None:
        cleanup = self.close if cleanup is None else cleanup
        if primary is None:
            cleanup()
            return
        try:
            cleanup()
        except BaseException as error:
            primary.add_note(label + ': ' + type(error).__name__)

    def revoke_provider_network(self) -> None:
        """Cut the original app server's network without waiting for cleanup."""
        lifetime = self._appserver
        if lifetime is not None and lifetime.provider_network is not None:
            lifetime.provider_network.revoke()

    def close(self):
        """Settle every original lifetime before reporting or releasing login custody."""
        with self._lock:
            if self._closed:
                return self.receipt()
            self._closed = True
            failures = []
            for cleanup in (self._settle_findings_command, lambda: self._settle(self._writer), lambda: self._settle(self._appserver),
                            self._release_login):
                try:
                    cleanup()
                except BaseException as error:
                    failures.append(error)
            if failures:
                self._failed = True
                primary, *rest = failures
                for error in rest:
                    primary.add_note('Contained worker cleanup: ' + type(error).__name__)
                raise primary
            return self.receipt()

    def receipt(self):
        """Return current original mount, callback and cleanup observations."""
        with self._record_lock:
            return {'worker_id': self.operation_id, 'worktree': str(self.host.worker), 'spool': str(self.home),
                    'worktree_identity': list(self._identities[0]), 'spool_identity': list(self._identities[2]),
                    'login_slot': self._slot, 'config_sha256': sha256(self._files['config.toml']).hexdigest(),
                    'model_catalog_sha256': None if self._catalog is None else sha256(self._catalog).hexdigest(),
                    'closed': self._closed, 'failed': self._failed,
                    'cleanup_confirmed': self._cleanup_confirmed(), 'observations': deepcopy(self._records)}

    def _cleanup_confirmed(self):
        observed = {row['stage'] for row in self._records}
        required = {'appserver-terminated', 'login-released'}
        if self._writer is not None:
            required.add('tool-terminated')
        return self._closed and self._patch_staging_retired and self._findings_lifetime is None and required <= observed
