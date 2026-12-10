"""Retained process, namespace observation, and protocol gate shared by registered hosts."""
from __future__ import annotations

from collections.abc import Callable
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import select
import signal
import stat
import threading
from time import monotonic

from cwo_core import invocation_ledger, offline_admission_receipt, offline_validation_snapshot
from cwo_core import ownership_producer as owned
from cwo_core.native_pool_contracts import canonical_sha256 as canonical_sha256
from cwo_core.process_identity import ProcAdapter, parse_proc_stat
from . import registered_containment_observations as observations
from . import registered_n1_qualification as qualification
from . import registered_provider_network as provider_network
from .registered_host_roots import canonical_host_path, host_path_within, require_private_roots as require_private_roots
from .transport.errors import OfflineHostError
from .transport.protocol_pipes import ProtocolPipeBackend as _PipeBackend, ProtocolPipeChild as ProtocolPipeChild
from .transport.protocol_pipes import protocol_argument_file as _argument_file

CleanupObservation = observations.CleanupObservation
TerminationObservationError = observations.TerminationObservationError
_PipeChild = ProtocolPipeChild
_launcher_argv, _namespace_info = observations.launcher_argv, observations.namespace_info


_RUNTIME = ("/usr", "/lib", "/lib64")


_READY = 'cwo-boundary-ready\n'


_BOOTSTRAP = ("import os,select,sys; os.write(1,b'cwo-boundary-ready\\n'); "
              "ready=select.select([0],[],[],10)[0]; "
              "(ready and os.read(0,1)==b'1') or sys.exit(73); "
              "os.execv(sys.argv[1],sys.argv[1:])")


def _need(condition, message):
    if not condition:
        raise OfflineHostError(message)


def _snapshot(value):
    return offline_admission_receipt.snapshot_route_json(value)[1]


def _file(path):
    path = canonical_host_path(path)
    info = path.stat(follow_symlinks=False)
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "A distinct regular executable is required.")
    _need(os.access(path, os.X_OK), "The registered executable is unavailable.")
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    after = path.stat(follow_symlinks=False)
    _need((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
          == (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns), "Executable changed during observation.")
    return str(path), digest, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _private(path):
    path = canonical_host_path(path)
    info = path.stat(follow_symlinks=False)
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
          and stat.S_IMODE(info.st_mode) == 0o700, "Controller storage requires an owned private directory.")
    return path


def _disjoint(paths):
    for index, left in enumerate(paths):
        for right in paths[index + 1:]:
            _need(not host_path_within(left, right) and not host_path_within(right, left),
                  "Worker, target and controller stores must be disjoint.")


def _not_exposed(root, source):
    try:
        observed = (root / source.relative_to('/')).stat()
    except FileNotFoundError:
        return
    original = source.stat()
    _need((observed.st_dev, observed.st_ino) != (original.st_dev, original.st_ino),
          "A controller store is visible inside the child namespace.")


def _cold_spool(home, configured):
    """Only empty spool directories and our explicitly staged config may enter."""
    pending, count = [(home, 0)], 0
    while pending:
        directory, depth = pending.pop()
        _need(depth <= 4, "The initial spool directory depth is unsupported.")
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                _need(count <= 64, "The initial spool entry bound was exceeded.")
                path = Path(entry.path)
                relative = path.relative_to(home).as_posix()
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    _need(relative.split('/')[0] in {'sessions', 'archived_sessions'} | ({'rules'} if configured else set()),
                          "An unregistered initial spool directory is present.")
                    pending.append((path, depth + 1))
                else:
                    _need(configured and relative in {'config.toml', 'rules/default.rules'} and stat.S_ISREG(info.st_mode),
                          "An unregistered initial spool file is present; no parent data may be mounted.")


_VALIDATOR = """import json,sys
sys.path.insert(0,'/cwo/scripts')
import offline_artifact_validation as v
r=json.loads(sys.stdin.buffer.read(8388609))
p=r['policy']; outputs=r['outputs']
assert len(p['outputs'])==len(outputs)
for entry,(name,data) in zip(p['outputs'],outputs):
 assert name==entry['path']
 assert v._compare(entry,bytes.fromhex(data))['passed'] is True
print('validated')
"""


class RetainedNamespace:
    """One blocked namespace child, independently inspected before its gate opens."""

    _settle_observed_exit = False

    def __init__(self, factory, *, validator=False, role=None):
        self.factory = factory
        self.role = role or ('validator' if validator else 'appserver')
        _need(self.role in {'appserver', 'tool', 'validator'}
              and not (validator and self.role != 'validator'), "A distinct trusted containment role is required.")
        self.validator = self.role == 'validator'
        self.controller = self.receipt = self.process = self.birth = self.command = None
        self.termination = None
        self.contained = False
        self.namespace_handle = None
        self._namespace_pid = self._namespace_birth = None
        self._lock = threading.Lock()
        self._ending = False
        self._termination_owner = None
        self._termination_finished = threading.Event()
        self._termination_error = None
        self.termination_recorded = False
        self._observation_local = threading.local()
        self._observation_pending = 0
        self._observation_results = []
        self._observation_failed = False
        self._observation_listener = None
        self._fds = []
        self.provider_network = None
        self._access_token_fd = -1
        self._managed_mount_started = False
        self._startup_deadline: float | None = None

    def _appserver_mounts(self, home):
        mount = self._managed_mount()
        command = ['--bind', str(home), str(home), '--setenv', 'CODEX_HOME',
                   str(home if mount is None else qualification.LOGIN_MOUNT)]
        for name in self.factory.spec['configuration_files']:
            command += ['--ro-bind', str(home / name), str(home / name)]
        if mount is not None:
            _need(self.factory._managed_lease is not None, "The managed login requires its original lease.")
            self.factory._managed_lifetime = self
            command += mount.options(home)
        return command

    def _command(self, command, home, block, info):
        spec, host = self.factory.spec, self.factory.host
        worker_readonly = self.provider_network is not None
        actual_writable = () if self.validator or worker_readonly else (host.worker,)
        if self.role == 'appserver':
            actual_writable += (home,)
        self.factory.host_records.assert_worker_roots_excluded(actual_writable)
        argv = observations.namespace_options(spec['launcher'], _RUNTIME, block, info)
        argv += ['--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev',
                 '--tmpfs', '/tmp', '--tmpfs', '/home', '--dir', '/etc',
                 '--setenv', 'HOME', '/home/worker', '--setenv', 'LC_ALL', 'C.UTF-8',
                 '--setenv', 'PATH', '/usr/bin:/bin']
        # The runtime supplies the finite shell. Bind other executables after overlays.
        if self.role != 'tool':
            argv += ['--ro-bind', command[0], command[0]]
        argv += ['--ro-bind', spec['validator'], spec['validator']]
        if self.validator:
            scripts = str(Path(__file__).resolve().parents[2])
            argv += ['--ro-bind', scripts, '/cwo/scripts', '--chdir', '/tmp']
            for name in ('policy', 'schemas'):
                argv += ['--ro-bind', str(Path(scripts).parent / name), '/cwo/' + name]
        else:
            worker = str(host.worker)
            argv += ['--ro-bind' if worker_readonly else '--bind', worker, worker,
                     '--ro-bind', worker + '/.git', worker + '/.git',
                     '--chdir', worker]
            if self.role == 'appserver':
                argv += self._appserver_mounts(home)
        argv += self._provider_network_mounts()
        argv += ['--remount-ro', '/']
        return argv

    def _provider_network_fds(self):
        if not self._provider_network_selected():
            return ()
        token = self.factory._take_provider_access_token()
        _need(not self.factory.production_live or self._managed_mount() is not None and token is None,
              "The original registered production worker login is unavailable.")
        self.provider_network = provider_network.ProviderBroker(
            self._record_provider_denial, allow_personal_access_token=token is not None,
            allow_managed_login=self._managed_mount() is not None)
        control = self.provider_network.child_socket.fileno()
        if token is None:
            return (control,)
        self._stage_access_token(token)
        return (control, self._access_token_fd)

    def _pipe(self):
        descriptors = os.pipe()
        self._fds.extend(descriptors)
        return descriptors

    def _close_fd(self, descriptor):
        self._fds.remove(descriptor)
        os.close(descriptor)

    def _launch_pipes(self):
        gate = self._pipe()
        try:
            info = self._pipe()
        except BaseException as failure:
            for descriptor in gate:
                try:
                    self._close_fd(descriptor)
                except OSError as secondary:
                    invocation_ledger.add_failure_note(
                        failure, 'Prelaunch pipe cleanup failed: ' + type(secondary).__name__)
            raise
        return (*gate, *info)

    def _stage_access_token(self, token):
        self._access_token_fd, writer = self._pipe()
        try:
            _need(os.write(writer, token) == len(token), "Provider credential handoff was incomplete.")
        finally:
            self._close_fd(writer)

    def _record_provider_denial(self, reason):
        self.factory.record('provider-network-denied', {'reason': reason})

    def _provider_network_mounts(self):
        if self.provider_network is None:
            return []
        return ['--ro-bind', str(provider_network.RELAY_SOURCE), provider_network.RELAY_MOUNT,
                '--ro-bind-try', '/etc/ssl/certs/ca-certificates.crt', '/etc/ssl/certs/ca-certificates.crt',
                '--ro-bind-try', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/pki/tls/certs/ca-bundle.crt']

    def _release_gate(self, descriptor, tool_call, deadline):
        if self.role == 'tool':
            _need(self.factory.server is not None and self.factory.server.finite_tools is not None,
                  "Unselected tool containment has no gate authority.")
            self.factory.server.finite_tools._require_capture_current()
            self.factory.server.finite_input.dispatch_registered_gate(
                descriptor, tool_call, deadline)
        else:
            os.set_blocking(descriptor, False)
            os.write(descriptor, b'1')

    def _bootstrap_command(self, command):
        entry = [self.factory.spec['validator'], '-I', '-S']
        if self.provider_network is not None:
            return [*entry, provider_network.RELAY_MOUNT, str(self.provider_network.child_socket.fileno()),
                    str(self._access_token_fd), *command]
        return [*entry, '-c', _BOOTSTRAP, *command]

    def _confirm_mounts(self):
        remaining = 5 if self._startup_deadline is None else min(5, self._startup_deadline - monotonic())
        _need(remaining > 0 and select.select([self.process.stdout], [], [], remaining)[0],
              "Trusted namespace bootstrap readiness timed out.")
        _need(self.process.stdout.readline(64) == _READY, "Trusted namespace bootstrap readiness differs.")
        self.controller._engine._verified(self.controller._engine._lookup(self.receipt))
        _need(self._namespace_identity(self._namespace_pid) == self._namespace_birth,
              "Namespace birth changed after filesystem setup.")
        root = Path('/proc') / str(self._namespace_pid) / 'root'
        for source in self.factory._protected_roots():
            _not_exposed(root, source)
        self._confirm_login_mount(root)
        _need(not select.select([self.namespace_handle], [], [], 0)[0], "The inspected namespace has exited.")

    def _confirm_login_mount(self, root):
        mount = self._managed_mount()
        if mount is not None:
            mount.confirm(root, self.factory.home)
        else:
            _need(not (root / qualification.LOGIN_MOUNT.relative_to('/')).exists(),
                  "The managed login projection is visible outside its app-server namespace.")

    def _require_launch_command(self, command):
        self._require_selected_launch()
        self.factory.require_effect()
        _need((self.role == 'appserver' and command == [self.factory.spec['executable'], 'app-server', '--stdio'])
              or (self.role == 'tool' and command == ['/usr/bin/sh', '-c', self.factory.spec['command']])
              or (self.role == 'validator' and command == [self.factory.spec['validator'], '-I', '-S', '-c', _VALIDATOR]),
              "The trusted containment role has no other executable allowance.")

    def launch(self, command, home, *, tool_call=None, deadline=None, tool_decision=None) -> ProtocolPipeChild:
        self._require_launch_command(command)
        self._preflight_tool_launch(tool_call, deadline, tool_decision)
        self._preflight_qualification_schema()
        self.command = tuple(command)
        read_gate, write_gate, read_info, write_info = self._launch_pipes()
        try:
            network_fds = self._provider_network_fds()
            argv = self._command(command, home, read_gate, write_info)
            arguments = _argument_file()
            self._fds.append(arguments)
            encoded = b'\0'.join(part.encode() for part in argv[1:]) + b'\0'
            _need(len(encoded) <= owned.MAX_ARGV_BYTES, "Registered launcher arguments exceed the original byte bound.")
            _need(os.write(arguments, encoded) == len(encoded), "The sealed launcher arguments were not completely written.")
            os.lseek(arguments, 0, os.SEEK_SET)
            # Linux UAPI: F_ADD_SEALS=1033, F_GET_SEALS=1034; all four seals=15.
            # Some supported Python builds omit these exported C constants.
            fcntl.fcntl(arguments, 1033, 15)
            _need(fcntl.fcntl(arguments, 1034) & 15 == 15, "Immutable argument-file seals were not observed.")
            backend = _PipeBackend((read_gate, write_info, arguments, *network_fds))
            self.controller = owned.LinuxOwnedChildController(self.factory.spec['launcher'])
            self.controller._backend = backend
            self.controller._engine = owned._LinuxEngine(backend, self.factory.spec['launcher'],
                                                        settle_observed_exit=self._settle_observed_exit)
            result = self.controller.spawn_owned(
                self.factory.operation_id + {'appserver': '-transport', 'tool': '-tool',
                                             'validator': '-validation'}[self.role],
                _launcher_argv(argv[0], arguments, self._bootstrap_command(command)), str(self.factory.host.worker))
            self._retain(result)
            self._release_provider_descriptor()
            _need(result.get('outcome') == 'registered' and self.receipt is not None,
                  "Retained-child registration is required before startup.")
            birth = next(item for item in backend.births if item.receipt is self.receipt)
            self.birth = birth
            self.process = birth.child
            self._publish_pending_lifetime()
            for descriptor in (read_gate, write_info):
                self._close_fd(descriptor)
            observation = self._observe(read_info)
            self.controller._engine._verified(self.controller._engine._lookup(self.receipt))
            # This is the only gate release. A selected tool must still be the
            # current issued call when the one-byte, nonblocking gate opens.
            self._release_command(write_gate, observation, tool_call, deadline)
            return self.process
        except BaseException as failure:
            self._retain(getattr(failure, 'ownership_report', None))
            self._cleanup_launch_failure(failure)
            raise
        finally:
            for descriptor in self._fds:
                os.close(descriptor)
            self._fds = []

    def _cleanup_launch_failure(self, failure):
        # A published tool birth belongs to the gate even if launch fails
        # before the producer receives its lifetime. This path must publish
        # its own bounded observer result, including a timeout, at that gate.
        if self.role == 'tool' and self.factory.server is not None:
            gate = self.factory.server.finite_input
            with gate.lock:
                published = (gate.pending_lifetime is self or gate.lifetime is self
                             or gate.closed_lifetime is self)
            if published:
                gate.close(failure)
                return
        if self.receipt is None:
            self._close_provider_network(failure)
        self.cleanup_failure(failure)

    def _release_provider_descriptor(self):
        if self.provider_network is not None:
            self.provider_network.child_socket.close()
        if self._access_token_fd != -1:
            self._close_fd(self._access_token_fd)
            self._access_token_fd = -1

    def _close_provider_network(self, primary=None):
        if self.provider_network is None:
            return
        try:
            self.provider_network.close()
        except BaseException as secondary:
            if primary is None:
                raise
            invocation_ledger.add_failure_note(primary,
                'Provider network cleanup failed: ' + type(secondary).__name__)

    def _retain(self, report):
        if type(report) is dict and report.get('receipt_available') is True:
            receipt = report.get('receipt')
            if type(receipt) is owned.OwnedChildReceipt:
                self.receipt = receipt

    def _observe(self, descriptor):
        info = _namespace_info(descriptor, startup_deadline=self._startup_deadline)
        pid = info.get('child-pid')
        _need(type(pid) is int and pid > 1, "No independent namespace child identity was observed.")
        facts = self._retain_namespace(pid)
        return {'child_pid': pid, 'namespaces': facts,
                'scope': 'credentialless-validator' if self.validator else 'worker-only-' + self.role}

    def _retain_namespace(self, pid):
        before = self._namespace_identity(pid)
        descriptor = os.pidfd_open(pid, 0)
        try:
            facts = self._check_namespace_handle(pid, descriptor, before)
        except BaseException:
            os.close(descriptor)
            raise
        # A cleanup handle is issued only after original-parent and birth checks.
        self.namespace_handle = descriptor
        self._namespace_pid, self._namespace_birth = pid, before
        return facts

    def _check_namespace_handle(self, pid, descriptor, before):
        fdinfo = Path('/proc/self/fdinfo') / str(descriptor)
        _need('Pid:\t' + str(pid) in fdinfo.read_text().splitlines(), "The namespace birth handle is not bound to the observed child.")
        _need(self._namespace_identity(pid) == before, "Namespace birth changed while retaining its handle.")
        child = Path('/proc') / str(pid)
        status = dict(line.split(':', 1) for line in (child / 'status').read_text().splitlines() if ':' in line)
        _need(status.get('NSpid', '').split()[-1:] == ['1'], "The retained namespace child is not its PID namespace init.")
        facts = {kind: os.readlink(child / 'ns' / kind) for kind in ('mnt', 'net', 'pid', 'user')}
        for kind, observed in facts.items():
            _need(observed != os.readlink(Path('/proc/self/ns') / kind), "Required namespace separation is absent.")
        _need('Pid:\t' + str(pid) in fdinfo.read_text().splitlines(), "Namespace lifetime changed during observation.")
        _need(not select.select([descriptor], [], [], 0)[0], "The blocked namespace has exited.")
        return facts

    def _namespace_identity(self, pid):
        registration = self.controller.owned_registration(self.receipt)
        _need(registration is not None, "The original namespace launcher is no longer retained.")
        value = parse_proc_stat((Path('/proc') / str(pid) / 'stat').read_text())
        _need(value.pid == pid and value.ppid == registration.pid,
              "The namespace is not the original retained launcher's child.")
        return value.pid, value.ppid, value.start_ticks

    def require_namespace_protocol_child(self, process: ProtocolPipeChild, require_image: Callable[[Path], None]) -> None:
        """Check the exec image and retained protocol pipes of the app server."""
        init = self._namespace_pid
        self._check_namespace_handle(init, self.namespace_handle, self._namespace_birth)
        proc = ProcAdapter()
        # Bubblewrap retains a PID 1 reaper. Its sole child execs the app server.
        children = proc.read_text(f'{init}/task/{init}/children').split()
        _need(len(children) == 1, "The retained namespace has no unique request owner child.")
        pid = int(children[0])
        child = proc.proc_root / str(pid)
        before = parse_proc_stat(proc.read_text(f'{pid}/stat'))
        descriptor = proc.pidfd_open(pid)
        try:
            require_image(child / 'exe')
            _need(all(os.path.samestat((child / 'fd' / str(fd)).stat(), os.fstat(stream.fileno()))
                      for fd, stream in enumerate((process.stdin, process.stdout))),
                  "The original request owner protocol pipes differ.")
            after = parse_proc_stat(proc.read_text(f'{pid}/stat'))
            _need(before.pid == after.pid == pid and before.ppid == after.ppid == init
                  and before.start_ticks == after.start_ticks
                  and proc.readlink(f'{pid}/ns/pid') == proc.readlink(f'{init}/ns/pid')
                  and proc.pidfd_pid(descriptor) == pid and not proc.wait_exit(descriptor, 0),
                  "The original request owner process differs.")
            self._check_namespace_handle(init, self.namespace_handle, self._namespace_birth)
        finally:
            proc.close(descriptor)

    def _stop_namespace(self):
        _need(self.namespace_handle is not None, "No retained original namespace handle is available.")
        if not select.select([self.namespace_handle], [], [], .1)[0]:
            self._signal_namespace()
        _need(select.select([self.namespace_handle], [], [], 5)[0],
              "The retained PID namespace init is not confirmed dead; capture is refused.")
        os.close(self.namespace_handle)
        self.namespace_handle = None

    def _signal_namespace(self):
        try:
            signal.pidfd_send_signal(self.namespace_handle, signal.SIGKILL)
        except ProcessLookupError:
            # Natural exit may win after the readiness check. Only the same
            # retained handle's subsequent exit observation can confirm it.
            pass

    def terminate(self) -> dict:
        # This direct API cannot turn an uncertain prior attempt into a retry.
        self._revoke_before_ending()
        with self._lock:
            _need(not self._ending, "Termination already attempted; unknown termination cannot be retried.")
            self._ending = True
            self._termination_owner = threading.get_ident()
        return self._terminate_claimed()

    def settle_termination(self) -> dict:
        self._revoke_before_ending()
        # Reserve the observation before waiting. Its result commits under the
        # same short lock before any caller can append a secondary failure note.
        with self._lock:
            self._observation_pending += 1
            claimed = not self._ending
            if claimed:
                self._ending = True
                self._termination_owner = threading.get_ident()
            owner = self._termination_owner
        if self.role == 'appserver' and self.factory.server is not None:
            self.factory.server.finite_input.lifecycle.original_cleanup_event('pending')
        failure = None
        try:
            if claimed:
                return self._terminate_claimed()
            if owner == threading.get_ident() and not self._termination_finished.is_set():
                raise TerminationObservationError(
                    'reentrant', "The termination owner cannot wait on its own completion.")
            if not self._termination_finished.wait(10):
                raise TerminationObservationError(
                    'timeout', "The original owned-child termination remains in flight.")
            if self._termination_error is not None:
                raise self._termination_error
            _need(self.contained and self.termination_recorded,
                  "The original owned-child containment or record remains unresolved.")
            return self.termination
        except BaseException as secondary:
            failure = secondary
            raise
        finally:
            self._record_observation(failure, reserved=True)

    def _revoke_before_ending(self):
        server = self.factory.server
        if self.provider_network is not None:
            self.provider_network.revoke()
        # A clean owned tool may still supply its final empty-poll output.
        # Transport ending is a connection-wide negative; tool reaping is not.
        if self.role == 'appserver' and server is not None:
            server.finite_input.lifecycle.authority_revoke('closed')

    def _terminate_monitor(self):
        _need(self.receipt is not None, "No original owned-child receipt is available.")
        try:
            self.termination = self.controller.terminate(self.receipt, 0.1, allow_kill=True)
        except BaseException as failure:
            self.termination = getattr(failure, 'ownership_report', None)
            raise
        report = self.termination
        controlled = report.get('outcome') in {'terminated', 'killed', 'already-exited', 'exited-before-signal'}
        _need((controlled or self._reaped_monitor_without_exe(report))
              and report.get('child_exit_confirmed') is True and report.get('child_reaped') is True,
              "Controlled termination and same-handle reaping are required before capture.")
        return report

    def _reaped_monitor_without_exe(self, report):
        """Use completed original custody when natural exit removed the proc link."""
        birth = self.birth
        if (report.get('outcome') != 'identity-unavailable' or report.get('signals') != []
                or birth is None or birth.receipt is not self.receipt):
            return False
        if (not birth.exit_confirmed or not birth.reaped or report.get('child_pid') != birth.pid
                or report.get('registration_committed') is not True or report.get('receipt_available') is not False):
            return False
        missing = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), f'/proc/{birth.pid}/exe')
        return report.get('reason') == str(missing)

    def _stop_namespace_preserving(self, primary):
        try:
            if self.namespace_handle is not None:
                self._stop_namespace()
        except BaseException as secondary:
            self._note_namespace_cleanup(primary, secondary)

    @staticmethod
    def _note_namespace_cleanup(primary, secondary):
        try:
            invocation_ledger.add_failure_note(primary,
                'Independent retained namespace cleanup failed: ' + offline_validation_snapshot._exception_text(secondary))
        except BaseException:
            pass

    def _terminate_claimed(self):
        try:
            try:
                report = self._terminate_monitor()
            except BaseException as primary:
                self._stop_namespace_preserving(primary)
                raise
            self._stop_namespace()
            self.contained = True
            self._close_provider_network()
            self.factory.record(self.role + '-terminated',
                                {key: value for key, value in report.items() if key != 'receipt'})
            self.termination_recorded = True
            return report
        except BaseException as failure:
            self._termination_error = failure
            self._close_provider_network(failure)
            raise
        finally:
            self._termination_finished.set()

    def set_observation_listener(self, listener) -> None:
        with self._lock:
            _need(self._observation_listener is None,
                  "The original cleanup observation listener is already bound.")
            self._observation_listener = listener

    def _record_observation(self, failure=None, *, reserved=False, kind=None):
        with self._lock:
            if kind is None:
                if failure is None:
                    kind = 'completed'
                elif isinstance(failure, TerminationObservationError):
                    kind = failure.kind
                elif failure is self._termination_error:
                    kind = ('record-failed' if self.contained and not self.termination_recorded
                            else 'owner-failed')
                else:
                    kind = 'observer-failed'
            observation = CleanupObservation(kind, self.contained, self.termination_recorded)
            self._observation_results.append(observation)
            self._observation_failed |= (kind != 'completed' or not self.contained
                                         or not self.termination_recorded)
            if reserved:
                self._observation_pending -= 1
            listener = self._observation_listener
        self._observation_local.failure = failure
        self._observation_local.result = observation
        self._publish_original_cleanup(observation)
        if listener is not None:
            try:
                listener(self)
            except BaseException:
                # The result has already committed. A failed reducer callback
                # may not turn its observer or the original primary healthy.
                with self._lock:
                    self._observation_failed = True
            finally:
                # A same-thread listener may reenter and append another result.
                # Restore this call's immutable result for its own caller.
                self._observation_local.failure = failure
                self._observation_local.result = observation
        return observation

    def _publish_original_cleanup(self, observation):
        if self.role != 'appserver' or self.factory.server is None:
            return
        phase = ('contained' if observation.kind == 'completed'
                 and observation.physical_contained and observation.termination_recorded
                 else 'unknown')
        self.factory.server.finite_input.lifecycle.original_cleanup_event(phase)

    def observation_snapshot(self) -> tuple[tuple[CleanupObservation, ...], int, bool, bool, bool, bool, bool]:
        with self._lock:
            return (tuple(self._observation_results), self._observation_pending,
                    self._observation_failed, self._termination_error is not None,
                    self.contained, self.termination_recorded, self._ending)

    def cleanup_observation(self, failure) -> CleanupObservation:
        # A patched or exceptional observer may fail before entering
        # settle_termination. Such a result still becomes authoritative.
        if (getattr(self._observation_local, 'failure', None) is failure
                and hasattr(self._observation_local, 'result')):
            return self._observation_local.result
        return self._record_observation(failure)

    def cleanup_failure(self, primary) -> CleanupObservation:
        if self.receipt is None and not self._ending:
            return self._record_observation(kind='unavailable')
        try:
            self.settle_termination()
        except BaseException as secondary:
            observation = self.cleanup_observation(secondary)
            try:
                invocation_ledger.add_failure_note(
                    primary, 'Owned containment cleanup failed: ' + type(secondary).__name__)
            except BaseException:
                try:
                    primary.add_note('Owned containment cleanup note publication failed.')
                except BaseException:
                    pass
            return observation
        return self._observation_local.result
