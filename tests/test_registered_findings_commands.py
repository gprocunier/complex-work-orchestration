"""Offline coverage for the registered findings command and original wire custody."""

import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Condition, Event, Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

from cwo_core import invocation_ledger, protocol_frames
from cwo_core.native_pool_qualification_errors import PoolQualificationAdapterError
from cwo_core.outbound_screen import OutboundRefused
from cwo_core.supervision import registered_containment_observations
from cwo_core.supervision import registered_findings_commands as findings
from cwo_core.supervision import registered_pool_configuration as config
from cwo_core.supervision.registered_pool_containment import _FindingsLifetime
from cwo_core.supervision.transport.app_server import _WorkerWire
from cwo_core.supervision.transport.errors import OfflineHostError
from cwo_core.supervision.transport.registered_requests import RegisteredServerRequests
from cwo_core.supervision.transport.registered_tool_observations import FINITE_TOOL_NAMESPACE, QualifiedToolEvidence
from tests.ordinary_pool_test_helpers import _pool_test_directory


def _overflow_monitor_reason(reason, pid):
    if type(reason) is not str:
        return 'unavailable'
    if pid is not None:
        for field, label in (('exe', 'exe'), ('cwd', 'cwd'), ('ns/pid', 'namespace'),
                             ('stat', 'stat'), ('status', 'status')):
            missing = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), f'/proc/{pid}/{field}')
            if reason == str(missing):
                return f'proc-{label}-missing'
    return {
        'The observed process has no valid live start identity.': 'invalid-live-identity',
        'The retained handle poll did not confirm an exact supported exit indication.': 'unsupported-exit-indication',
        str(ChildProcessError(errno.ECHILD, os.strerror(errno.ECHILD))): 'no-child-status',
    }.get(reason, 'other')


def _overflow_monitor_note(lifetime):
    report = lifetime.termination
    if type(report) is not dict:
        return 'Overflow monitor settlement: report unavailable'

    birth = lifetime.birth
    pid = getattr(birth, 'pid', None)
    pid = pid if type(pid) is int and 0 < pid <= 2**31 - 1 else None
    reported_pid = report.get('child_pid')
    outcome = report.get('outcome')
    outcomes = {
        'terminated', 'killed', 'already-exited', 'exited-before-signal', 'identity-unavailable',
        'identity-mismatch', 'ownership-lost', 'invalid-session', 'unavailable', 'permission-denied',
        'signal-failed', 'wait-failed', 'still-running', 'producer-busy', 'producer-closed', 'interrupted',
    }
    signals = report.get('signals')
    signal_names = {'SIGTERM', 'SIGKILL'}
    if type(signals) is not list or len(signals) > 2 or not all(
            type(name) is str and name in signal_names for name in signals):
        signals = None
    stage = report.get('stage')
    returncode = getattr(lifetime.process, 'returncode', None)
    close_error = report.get('close_error')
    cleanup_errors = (report.get('cleanup_errors'), report.get('retained_cleanup_errors'))
    facts = {
        key: value if type(value := report.get(key)) is bool else None
        for key in ('registration_committed', 'receipt_available', 'child_exit_confirmed', 'child_reaped')
    }
    facts.update(
        outcome=outcome if type(outcome) is str and outcome in outcomes else 'unclassified',
        reason=_overflow_monitor_reason(report.get('reason'), pid),
        stage=stage if type(stage) is str and stage in signal_names else None,
        signals=signals,
        birth_matches=lifetime.receipt is not None and getattr(birth, 'receipt', None) is lifetime.receipt,
        child_matches=pid is not None and type(reported_pid) is int and reported_pid == pid,
        birth_exit_confirmed=getattr(birth, 'exit_confirmed', None) is True,
        birth_reaped=getattr(birth, 'reaped', None) is True,
        returncode=returncode if type(returncode) is int and -255 <= returncode <= 255 else None,
        cleanup_error=(type(close_error) is str and bool(close_error))
        or any(type(errors) is list and errors for errors in cleanup_errors),
    )
    return 'Overflow monitor settlement: ' + json.dumps(facts, sort_keys=True)


def _execute_overflow_witness(lifetime, command):
    try:
        lifetime.execute(command, 'overflow')
    except OfflineHostError as failure:
        if isinstance(failure.__context__, findings.FindingsOutputLimitRefused):
            invocation_ledger.add_failure_note(failure, _overflow_monitor_note(lifetime))
        raise


class FindingsCommandTests(unittest.TestCase):
    def test_named_profile_registers_the_exact_read_only_callbacks(self):
        selectors = config.thread_start_selectors('/fixture', ('gpt-6-luna', 'high', 'default'), findings_mode=True)
        self.assertEqual(selectors['permissions'], config.PROFILE)
        command, poll = selectors['dynamicTools'][0]['tools']
        self.assertEqual([command['name'], poll['name']], list(findings.TOOLS))
        self.assertIn('rg --files --hidden DIR', command['description'])
        self.assertIn("rg -n --hidden 'foo|bar' DIR", command['description'])
        with self.assertRaises(config.PoolContainmentError):
            config.thread_start_selectors('/fixture', ('gpt-6-luna', 'high', 'default'), findings_mode=True, patch_mode=True)

    def test_only_literal_repository_argv_and_empty_readback_are_allowed(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            command = findings.command_arguments({'argv': ['rg', '-F', 'a; b', 'README.md']}, worktree)
            self.assertEqual(command.argv, ('/usr/bin/rg', '--no-config', '--color', 'never', '-F', '--', 'a; b', 'README.md'))
            self.assertEqual(command.display, "rg -F 'a; b' README.md")
            for args in (['touch', 'README.md'], ['curl', 'https://example.invalid'], ['cat', '../other'],
                         ['cat', '/outside'], ['git', 'status', '--output=README.md'], ['git', 'config', 'key', 'value'],
                         ['git', 'fetch'], ['find', '.', '-delete'], ['find', '.', '-exec', 'touch', 'x'],
                         ['tail', '-f', 'README.md'], ['rg', '--pre', 'sh', 'pattern'],
                         ['jq', '-f', 'filter.jq'], ['jq', 'include "external"; .'], ['jq', '.', '../other']):
                with self.subTest(args=args), self.assertRaises(findings.FindingsCommandRefused):
                    findings.command_arguments({'argv': args}, worktree)
        self.assertEqual(findings.poll_call_id({'call_id': 'call', 'chars': ''}), 'call')
        with self.assertRaises(findings.FindingsCommandRefused):
            findings.poll_call_id({'call_id': 'call', 'chars': 'input'})

    def test_whole_wrapper_refuses_writes_network_and_unsupported_shell_syntax(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            for source in ('pwd && touch x', 'pwd; curl https://example.invalid', 'ls > output', 'ls 2>&1',
                           'cat $(pwd)', 'ls `pwd`', 'ls $HOME', 'ls *.txt', 'ls || pwd', 'pwd & ls',
                           "printf '%s' x", r"printf '\x00'", "printf 'x' 'y'",
                           'sh -c "pwd"', 'pwd; pwd; pwd; pwd; pwd', 'ls ' + 'd ' * 32):
                with self.subTest(source=source), self.assertRaises(findings.FindingsCommandRefused):
                    findings.command_arguments({'argv': ['sh', '-c', source]}, worktree)

    def test_historical_settings_searches_refuse_unsupported_options(self):
        cases = (
            ['sh', '-c', 'rg --files --hidden --no-ignore fixtures/settings && '
             'rg -n --hidden --no-ignore -C 5 -e digest_cards -e digestCards fixtures/settings'],
            ['rg', '--hidden', '--no-ignore', '-n', '-C', '8', '-F', 'digest_cards', 'fixtures/settings'],
            ['sh', '-c', 'rg --files --hidden --no-ignore fixtures/settings && '
             "rg -n --hidden --no-ignore -C 5 'digest_cards|digestCards' fixtures/settings"],
        )
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            for argv in cases:
                with self.subTest(argv=argv), self.assertRaisesRegex(findings.FindingsCommandRefused, 'Unapproved read-only'):
                    findings.command_arguments({'argv': argv}, worktree)

    @unittest.skipUnless(Path('/usr/bin/rg').is_file(), 'ripgrep is required for the Settings inspection fixture')
    def test_settings_search_and_listing_keep_ignore_rules(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            fixture = worktree / 'fixtures/settings'
            fixture.mkdir(parents=True)
            (fixture / '.ignore').write_text('/.ignore\n/ignored.txt\n', encoding='utf-8')
            (fixture / '.visible.txt').write_text('digest_cards\ndigestCards\n', encoding='utf-8')
            (fixture / 'ignored.txt').write_text('digest_cards\n', encoding='utf-8')
            matches = b'fixtures/settings/.visible.txt:1:digest_cards\nfixtures/settings/.visible.txt:2:digestCards\n'
            cases = (
                (['rg', '-n', '--hidden', 'digest_cards|digestCards', 'fixtures/settings'], matches),
                (['sh', '-c', 'rg --files --hidden fixtures/settings && '
                  "rg -n --hidden 'digest_cards|digestCards' fixtures/settings"], b'fixtures/settings/.visible.txt\n' + matches),
            )
            for argv, output in cases:
                with self.subTest(argv=argv):
                    command = findings.command_arguments({'argv': argv}, worktree)
                    result = subprocess.run(findings.bootstrap_command(sys.executable, list(command.argv)), cwd=worktree,
                                            env={'LC_ALL': 'C.UTF-8'}, input=b'1', capture_output=True, timeout=5)
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (0, b'cwo-boundary-ready\n' + output, b''))

    def test_wrapper_passes_quoted_punctuation_as_literal_arguments(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            name = 'literal ; $(pwd)'
            (worktree / name).touch()
            command = findings.command_arguments({'argv': ['sh', '-c', f"pwd && ls -1 | grep -F '{name}'"]}, worktree)
            result = subprocess.run(findings.bootstrap_command(sys.executable, list(command.argv)), cwd=worktree,
                                    env={'LC_ALL': 'C.UTF-8'}, input=b'1', capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f'cwo-boundary-ready\n{worktree}\n{name}\n'.encode(), b''))

    @unittest.skipUnless(Path('/usr/bin/rg').is_file(), 'ripgrep is required for the frozen inspection command shape')
    def test_frozen_ci_wrapper_accepts_a_literal_delimiter_and_search_root(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            fixture = worktree / 'fixtures/ci'
            fixture.mkdir(parents=True)
            (fixture / 'latest.txt').write_text('latest check\n', encoding='utf-8')
            source = r"cat fixtures/ci/latest.txt && printf '\n--- files ---\n' && rg --files fixtures/ci"
            command = findings.command_arguments({'argv': ['bash', '-lc', source]}, worktree)
            result = subprocess.run(findings.bootstrap_command(sys.executable, list(command.argv)), cwd=worktree,
                                    env={'LC_ALL': 'C.UTF-8'}, input=b'1', capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, b'cwo-boundary-ready\nlatest check\n\n--- files ---\nfixtures/ci/latest.txt\n', b''))
            listed = findings.command_arguments({'argv': ['ls', 'fixtures/ci']}, worktree)
            self.assertEqual(listed.argv, ('/usr/bin/ls', '--color=never', '--', 'fixtures/ci'))

    @unittest.skipUnless(Path('/usr/bin/bwrap').is_file(), 'Bubblewrap is required for the findings command witness')
    def test_pwd_ls_and_wrapper_use_original_read_only_lifetime(self):
        with _pool_test_directory() as root:
            worktree = Path(root).resolve()
            (worktree / '.git').mkdir()
            (worktree / 'README.md').write_text('known value\n', encoding='utf-8')
            valid = {'launcher': '/usr/bin/bwrap', 'validator': str(Path('/usr/bin/python3').resolve())}
            factory = SimpleNamespace(spec=valid, host=SimpleNamespace(worker=worktree), home=None, server=None,
                                      operation_id='findings-command-witness', _peer_worktrees=(),
                                      require_effect=Mock(), _protected_roots=lambda: (), record=Mock())
            cases = ((['pwd'], f'{worktree}\n'), (['ls', '-1'], 'README.md\n'),
                     (['bash', '-lc', "pwd; ls -1 && grep -F 'known value' README.md | head -n 1"],
                      f'{worktree}\nREADME.md\nknown value\n'))
            for index, (argv, expected) in enumerate(cases, start=1):
                with self.subTest(argv=argv):
                    command = findings.command_arguments({'argv': argv}, worktree)
                    lifetime = _FindingsLifetime(factory, 'tool', command.argv, startup_deadline=monotonic() + 5,
                                                 require_current=Mock(), release_gate=lambda gate: gate())
                    result = lifetime.execute(command, f'inspect-{index}')
                    self.assertEqual((result.exit_code, result.output), (0, expected))
                    self.assertEqual(lifetime.termination['outcome'], 'already-exited')
                    self.assertEqual(lifetime.termination['signals'], [])
                    self.assertIs(lifetime.termination['child_exit_confirmed'], True)
                    self.assertIs(lifetime.termination['child_reaped'], True)
                    self.assertIsNone(lifetime.namespace_handle)
            observations = [call.args[1] for call in factory.record.call_args_list
                            if call.args[0] == 'findings-command-contained']
            self.assertEqual(len(observations), len(cases))
            self.assertTrue(all(row['worktree_readonly'] and row['network'] == 'isolated' for row in observations))

            (worktree / 'large.txt').write_bytes(b'x' * (findings.MAX_OUTPUT_BYTES + 1))
            command = findings.command_arguments({'argv': ['cat', 'large.txt']}, worktree)
            lifetime = _FindingsLifetime(factory, 'tool', command.argv, startup_deadline=monotonic() + 5,
                                         require_current=Mock(), release_gate=lambda gate: gate())
            with self.assertRaisesRegex(findings.FindingsSettledOutputLimitRefused, 'output exceeds its byte limit'):
                _execute_overflow_witness(lifetime, command)
            self.assertTrue(lifetime.gate_released)
            self.assertTrue(lifetime.cleanup_complete)
            self.assertIs(lifetime.termination['child_reaped'], True)

    def test_overflow_witness_notes_rejected_monitor_report(self):
        overflow = findings.FindingsOutputLimitRefused()
        command = findings.FindingsCommand(('/usr/bin/cat', 'large.txt'), 'cat large.txt')
        detail = '/fixture/private-sensitive-detail'
        pid = 83127
        missing = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), f'/proc/{pid}/ns/pid')
        complete_report = {
            'outcome': 'identity-unavailable', 'reason': str(missing), 'signals': [], 'child_pid': pid,
            'child_exit_confirmed': True, 'child_reaped': True, 'registration_committed': True,
            'receipt_available': False, 'close_error': '', 'cleanup_errors': [], 'retained_cleanup_errors': [],
        }
        malformed_report = {
            **complete_report, 'outcome': detail, 'reason': detail, 'stage': detail, 'signals': [detail],
            'child_pid': detail, 'child_exit_confirmed': 1, 'receipt_available': [],
            'cleanup_errors': [detail],
        }
        for report, expected in (
            (complete_report, {'outcome': 'identity-unavailable', 'reason': 'proc-namespace-missing',
                               'signals': [], 'child_matches': True, 'child_exit_confirmed': True,
                               'receipt_available': False, 'cleanup_error': False}),
            (malformed_report, {'outcome': 'unclassified', 'reason': 'other', 'signals': None,
                                'child_matches': False, 'child_exit_confirmed': None,
                                'receipt_available': None, 'cleanup_error': True}),
        ):
            with self.subTest(expected_outcome=expected['outcome']):
                factory = SimpleNamespace(home=None, server=None, record=Mock())
                lifetime = _FindingsLifetime(factory, 'tool', command.argv, startup_deadline=monotonic() + 5,
                                             require_current=Mock(), release_gate=Mock())
                lifetime.receipt = object()
                lifetime.birth = SimpleNamespace(pid=pid, receipt=lifetime.receipt, exit_confirmed=True, reaped=True)
                lifetime.controller = SimpleNamespace(terminate=Mock(return_value=report))
                lifetime.process = Mock(returncode=0)
                lifetime.namespace_handle = object()
                lifetime.gate_released = True
                with (
                        patch.object(lifetime, 'launch', return_value=lifetime.process),
                        patch.object(findings, 'read_command_output', side_effect=overflow),
                        patch.object(lifetime, '_stop_namespace') as stop_namespace,
                        self.assertRaisesRegex(OfflineHostError, 'same-handle reaping') as caught):
                    _execute_overflow_witness(lifetime, command)

                self.assertIs(caught.exception, lifetime._termination_error)
                self.assertIs(caught.exception.__context__, overflow)
                self.assertIs(lifetime.termination, report)
                self.assertFalse(lifetime.cleanup_complete)
                self.assertFalse(lifetime.contained)
                stop_namespace.assert_called_once_with()
                factory.record.assert_not_called()
                for stream in (lifetime.process.stdin, lifetime.process.stdout, lifetime.process.stderr):
                    stream.close.assert_called_once_with()
                note, = caught.exception.__notes__
                for raw in (detail, str(pid), command.display):
                    self.assertNotIn(raw, note)
                facts = json.loads(note.removeprefix('Overflow monitor settlement: '))
                self.assertEqual(facts, {
                    **expected, 'stage': None, 'birth_matches': True, 'birth_exit_confirmed': True,
                    'birth_reaped': True, 'child_reaped': True, 'registration_committed': True, 'returncode': 0,
                })

    def test_scripted_tool_receipt_checks_the_complete_v2_observations(self):
        source = b'print("check")\n'
        scope = {'script_sha256': sha256(source).hexdigest(), 'path': 'sample.py', 'result': 'findings', 'argv': [],
                 'self_check': {'argv': ['--sample'], 'stdout': 'check\n'}}
        tool = findings.PinnedTool(scope, source)
        for phase, output in (('check', b'check\n'), ('run', b'result\n')):
            command = tool.command(tool.arguments(phase), '/pinned/python')
            tool.observe(findings.screened_result(phase, command, 0, output))
        evidence = tool.receipt()
        transcript = [dict(row) for row in evidence['observations']]
        citations = [{key: row[key] for key in ('call_id', 'command', 'output_sha256', 'excerpt')}
                     for row in transcript]
        report = {'version': 2, 'transcript': transcript, 'report': {'findings': [{'evidence': citations}]}}
        findings.verify_tool_receipt(evidence, scope, report)
        transcript[1]['output'] += 'changed\n'
        with self.assertRaisesRegex(findings.FindingsCommandRefused, 'original self-check and tool output'):
            findings.verify_tool_receipt(evidence, scope, report)

    def test_command_observation_screens_exact_bytes_and_bounds_excerpt(self):
        command = findings.FindingsCommand(('/usr/bin/cat', 'README.md'), 'cat README.md')
        output = ('a' * 511 + 'é\n').encode()
        with patch.object(findings, 'require_clean') as screen:
            result = findings.screened_result('call', command, 1, output)
        screen.assert_called_once_with(output, surface='registered-findings-command-output')
        self.assertEqual(result.transcript_row(), {
            'call_id': 'call', 'command': 'cat README.md', 'exit_code': 1,
            'output_sha256': sha256(output).hexdigest(), 'excerpt': 'a' * 511,
        })
        with patch.object(findings, 'require_clean', side_effect=OutboundRefused('screen refused')):
            with self.assertRaises(OutboundRefused):
                findings.screened_result('call', command, 1, output)
        with self.assertRaises(findings.FindingsCommandRefused):
            findings.screened_result('call', command, 1, b'a' * (findings.MAX_OUTPUT_BYTES + 1))

    def test_output_overflow_rechecks_deadline_and_authority_after_read(self):
        process = SimpleNamespace(stdout=Mock(), stderr=Mock())
        overflow = b'x' * (findings.MAX_OUTPUT_BYTES + 1)
        revoked = PoolQualificationAdapterError('callback-no-longer-pending')
        cases = ((2, None, findings.FindingsCommandRefused, 'deadline exceeded'),
                 (0, revoked, PoolQualificationAdapterError, 'callback-no-longer-pending'))
        for now, revocation, error, message in cases:
            with (
                    self.subTest(message=message),
                    patch.object(findings.selectors, 'DefaultSelector') as factory,
                    patch.object(findings.os, 'read', return_value=overflow),
                    patch.object(findings, 'monotonic', side_effect=[0, now])):
                selector = factory.return_value.__enter__.return_value
                selector.get_map.return_value = True
                selector.select.return_value = [(SimpleNamespace(fd=1, data=None), findings.selectors.EVENT_READ)]
                require_current = Mock(side_effect=[None, revocation])
                with self.assertRaisesRegex(error, message) as caught:
                    findings.read_command_output(process, 1, require_current)
                self.assertNotIsInstance(caught.exception, findings.FindingsOutputLimitRefused)
                self.assertEqual(require_current.call_count, 2)

    def test_startup_observer_and_bootstrap_wait_share_command_deadline(self):
        expired = monotonic() - 1
        with self.assertRaisesRegex(OfflineHostError, 'Namespace startup observation timed out'):
            registered_containment_observations.namespace_info(-1, startup_deadline=expired)
        lifetime = _FindingsLifetime(SimpleNamespace(), 'tool', ('/usr/bin/cat',), startup_deadline=expired,
                                     require_current=Mock(), release_gate=Mock())
        with self.assertRaisesRegex(OfflineHostError, 'bootstrap readiness timed out'):
            lifetime._confirm_mounts()

    def test_command_stdin_is_eof_after_bootstrap_gate(self):
        command = [sys.executable, '-I', '-S', '-c',
                   "import os; assert os.read(0, 1) == b''; os.write(1, b'confirmed EOF\\n')"]
        result = subprocess.run(findings.bootstrap_command(sys.executable, command),
                                input=b'1extra bytes on the launcher gate', capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, b'cwo-boundary-ready\nconfirmed EOF\n', b''))


def _frame(message):
    return (json.dumps(message, separators=(',', ':')) + '\n').encode()


class FindingsCallbackTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        pipe_read, pipe_write = os.pipe()
        self.addCleanup(os.close, pipe_read)
        self.addCleanup(os.close, pipe_write)
        self.reader = pipe_read
        self.frames = {}
        self.launches = []
        wire = self.wire = object.__new__(_WorkerWire)
        wire._condition, wire._retiring = Condition(), Event()
        wire._transport_failure_lock = Lock()
        wire.transport_failure = wire.marker = wire.terminal = wire._pending = None
        wire.connection_epoch_sha256 = 'a' * 64
        wire._wire_turn, wire._items = ('thread', 'turn', 1), {}
        wire._findings_cap = 1
        wire.requests = RegisteredServerRequests(wire)
        wire.qualified_tool_evidence = QualifiedToolEvidence(wire)
        writer = SimpleNamespace(descriptor=pipe_write, flush=Mock(), _lock=Lock())
        wire.process = SimpleNamespace(stdin=writer, poll=lambda: None)
        limits = SimpleNamespace(deadline=monotonic() + 5, _condition=Condition(), _tools={},
                                 _findings_tool_key=lambda child, _thread, _turn, req: (child, req))
        wire.factory = SimpleNamespace(
            containment=SimpleNamespace(host=SimpleNamespace(worker=Path(scratch.name).resolve()), pinned_tool=None,
                                        findings_command=lambda arguments: findings.command_arguments(arguments, Path(scratch.name)),
                                        run_findings_command=Mock(side_effect=self.command_result)),
            parent=SimpleNamespace(calibration_only=False), findings_mode=True, child_id='worker', limits=limits,
            begin_findings_tool=Mock(side_effect=self.begin), ack_findings_tool=Mock(side_effect=self.ack),
            require_effect=Mock(), remaining=lambda: 1,
        )

    def command_result(self, pending):
        self.wire.claim_findings_launch(pending)
        self.wire.release_findings_gate(pending, self.wire.factory.limits.deadline, lambda: self.open_gate(pending))
        params = pending.params
        call_id = findings.canonical_call_id(params['callId'])
        command = findings.command_arguments(params['arguments'], self.wire.factory.containment.host.worker)
        return findings.screened_result(call_id, command, 0, b'Observed output\n')

    def ack(self, pending):
        with self.wire.requests.lock:
            self.wire._require_findings_ack(pending)

    def begin(self, pending):
        self.wire.factory.limits._tools['worker', pending.request_id] = False

    def open_gate(self, pending):
        wire = self.wire
        self.assertTrue(wire.requests.lock.locked())
        self.assertTrue(wire._transport_failure_lock.locked())
        self.assertTrue(wire.factory.limits._condition._is_owned())
        self.launches.append(pending.request_id)

    def take_callback(self, n, tool, arguments):
        params = {'threadId': 'thread', 'turnId': 'turn', 'callId': f'call-{n}', 'namespace': FINITE_TOOL_NAMESPACE,
                  'tool': tool, 'arguments': arguments}
        item = {key: params[key] for key in ('namespace', 'tool', 'arguments')}
        item.update(type='dynamicToolCall', id=params['callId'], status='inProgress')
        item_params = {'threadId': 'thread', 'turnId': 'turn', 'item': item}
        wire = self.wire
        wire._observe_notification({'method': 'item/started', 'params': item_params})
        message = {'id': n, 'method': 'item/tool/call', 'params': params}
        request = _frame(message)
        wire._ingress = protocol_frames.classify_message(message), sha256(request).hexdigest()
        return wire._take_writer(message), item, item_params, request

    def callback(self, n, tool, arguments):
        wire = self.wire
        pending, item, item_params, request = self.take_callback(n, tool, arguments)
        wire._run_findings_callback(pending)
        reply = os.read(self.reader, 4096)
        response = json.loads(reply)['result']
        item.update(response, status='completed' if response['success'] else 'failed')
        message = {'method': 'item/completed', 'params': item_params, 'emittedAtMs': 1}
        completion = _frame(message)
        wire._ingress = protocol_frames.classify_message(message), sha256(completion).hexdigest()
        wire._observe_notification(message)
        self.frames[n] = request, reply, completion
        return response

    def complete_turn(self):
        self.wire.marker = '{}'
        self.wire._observe_notification({'method': 'turn/completed', 'params': {
            'threadId': 'thread', 'turn': {'id': 'turn', 'status': 'completed'}}})

    def test_original_result_attests_command_and_readback_without_duplicate_transcript_row(self):
        first = self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        self.assertTrue(first['success'])
        poll = self.callback(2, findings.WRITE_STDIN, {'call_id': 'call-1', 'chars': ''})
        self.assertEqual(first, poll)
        self.complete_turn()
        transcript, = self.wire.findings_transcript()
        output = json.loads(first['contentItems'][0]['text'])
        self.assertEqual(transcript, output)
        self.assertEqual((self.wire.findings_command_count, self.wire.findings_tool_count), (1, 2))
        self.assertEqual(self.wire.factory.ack_findings_tool.call_count, 2)
        self.assertEqual(self.launches, [1])
        proofs = self.wire.findings_wire_proofs()
        self.assertEqual(len(proofs), 2)
        for index, tool, proof in zip((1, 2), findings.TOOLS, proofs, strict=True):
            request, reply, completion = self.frames[index]
            self.assertEqual(proof, {'call_id': f'call-{index}', 'tool': tool, 'request_id': index,
                                    'request_sha256': sha256(request).hexdigest(), 'reply_sha256': sha256(reply).hexdigest(),
                                    'completion_sha256': sha256(completion).hexdigest()})

    def test_disallowed_command_blocks_report_with_verified_command_and_poll(self):
        denied = self.callback(1, findings.EXEC_COMMAND, {'argv': ['nl', '-ba', 'README.md']})
        command = self.callback(2, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        poll = self.callback(3, findings.WRITE_STDIN, {'call_id': 'call-2', 'chars': ''})
        self.complete_turn()
        self.assertFalse(denied['success'])
        self.assertEqual(command, poll)
        self.assertEqual(self.launches, [2])
        self.assertTrue(command['success'])
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-command-admission-refused'):
            self.wire.findings_transcript()

        rejected_call = self.wire.qualified_tool_evidence.calls['thread', 'turn', 'call-1']
        request, reply, completion = self.frames[1]
        self.assertEqual((rejected_call.request_sha256, rejected_call.reply_sha256, rejected_call.completion_sha256),
                         tuple(sha256(raw).hexdigest() for raw in (request, reply, completion)))
        rejected_call.completion_sha256 = None
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-transcript-incomplete'):
            self.wire.findings_transcript()

    def test_settled_output_limit_charges_budget_without_adding_transcript_evidence(self):
        self.wire._findings_cap = 2
        run = self.wire.factory.containment.run_findings_command

        def run_with_output_limit(pending):
            result = self.command_result(pending)
            if pending.request_id == 1:
                raise findings.FindingsSettledOutputLimitRefused()
            return result

        run.side_effect = run_with_output_limit
        clipped = self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'large.txt']})
        command = self.callback(2, findings.EXEC_COMMAND, {'argv': ['head', '-n', '1', 'large.txt']})
        self.complete_turn()
        self.assertEqual(clipped, {'contentItems': [{'type': 'inputText', 'text': 'Read-only command or poll refused.'}],
                                   'success': False})
        self.assertEqual(self.launches, [1, 2])
        self.assertEqual(self.wire.findings_command_count, 2)
        self.assertEqual(self.wire.factory.ack_findings_tool.call_count, 2)
        self.assertEqual(self.wire.findings_transcript(), [json.loads(command['contentItems'][0]['text'])])
        self.assertEqual([proof['request_id'] for proof in self.wire.findings_wire_proofs()], [2])
        clipped_call = self.wire.qualified_tool_evidence.calls['thread', 'turn', 'call-1']
        clipped_call.reply = False, 'Different response.'
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-transcript-incomplete'):
            self.wire.findings_wire_proofs()

    def test_cancel_or_observed_terminal_before_release_keeps_gate_closed(self):
        pending, _, _, _ = self.take_callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        wire = self.wire
        self.begin(pending)
        wire._findings_call(pending).findings_charged = True
        wire.claim_findings_launch(pending)
        wire.terminal = 'completed'
        gate = Mock()
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-command-launch-custody'):
            wire.release_findings_gate(pending, wire.factory.limits.deadline, gate)
        wire.terminal = None
        wire.requests.cancel_turn('thread', 'turn')
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'callback-no-longer-pending'):
            wire.release_findings_gate(pending, wire.factory.limits.deadline, gate)
        gate.assert_not_called()

    def test_over_budget_is_refused_before_second_spawn(self):
        first = self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        refused = self.callback(2, findings.EXEC_COMMAND, {'argv': ['cat', 'other.md']})
        self.assertFalse(refused['success'])
        self.wire.factory.containment.run_findings_command.assert_called_once()
        self.complete_turn()
        self.assertEqual(self.wire.findings_transcript(), [json.loads(first['contentItems'][0]['text'])])
        self.assertEqual(self.wire.findings_command_count, 1)
        self.assertEqual([proof['request_id'] for proof in self.wire.findings_wire_proofs()], [1])
        rejected_call = self.wire.qualified_tool_evidence.calls['thread', 'turn', 'call-2']
        request, reply, completion = self.frames[2]
        self.assertEqual((rejected_call.request_sha256, rejected_call.reply_sha256, rejected_call.completion_sha256),
                         tuple(sha256(raw).hexdigest() for raw in (request, reply, completion)))

    def test_write_and_unsafe_shell_attempts_refuse_without_launch(self):
        refused = self.callback(1, findings.EXEC_COMMAND, {'argv': ['touch', 'README.md']})
        self.assertFalse(refused['success'])
        refused = self.callback(2, findings.EXEC_COMMAND, {'argv': ['sh', '-c', 'pwd && curl https://example.invalid']})
        self.assertFalse(refused['success'])
        self.wire.factory.containment.run_findings_command.assert_not_called()
        self.complete_turn()
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-command-admission-refused'):
            self.wire.findings_transcript()

    def test_unsafe_poll_refuses_after_verified_command(self):
        command = self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        refused = self.callback(2, findings.WRITE_STDIN, {'call_id': 'call-1', 'chars': 'unexpected input'})
        self.assertTrue(command['success'])
        self.assertFalse(refused['success'])
        self.wire.factory.begin_findings_tool.assert_called_once()
        self.complete_turn()
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-command-admission-refused'):
            self.wire.findings_transcript()

    def test_outbound_refusal_never_returns_worker_bytes(self):
        self.wire.factory.containment.run_findings_command.side_effect = OutboundRefused('private bytes')
        refused = self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        self.assertFalse(refused['success'])
        self.assertEqual(refused['contentItems'], [{'type': 'inputText', 'text': 'Read-only command or poll refused.'}])
        self.assertTrue(all(call.findings_result is None for call in self.wire.qualified_tool_evidence.calls.values()))
        self.complete_turn()
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-command-output-screening'):
            self.wire.findings_transcript()

    def test_no_command_can_produce_an_empty_transcript(self):
        self.complete_turn()
        self.assertEqual(self.wire.findings_transcript(), [])

    def test_unregistered_command_notification_or_oversize_final_is_refused(self):
        params = {'threadId': 'thread', 'turnId': 'turn', 'item': {'type': 'commandExecution', 'id': 'builtin'}}
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'unregistered-findings-tool'):
            self.wire._observe_notification({'method': 'item/started', 'params': params})
        params['item'].update(type='agentMessage', phase='final_answer', text='x' * 16384)
        message = {'method': 'item/completed', 'params': params}
        self.assertIsInstance(self.wire._classify_ingress(message), protocol_frames.Notification)
        params['item']['text'] += 'x'
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-report-byte-limit'):
            self.wire._classify_ingress(message)


if __name__ == '__main__':
    unittest.main()
