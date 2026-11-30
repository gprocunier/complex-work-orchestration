"""Execution witnesses for accepted read-only tools."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

from cwo_core import ownership_producer
from cwo_core.supervision import registered_findings_commands as findings
from cwo_core.supervision import registered_pool_containment as containment
from cwo_core.supervision.registered_containment_observations import _launcher_argv
from cwo_core.worker_findings import validate_findings_report


_SOURCE = b'print("2")\n'
_RUNTIME = {'launcher': '/usr/bin/bwrap', 'validator': str(Path('/usr/bin/python3').resolve())}
_SCOPE = {'purpose': 'count labels', 'path': 'count.py', 'argv': ['labels.tsv'],
          'self_check': {'argv': ['--sample'], 'stdout': '2\n'}, 'command_count_cap': 2,
          'result': 'host', 'script_sha256': sha256(_SOURCE).hexdigest()}


class ToolHandoffExecutionTests(unittest.TestCase):
    def test_maximum_accepted_script_fits_owned_launcher_scope(self):
        source = _SOURCE + b'#' + b' ' * (findings.MAX_TOOL_BYTES - len(_SOURCE) - 1)
        digest = sha256(source).hexdigest()
        scope = {**_SCOPE, 'script_sha256': digest, 'argv': ['labels with spaces.tsv', '', '日本語']}
        tool = findings.PinnedTool(scope, source)
        launcher = _RUNTIME['launcher']
        workspace = '/assigned/worktree'
        for phase, approved in (('check', scope['self_check']['argv']), ('run', scope['argv'])):
            command = tool.command(tool.arguments(phase), _RUNTIME['validator'])
            bootstrap = findings.bootstrap_command(_RUNTIME['validator'], list(command.argv), scripted=command.scripted)
            argv = _launcher_argv(launcher, 3, bootstrap)
            self.assertEqual(ownership_producer._freeze('worker-1-tool', argv, workspace, launcher),
                             ('worker-1-tool', tuple(argv), workspace))
            source_parts = command.argv[7:-1 - len(approved)]
            self.assertEqual(command.argv[6], str(len(source_parts)))
            self.assertEqual(sha256(b64decode(''.join(source_parts), validate=True)).hexdigest(), digest)
            self.assertEqual(argv[-1 - len(approved):], [scope['path'], *approved])
            tool.observe(findings.screened_result(phase, command, 0, b'2\n'))
        self.assertEqual(tool.receipt()['script_sha256'], digest)

    def test_accepts_only_the_pinned_bytes_and_exact_ordered_commands(self):
        with self.assertRaisesRegex(findings.FindingsCommandRefused, 'digest'):
            findings.PinnedTool(_SCOPE, _SOURCE + b' ')
        tool = findings.PinnedTool(_SCOPE, _SOURCE)
        for argv in (['count.py'], ['python', 'count.py'], ['count.py', '--self-check', '--extra']):
            with self.subTest(argv=argv), self.assertRaises(findings.FindingsCommandRefused):
                tool.command({'argv': argv}, '/pinned/python')
        command = tool.command({'argv': ['count.py', '--self-check']}, '/pinned/python')
        self.assertEqual(command.argv[-1], '--sample')
        self.assertEqual(command.display, 'count.py --self-check')
        tool.observe(findings.screened_result('check', command, 0, b'2\n'))
        run = tool.command({'argv': ['count.py']}, '/pinned/python')
        self.assertEqual(run.argv[-1], 'labels.tsv')
        self.assertEqual(command.argv[:-1], run.argv[:-1])
        tool.observe(findings.screened_result('run', run, 0, b'42\n'))
        self.assertEqual([row['output'] for row in tool.receipt()['observations']], ['2\n', '42\n'])
        with self.assertRaises(findings.FindingsCommandRefused):
            tool.command({'argv': ['count.py']}, '/pinned/python')

    def test_failed_self_check_refuses_productive_launch(self):
        for code, output in ((0, b'wrong\n'), (1, b'2\n')):
            with self.subTest(code=code):
                tool = findings.PinnedTool(_SCOPE, _SOURCE)
                command = tool.command({'argv': ['count.py', '--self-check']}, '/pinned/python')
                with self.assertRaisesRegex(findings.FindingsCommandRefused, 'self-check'):
                    tool.observe(findings.screened_result('check', command, code, output))
                with self.assertRaises(findings.FindingsCommandRefused):
                    tool.command({'argv': ['count.py']}, '/pinned/python')
                with self.assertRaises(findings.FindingsCommandRefused):
                    tool.receipt()

    def test_retirement_refuses_original_gate(self):
        authority = Mock(side_effect=ValueError('retired'))
        tool = findings.PinnedTool(_SCOPE, _SOURCE, release=authority)
        gate = Mock()
        with self.assertRaisesRegex(findings.FindingsCommandRefused, 'gate was refused'):
            tool.release(gate)
        authority.assert_called_once_with(gate)
        gate.assert_not_called()

    def test_report_and_raw_tool_output_bind_to_both_observed_commands(self):
        tool = findings.PinnedTool(_SCOPE, _SOURCE)
        for phase, raw in (('check', b'2\n'), ('run', b'42\n')):
            command = tool.command(tool.arguments(phase), '/pinned/python')
            tool.observe(findings.screened_result(phase, command, 0, raw))
        evidence = tool.receipt()
        transcript = [{key: value for key, value in row.items() if key != 'output'} for row in evidence['observations']]
        citations = [{key: value for key, value in row.items() if key != 'exit_code'} for row in transcript]
        answer = {'version': 1, 'findings': [{'claim': 'The check passed and the count is 42.',
                                             'confidence': 'high', 'evidence': citations}]}
        report = validate_findings_report(json.dumps(answer), transcript, command_budget=2)
        findings.verify_tool_receipt(evidence, _SCOPE, report)
        evidence['observations'][1]['output'] = '43\n'
        with self.assertRaisesRegex(findings.FindingsCommandRefused, 'original self-check and tool output'):
            findings.verify_tool_receipt(evidence, _SCOPE, report)

    def test_host_entry_runs_both_phases_without_creating_a_worker(self):
        def observe(lifetime, command, call_id):
            self.assertIsNone(lifetime.factory.server)
            self.assertFalse(lifetime._provider_network_selected())
            self.assertIsNone(lifetime._managed_mount())
            lifetime._release_readonly_gate(Mock())
            raw = b'2\n' if command.display.endswith('--self-check') else b'42\n'
            return findings.screened_result(call_id, command, 0, raw)

        release = Mock(side_effect=lambda _phase, gate: gate())
        with patch.object(containment, 'PoolWorkerContainment') as worker, patch.object(
            containment._FindingsLifetime, 'execute', autospec=True, side_effect=observe,
        ):
            receipt = containment.run_host_tool(
                worktree=Path('/assigned/worktree'), tool=findings.PinnedTool(_SCOPE, _SOURCE),
                spec={'validator': '/pinned/python'}, operation_id='approved-run', deadline=monotonic() + 5,
                protected_roots=(), require_current=Mock(), release_gate=release, record=Mock(),
            )
        worker.assert_not_called()
        self.assertEqual([row.args[0] for row in release.call_args_list], ['check', 'run'])
        self.assertEqual(receipt['script_sha256'], _SCOPE['script_sha256'])
        self.assertEqual([row['exit_code'] for row in receipt['observations']], [0, 0])

    @unittest.skipUnless(Path('/usr/bin/bwrap').is_file(), 'Bubblewrap is required for the host tool witness')
    def test_real_host_tool_uses_only_read_only_credential_free_mounts(self):
        source = b'''import os, sys
from pathlib import Path
assert os.getenv("CODEX_HOME") is None
assert not Path(sys.argv[2]).exists()
try:
    Path("unexpected-write.txt").write_text("fixture")
except OSError:
    print(2 if sys.argv[1] == "--sample" else Path(sys.argv[1]).read_text().count("\\n"))
else:
    raise AssertionError("checkout was writable")
'''
        source += b'#' + b' ' * (findings.MAX_TOOL_BYTES - len(source) - 1)
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            worktree, private = root / 'input', root / 'controller'
            (worktree / '.git').mkdir(parents=True)
            private.mkdir()
            (worktree / 'labels.tsv').write_text('one\ntwo\nthree\n', encoding='utf-8')
            scope = {**_SCOPE, 'script_sha256': sha256(source).hexdigest(), 'argv': ['labels.tsv', str(private)],
                     'self_check': {'argv': ['--sample', str(private)], 'stdout': '2\n'}}
            record = Mock()
            tool = findings.PinnedTool(scope, source)
            receipt = containment.run_host_tool(
                worktree=worktree, tool=tool, spec=_RUNTIME,
                operation_id='host-tool-witness', deadline=monotonic() + 12, protected_roots=(private,),
                require_current=Mock(), release_gate=lambda _phase, gate: gate(), record=record,
            )
            self.assertEqual(receipt['script_sha256'], scope['script_sha256'])
            self.assertEqual([row['output'] for row in receipt['observations']], ['2\n', '3\n'])
            self.assertFalse((worktree / 'unexpected-write.txt').exists())
            self.assertEqual([call.args[0] for call in record.call_args_list],
                             ['findings-command-contained', 'tool-terminated'] * 2)
            for call in record.call_args_list[::2]:
                facts = call.args[1]
                self.assertTrue(facts['worktree_readonly'])
                self.assertEqual((facts['network'], facts['managed_login_projection']), ('isolated', False))

    @unittest.skipUnless(Path('/usr/bin/bwrap').is_file(), 'Bubblewrap is required for the host tool witness')
    def test_host_tool_timeout_settles_namespace_before_refusal(self):
        source = b'import os, time\nos.fork()\ntime.sleep(20)\n'
        scope = {**_SCOPE, 'script_sha256': sha256(source).hexdigest()}
        with TemporaryDirectory() as temp, patch.object(findings, 'COMMAND_SECONDS', 1):
            worktree = Path(temp).resolve()
            (worktree / '.git').mkdir()
            record = Mock()
            with self.assertRaisesRegex(findings.FindingsCommandRefused, 'deadline exceeded'):
                containment.run_host_tool(
                    worktree=worktree, tool=findings.PinnedTool(scope, source),
                    spec=_RUNTIME,
                    operation_id='host-tool-timeout', deadline=monotonic() + 5, protected_roots=(),
                    require_current=Mock(), release_gate=lambda _phase, gate: gate(), record=record,
                )
            self.assertEqual([(call.args[0], call.args[1]['phase']) for call in record.call_args_list],
                             [('findings-command-contained', 'check'), ('tool-terminated', 'check')])

    @unittest.skipUnless(Path('/usr/bin/bwrap').is_file(), 'Bubblewrap is required for the host tool witness')
    def test_expected_sample_printed_only_on_stderr_refuses(self):
        source = b'import sys\nprint(2, file=sys.stderr)\n'
        scope = {**_SCOPE, 'script_sha256': sha256(source).hexdigest()}
        terminate_monitor = containment._FindingsLifetime._terminate_monitor

        def require_observed_exit(lifetime):
            self.assertTrue(lifetime.birth.exit_confirmed)
            return terminate_monitor(lifetime)

        with (TemporaryDirectory() as temp,
              patch.object(containment._FindingsLifetime, '_terminate_monitor', require_observed_exit)):
            worktree = Path(temp).resolve()
            (worktree / '.git').mkdir()
            release = Mock(side_effect=lambda _phase, gate: gate())
            with self.assertRaisesRegex(findings.FindingsCommandRefused, 'diagnostic on stderr'):
                containment.run_host_tool(
                    worktree=worktree, tool=findings.PinnedTool(scope, source),
                    spec=_RUNTIME,
                    operation_id='host-tool-stderr', deadline=monotonic() + 5, protected_roots=(),
                    require_current=Mock(), release_gate=release, record=Mock(),
                )
            self.assertEqual([call.args[0] for call in release.call_args_list], ['check'])
