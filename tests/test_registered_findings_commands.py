"""Offline coverage for the registered findings command and original wire custody."""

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

from cwo_core import protocol_frames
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


class FindingsCommandTests(unittest.TestCase):
    def test_named_profile_registers_the_exact_read_only_callbacks(self):
        selectors = config.thread_start_selectors('/fixture', ('gpt-6-luna', 'high', 'default'), findings_mode=True)
        self.assertEqual(selectors['permissions'], config.PROFILE)
        self.assertEqual([tool['name'] for tool in selectors['dynamicTools'][0]['tools']], list(findings.TOOLS))
        with self.assertRaises(config.PoolContainmentError):
            config.thread_start_selectors('/fixture', ('gpt-6-luna', 'high', 'default'), findings_mode=True, patch_mode=True)

    def test_only_literal_repository_argv_and_empty_readback_are_allowed(self):
        with TemporaryDirectory() as root:
            worktree = Path(root).resolve()
            command = findings.command_arguments({'argv': ['rg', '-F', 'a; b', 'README.md']}, worktree)
            self.assertEqual(command.argv, ('/usr/bin/rg', '--no-config', '--color', 'never', '-F', '--', 'a; b', 'README.md'))
            self.assertEqual(command.display, "rg -F 'a; b' README.md")
            for args in (['touch', 'README.md'], ['sh', '-c', 'cat README.md'], ['cat', '../other'],
                         ['cat', '/outside'], ['git', 'status', '--output=README.md'], ['git', 'config', 'key', 'value']):
                with self.subTest(args=args), self.assertRaises(findings.FindingsCommandRefused):
                    findings.command_arguments({'argv': args}, worktree)
        self.assertEqual(findings.poll_call_id({'call_id': 'call', 'chars': ''}), 'call')
        with self.assertRaises(findings.FindingsCommandRefused):
            findings.poll_call_id({'call_id': 'call', 'chars': 'input'})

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
        wire._findings_cap, wire._findings_refused = 1, False
        wire.requests = RegisteredServerRequests(wire)
        wire.qualified_tool_evidence = QualifiedToolEvidence(wire)
        writer = SimpleNamespace(descriptor=pipe_write, flush=Mock(), _lock=Lock())
        wire.process = SimpleNamespace(stdin=writer, poll=lambda: None)
        limits = SimpleNamespace(deadline=monotonic() + 5, _condition=Condition(), _tools={},
                                 _findings_tool_key=lambda child, _thread, _turn, req: (child, req))
        wire.factory = SimpleNamespace(
            containment=SimpleNamespace(host=SimpleNamespace(worker=Path(scratch.name).resolve()),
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
        self.assertEqual(transcript, {key: value for key, value in output.items() if key != 'output'})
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

    def test_over_budget_is_refused_before_second_spawn_and_blocks_report(self):
        self.callback(1, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        refused = self.callback(2, findings.EXEC_COMMAND, {'argv': ['cat', 'other.md']})
        self.assertFalse(refused['success'])
        self.wire.factory.containment.run_findings_command.assert_called_once()
        self.complete_turn()
        with self.assertRaisesRegex(PoolQualificationAdapterError, 'findings-transcript-unavailable'):
            self.wire.findings_transcript()

    def test_write_attempt_and_outbound_refusal_never_return_worker_bytes(self):
        refused = self.callback(1, findings.EXEC_COMMAND, {'argv': ['touch', 'README.md']})
        self.assertFalse(refused['success'])
        self.wire.factory.containment.run_findings_command.assert_not_called()
        self.wire.factory.containment.run_findings_command.side_effect = OutboundRefused('private bytes')
        refused = self.callback(2, findings.EXEC_COMMAND, {'argv': ['cat', 'README.md']})
        self.assertFalse(refused['success'])
        self.assertEqual(refused['contentItems'], [{'type': 'inputText', 'text': 'Read-only command or poll refused.'}])
        self.assertTrue(all(call.findings_result is None for call in self.wire.qualified_tool_evidence.calls.values()))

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
