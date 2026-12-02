"""Original registered caller through the selected finite fake-server tool route."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Callable, NamedTuple
import unittest
from unittest.mock import patch
from uuid import uuid4

from tests import test_registered_n1_factory as family
from tests.test_registered_finite_input import ToolLines
import registered_finite_input as gate_module
import registered_finite_tool_calls as finite_tools
import run_native_pool_live_canaries as live
from cwo_core import protocol_frames as protocol
from cwo_core.supervision import live_thread as LIVE_THREAD
from cwo_core.supervision.transport import app_server as TRANSPORT


class ReplyPublicationRow(NamedTuple):
    original_id: str
    exceptional: bool


class SelectedFlowRow(NamedTuple):
    original_id: str
    oracle: Callable[[], None]


def _fixture_poll_ticket_clock(factory):
    from tests.test_finite_fixture_progress_acknowledgment import original_poll_ticket_clock

    return original_poll_ticket_clock(lambda: getattr(factory.server, 'finite_tools', None))


def _note_original_poll_refusal(factory, failure):
    """Keep the first recorded poll refusal alongside the worker exception."""
    add_note = family.runtime.admission.ledger_api.add_failure_note
    try:
        directory = factory.records / 'transport-observations'
        for path in sorted(directory.glob('observation-*.json'))[:256]:
            with path.open('rb') as stream:
                row = json.loads(stream.read(16384))
            if row['stage'] == 'finite-tool-refusal' and row['observation']['call'] == 'EXAMPLE-poll-call':
                observed = row['observation']
                add_note(failure, 'Original finite poll refusal: '
                         + str(observed['reason'])[:100] + ': ' + str(observed['message'])[:512])
                break
    except Exception:
        add_note(failure, 'Original finite poll refusal observation unavailable.')


def _note_typed_startup_failure(factory, failure):
    """One bounded observation after original cleanup; never execution authority."""
    def exception(error):
        if error is None:
            return None
        try:
            reason = str(error)[:512]
        except BaseException:
            reason = 'unavailable'
        trace, cursor = [], error.__traceback__
        while cursor is not None and len(trace) < 8:
            code = cursor.tb_frame.f_code
            trace.append({'file': os.path.basename(code.co_filename)[:96],
                          'function': code.co_name[:128], 'line': cursor.tb_lineno})
            cursor = cursor.tb_next
        return {'type': (type(error).__module__ + '.' + type(error).__qualname__)[:128],
                'reason': reason, 'trace': trace, 'trace_omitted': cursor is not None}

    server, adapter = getattr(factory, 'server', None), getattr(factory, 'adapter', None)
    producer = getattr(server, 'finite_tools', None)
    lifecycle = getattr(getattr(server, 'finite_input', None), 'lifecycle', None)
    queued = getattr(getattr(server, '_tool_queue', None), 'queue', None)
    seen = getattr(server, '_request_ids', ())
    detail = {'capture': 'post-original-factory-cleanup; best-effort-nonblocking',
        'worker': exception(failure), 'transport': exception(getattr(server, 'transport_failure', None)),
        'request_ids': [{'type': 'builtins.int', 'value': 7, 'observed': (int, 7) in seen},
                        {'type': 'builtins.str', 'value': '7', 'observed': (str, '7') in seen}],
        'check_count': getattr(adapter, 'check_count', None),
        'queued': None if queued is None else len(queued),
        'inflight': getattr(producer, 'inflight', None) is not None,
        'producer': getattr(producer, 'state', None), 'phase': getattr(lifecycle, 'phase', None)}
    for name in ('producer', 'phase'):
        value = detail[name]
        detail[name] = value[:80] if type(value) is str else None
    prefix = 'Native startup failure: '
    encoded = json.dumps(detail, sort_keys=True)
    if len(prefix) + len(encoded) > 16384:
        for name in ('worker', 'transport'):
            if detail[name] is not None:
                detail[name].update(trace=[], trace_omitted=True)
        encoded = json.dumps(detail, sort_keys=True)
    if len(prefix) + len(encoded) > 16384:
        raise ValueError('The startup diagnostic exceeded its fixed bound.')
    family.runtime.admission.ledger_api.add_failure_note(failure, prefix + encoded)


class DynamicRpcProcess(family.RpcProcess):
    command_call_id = 'EXAMPLE-command-call'

    @property
    def command_request_id(self):
        return getattr(self.case, 'command_request_id', 'EXAMPLE-request-EXAMPLE-command-call')

    def __init__(self, process, case, validator=False):
        super().__init__(process, case, validator=validator)
        self.is_tool = not validator and bool(case.test.spawned)
        if self.is_tool:
            self.stdout = ToolLines(process=self.process)
            self.stdout.put(family.runtime._READY)
            read, write = os.pipe()
            os.set_blocking(read, False)
            self.stdin = os.fdopen(write, 'wb', buffering=0)
            case.tool_stream, case.tool_read = self.stdout, read
            case.test.addCleanup(self.stdout.close)
            case.test.addCleanup(os.close, read)
            case.test.addCleanup(self.stdin.close)
            bootstrap = threading.Thread(target=self._tool_bootstrap, args=(read,), daemon=True)
            bootstrap.start()
            case.test.addCleanup(family.finish_worker, case.test, bootstrap, join_seconds=2)

    def _tool_bootstrap(self, descriptor):
        deadline = time.monotonic() + 5
        while self.process.alive and time.monotonic() < deadline:
            if not family.runtime.select.select([descriptor], [], [], .05)[0]:
                continue
            gate = os.read(descriptor, 1)
            if not gate:
                return
            self.case.test.assertEqual(gate, b'1')
            self._perform_tool_effect()
            self.bootstrap_released.set()
            self.stdout.put('' if getattr(self.case, 'command_eof', False)
                            or getattr(self.case, 'command_no_output', False)
                            else getattr(self.case, 'command_output', 'EXAMPLE finite command output\n'))
            return

    def _perform_tool_effect(self):
        pass

    def result(self, method, params):
        response = super().result(method, params)
        if not self.process.alive:
            return response
        if method == 'turn/start' and getattr(self.case, 'materialize_on_turn_start', False):
            scenario = self.case.scenario
            scenario.set_boundary('valid')
            records = [json.loads(line) for line in scenario.path.read_text().splitlines()]
            for record in records:
                if record['type'] == 'turn_context':
                    record['payload'].update(model=self.case.spec['model'],
                                             effort=self.case.spec['effort'])
            scenario.path.write_text(''.join(json.dumps(record) + '\n' for record in records))
        if method == 'thread/start':
            if self.case.spec['finite_tool_mode'] != 'captured-host-tools':
                return response
            tools = []
            for item in params['dynamicTools']:
                tools.append({'type': item['type'], 'name': item['name'],
                              'description': item['description'], 'parameters': item['inputSchema']})
            self.case.test.assertEqual(tools, finite_tools._response_tools())
            capture = {'start': params, 'response': response,
                       'request': {'model': params['model'], 'tools': tools}}
            if getattr(self.case, 'catalog_drift', False):
                capture['request']['tools'].append({'name': 'write_stdin'})
            path = self.case.home / 'finite-tool-capture.json'
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
                json.dump(capture, stream)
                stream.flush()
                os.fsync(stream.fileno())
        return response

    def complete(self):
        if not self.process.alive:
            return
        if not getattr(self.case, 'materialize_on_turn_start', False):
            return super().complete()
        scenario = self.case.scenario
        with patch.object(scenario, 'set_boundary', lambda _kind: None):
            scenario.complete_turn()
        self.pending = None

    def progress_wait_armed(self):
        armed = super().progress_wait_armed()
        if not armed or not getattr(self.case, 'allow_original_turn_response', False):
            return armed
        server = self.case.factory.server
        request_id = self.turn_start_request_id
        # The reader retires the observer when it queues the response.
        # Leave that response available to the original caller.
        return (request_id not in server._pending_turn_start_response_observers
                and request_id not in server._responses)

    def approve(self):
        if not self.process.alive:
            return
        scenario = self.case.scenario
        if hasattr(self.case, 'command_prepared'):
            self.case.command_prepared.set()
            family.wait_for_release(self.case.test, self.case.command_release, 5)
        if getattr(self.case, 'short_command_deadline', False):
            pending = self.case.factory.server._tool_queue
            original_put = pending.put_nowait
            pending.put_nowait = lambda entry: original_put((entry[0], time.monotonic() + .05))
            self.case.test.addCleanup(setattr, pending, 'put_nowait', original_put)
        self._send_tool(self.command_call_id, getattr(self.case, 'command_tool', 'finite_command'),
                        {'command': self.case.spec['command']}, scenario)
        if getattr(self.case, 'flood_tool_queue', False):
            self.case.flood_ready.wait(5)
            for index in range(9):
                self._send_tool('EXAMPLE-extra-' + str(index), 'finite_poll',
                                {'commandCallId': 'EXAMPLE-command-call', 'chars': ''}, scenario)

    def _send_tool(self, call, tool, arguments, scenario):
        # A held callback can outlive child containment. Recheck each frame
        # under the stream's enqueue/close lock, retaining live-child errors.
        if not self.process.alive:
            return
        item = {'id': call, 'type': 'dynamicToolCall', 'status': 'inProgress',
                'tool': tool, 'namespace': None, 'arguments': arguments}
        if self.stdout.put({'method': 'item/started', 'params': {
                'threadId': scenario.thread_id, 'turnId': scenario.turn_id, 'item': item}},
                process=self.process) is False:
            return
        request_id = self.command_request_id if call == self.command_call_id else 'EXAMPLE-request-' + call
        if call == 'EXAMPLE-command-call' and (getattr(self.case, 'colliding_permission_before_command', False)
                                               or getattr(self.case, 'typed_distinct_request_ids', False)):
            permission_id = 7 if getattr(self.case, 'typed_distinct_request_ids', False) else request_id
            if self.stdout.put({'id': permission_id,
                                    'method': protocol.PERMISSIONS, 'params': {
                    'threadId': scenario.thread_id, 'turnId': scenario.turn_id, 'itemId': call,
                    'startedAtMs': 1000, 'cwd': 'EXAMPLE-cwd',
                    'permissions': {'network': {'enabled': True}}}}, process=self.process) is False:
                return
        if self.stdout.put({'id': request_id, 'method': 'item/tool/call', 'params': {
                'threadId': scenario.thread_id,
                'turnId': ('EXAMPLE-wrong-turn' if call == 'EXAMPLE-poll-call'
                           and getattr(self.case, 'poll_wrong_turn', False) else scenario.turn_id),
                'callId': call, 'tool': tool, 'arguments': arguments}}, process=self.process) is False:
            return
        if call == 'EXAMPLE-command-call' and getattr(self.case, 'colliding_permission_after_command', False):
            self.stdout.put({'id': request_id,
                             'method': protocol.PERMISSIONS, 'params': {
                'threadId': scenario.thread_id, 'turnId': scenario.turn_id, 'itemId': call,
                'startedAtMs': 1000, 'cwd': 'EXAMPLE-cwd',
                'permissions': {'network': {'enabled': True}}}}, process=self.process)

    def receive(self, message):
        if self.is_tool or 'method' in message:
            return super().receive(message)
        super().receive(message)
        if not self.process.alive:
            return
        if message.get('id') == self.command_request_id:
            if message.get('result', {}).get('success') is not True:
                return
            scenario = self.case.scenario
            if getattr(self.case, 'reused_id_after_command_answer', False):
                self.stdout.put({'id': message['id'], 'method': protocol.PERMISSIONS,
                                 'params': {'threadId': scenario.thread_id, 'turnId': scenario.turn_id,
                                            'itemId': 'EXAMPLE-command-call', 'startedAtMs': 1000,
                                            'cwd': 'EXAMPLE-cwd',
                                            'permissions': {'network': {'enabled': True}}}})
                return
            if getattr(self.case, 'tool_exit_before_completion', None) is not None:
                tool = self.case.test.spawned[1]
                tool.returncode = self.case.tool_exit_before_completion
                tool.process.alive = False
                self.case.tool_stream.put('')
            if not getattr(self.case, 'poll_before_command_completed', False):
                self._emit_command_completion(message)
                if hasattr(self.case, 'completion_emitted'):
                    self.case.completion_emitted.set()
            if getattr(self.case, 'tool_eof_after_command', False):
                self.case.tool_stream.put('')
            elif getattr(self.case, 'tool_swap_after_command', False):
                substitute = ToolLines()
                self.case.test.addCleanup(substitute.close)
                self.case.test.spawned[1].stdout = substitute
            elif getattr(self.case, 'tool_exit_before_poll', None) is not None:
                tool = self.case.test.spawned[1]
                if hasattr(self.case, 'tool_tail_before_poll'):
                    self.case.tool_stream.put(self.case.tool_tail_before_poll)
                tool.returncode = self.case.tool_exit_before_poll
                tool.process.alive = False
                self.case.tool_stream.put('')
            elif not (getattr(self.case, 'natural_tool_exit', False)
                      or getattr(self.case, 'poll_empty_running', False)
                      or getattr(self.case, 'tool_exit_before_completion', None) is not None):
                if self.case.tool_stream.put(getattr(self.case, 'poll_output',
                                                     'EXAMPLE finite poll output\n')) is False:
                    return
            if hasattr(self.case, 'poll_prepared'):
                self.case.poll_prepared.set()
                family.wait_for_release(self.case.test, self.case.poll_release, 15)
            if getattr(self.case, 'poll_epoch_drift', False):
                self.case.factory.server.connection_epoch_sha256 = 'EXAMPLE-foreign-epoch'
            self._send_tool('EXAMPLE-poll-call', 'finite_poll',
                            {'commandCallId': self._poll_command_call_id(message),
                             'chars': getattr(self.case, 'poll_chars', '')}, scenario)
        elif message.get('id') == 'EXAMPLE-request-EXAMPLE-poll-call':
            if getattr(self.case, 'replay_poll', False):
                self.stdout.put({'id': 'EXAMPLE-replayed-poll-request', 'method': 'item/tool/call',
                                 'params': {'threadId': self.case.scenario.thread_id,
                                            'turnId': self.case.scenario.turn_id,
                                            'callId': 'EXAMPLE-poll-call', 'tool': 'finite_poll',
                                            'arguments': {'commandCallId': 'EXAMPLE-command-call', 'chars': ''}}})
                return
            if message.get('result', {}).get('success') is True:
                observed = json.loads(message['result']['contentItems'][0]['text'])
                self.case.test.assertEqual(set(observed), {'running', 'stdout'})
                self.case.test.assertIs(type(observed['running']), bool)
                self.case.test.assertIs(type(observed['stdout']), str)
                self.case.poll_observation = observed
                self.case.poll_state = 'running' if observed['running'] else 'clean-exited'
                self._emit_poll_completion(message)
                self.complete()
            elif getattr(self.case, 'complete_after_refusal', False):
                self._emit_poll_completion(message)
                self.complete()

    def _emit_command_completion(self, _message):
        scenario = self.case.scenario
        self.stdout.put({'method': 'item/completed', 'params': {
            'threadId': scenario.thread_id, 'turnId': scenario.turn_id,
            'item': {'id': self.command_call_id, 'status': 'completed'}}})

    def _emit_poll_completion(self, _message):
        pass

    def _poll_command_call_id(self, _reply):
        return self.command_call_id


class DiscoveringDynamicRpcProcess(DynamicRpcProcess):
    def __init__(self, process, case, validator=False):
        self.command_call_id = uuid4().hex
        super().__init__(process, case, validator=validator)

    @staticmethod
    def _poll_command_call_id(reply):
        text = reply['result']['contentItems'][0]['text']
        try:
            return json.loads(text)['commandCallId']
        except (ValueError, TypeError, KeyError) as failure:
            raise AssertionError('The qualification command reply did not expose its poll handle.') from failure


class NamespacedFiniteRpcProcess(DiscoveringDynamicRpcProcess):
    """Codex 0.171 direct dynamic wire and rollout driven by actual host replies."""

    def __init__(self, process, case, validator=False):
        self.started_items = {}
        self.finished_items = []
        self.rollout_ordinal = 0
        super().__init__(process, case, validator=validator)

    def _perform_tool_effect(self):
        # Model the useful command only after the original owned pipe unlocks.
        (self.case.host.worker / 'result.txt').write_bytes(family.fixtures.host_fixtures.OUTPUT)

    def _item(self, method, item):
        scenario = self.case.scenario
        return self.stdout.put({'method': method, 'params': {
            'threadId': scenario.thread_id, 'turnId': scenario.turn_id, 'item': item}}, process=self.process)

    def _append_finite_rollout(self, item):
        scenario = self.case.scenario
        self.rollout_ordinal += 1
        ordinal = self.rollout_ordinal
        output = item['type'] == 'function_call_output'
        prefix = 'fco' if output else 'fc'
        item.update(id=f'{prefix}_EXAMPLE-{ordinal}',
                    id_allocation={'prefix': prefix, 'salt': 'item', 'ordinal': ordinal, 'value': ordinal},
                    internal_chat_message_metadata_passthrough={'turn_id': scenario.turn_id})
        record = {'type': 'response_item', 'ordinal': ordinal,
                  'timestamp': '2026-11-22T00:00:00.000Z', 'payload': item,
                  'metadata': {'client_authored': False}}
        if output:
            item['internal_chat_message_metadata_passthrough']['create_time'] = 1780000000.125
            record['metadata']['fallback_token_limit_override'] = 4096
        else:
            record['metadata']['user_input_order'] = 1
        with scenario.path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(record) + '\n')

    def _send_tool(self, call, tool, arguments, scenario):
        if not self.process.alive:
            return
        item = {'id': call, 'type': 'dynamicToolCall', 'status': 'inProgress',
                'tool': tool, 'namespace': 'cwo_finite', 'arguments': arguments,
                'contentItems': None, 'success': None, 'durationMs': None}
        request_id = self.command_request_id if call == self.command_call_id else 'EXAMPLE-request-' + call
        self.started_items[request_id] = item
        self._append_finite_rollout({'type': 'function_call', 'call_id': call,
            'name': tool, 'namespace': 'cwo_finite', 'arguments': json.dumps(arguments)})
        if self._item('item/started', item) is False:
            return
        self.stdout.put({'id': request_id, 'method': 'item/tool/call', 'params': {
            'threadId': scenario.thread_id, 'turnId': scenario.turn_id, 'callId': call,
            'namespace': getattr(self.case, 'finite_callback_namespace', 'cwo_finite'),
            'tool': tool, 'arguments': arguments}}, process=self.process)

    def _emit_finite_completion(self, message):
        if 'result' not in message:
            return
        item = self.started_items[message['id']]
        result = message['result']
        output, = result['contentItems']
        self._append_finite_rollout({'type': 'function_call_output',
            'call_id': item['id'], 'output': (getattr(self.case, 'rollout_poll_output', output['text'])
                                            if item['tool'] == 'finite_poll' else output['text'])})
        success = result['success']
        completed = dict(item, status='completed' if success else 'failed',
                         contentItems=[output], success=success, durationMs=1)
        self.finished_items.append(completed)
        if item['tool'] == 'finite_poll' and getattr(self.case, 'terminal_before_poll_item', False):
            self._emit_turn_terminal()
        if item['tool'] != 'finite_poll' or not getattr(self.case, 'projection_only_poll', False):
            self._item('item/completed', completed)

    _emit_command_completion = _emit_finite_completion
    _emit_poll_completion = _emit_finite_completion

    def _emit_turn_terminal(self):
        scenario = self.case.scenario
        self.stdout.put({'method': 'turn/completed', 'params': {'threadId': scenario.thread_id,
            'turn': {'id': scenario.turn_id, 'status': 'completed', 'items': []}}}, process=self.process)

    def complete(self):
        scenario = self.case.scenario
        if getattr(self.case, 'race_poll_completion', False):
            if getattr(self.case, 'terminal_during_poll_write', False):
                self._emit_turn_terminal()
            lifecycle = self.case.factory.server.finite_input.lifecycle
            with lifecycle.condition:
                self.case.test.assertTrue(lifecycle.condition.wait_for(
                    lambda: lifecycle.phase in {'poll-replied', 'terminal', 'fault'}, timeout=3))
        scenario.append_terminal('task_complete')
        scenario.status = 'completed'
        scenario.items = [*self.finished_items, {'type': 'agentMessage', 'text': self.case.spec['expected_token']}]
        self.pending = None


class RegisteredFiniteToolWiringTests(unittest.TestCase):
    def is_tool_execution_gate(self, descriptor, data):
        if data != b'1' or len(self.fixture.spawned) < 2:
            return False
        stream = self.fixture.spawned[1].stdin
        return not stream.closed and descriptor == stream.fileno()

    def setUp(self):
        self.fixture = family.FactoryTests(methodName='runTest')
        self.fixture.setUp()
        self.addCleanup(family.cleanup_helper, self, self.fixture)

    def wait_for_startup(self, event, worker, outcome):
        return family.wait_for_startup(self, event, worker, outcome)

    @contextmanager
    def _positive_finite_completion(self, case, *, selected_factory=None):
        """Join the original poll consumer and accept its actual terminal records."""
        if selected_factory is None:
            def selected_factory():
                return case.factory

        poll_intent_recorded = threading.Event()
        case._finite_success_consumed = threading.Event()
        self.addCleanup(case._finite_success_consumed.set)
        poll_success, settled = [], False
        original_receive = DynamicRpcProcess.receive
        original_progress = family.runtime._RegisteredServer.await_finite_progress
        original_reserve = gate_module.RegisteredFiniteInput.reserve
        command_id = getattr(case, 'command_request_id', 'EXAMPLE-request-EXAMPLE-command-call')

        def reserve(gate, *args, **kwargs):
            ticket = original_reserve(gate, *args, **kwargs)
            if gate.factory is selected_factory():
                poll_intent_recorded.set()
            return ticket

        def receive(process, message):
            factory = selected_factory()
            selected = (factory is not None and process.case is case
                        and not process.is_tool and not process.validator)
            expected = {command_id: 'command-replied',
                        'EXAMPLE-request-EXAMPLE-poll-call': 'poll-replied'}
            if (selected and message.get('id') in expected
                    and message.get('result', {}).get('success') is True
                    and not (message['id'] != command_id and getattr(case, 'race_poll_completion', False))):
                # Physical delivery precedes the writer's original authority
                # reconciliation. Do not publish the next request or terminal
                # records until that original reply bookkeeping is visible.
                lifecycle = factory.server.finite_input.lifecycle
                key = protocol._id_key(message['id'])
                self.assertTrue(lifecycle.condition.acquire(timeout=3))
                try:
                    self.assertTrue(lifecycle.condition.wait_for(
                        lambda: key not in lifecycle.pending, timeout=3))
                    self.assertEqual(lifecycle.phase, expected[message['id']])
                    self.assertIsNone(case.factory.server.transport_failure)
                finally:
                    lifecycle.condition.release()
            value = original_receive(process, message)
            if selected:
                if message.get('id') == 'EXAMPLE-request-EXAMPLE-poll-call':
                    poll_success.append(message.get('result', {}).get('success'))
                    case._finite_success_consumed.set()
            return value

        def settle(server):
            nonlocal settled
            factory = selected_factory()
            if factory is None or server.factory is not factory or settled or not poll_intent_recorded.is_set():
                return
            family.wait_for_release(self, case._finite_success_consumed, 3)
            self.assertEqual(poll_success, [True])
            boundary = factory.adapter._capture_trusted_boundary(allow_pending=False)
            self.assertEqual(boundary['terminal_event']['status'], 'completed')
            thread, _latency = server.read_thread(case.scenario.thread_id)
            self.assertEqual(thread['turns'][0]['status'], 'completed')
            settled = True

        def progress(server, **kwargs):
            # Join completion only after the original poll intent record, so
            # the join does not spend its bound on earlier decision callouts.
            settle(server)
            value = original_progress(server, **kwargs)
            settle(server)
            return value

        with patch.object(DynamicRpcProcess, 'receive', receive), \
                patch.object(family.runtime._RegisteredServer, 'await_finite_progress', progress), \
                patch.object(gate_module.RegisteredFiniteInput, 'reserve', reserve):
            yield

    @contextmanager
    def _join_selected_terminal_failure(self, factory, driver):
        """Let the original selected tool publish its fault before host cleanup."""
        server_type = family.runtime._RegisteredServer
        original_publish = server_type._publish_transport_failure
        original_health = server_type._require_healthy
        fault_observed = threading.Event()

        def publish(server, failure):
            result = original_publish(server, failure)
            if server is factory.server:
                fault_observed.set()
            return result

        def health(server):
            if server is factory.server and threading.current_thread() is driver:
                lifecycle = server.finite_input.lifecycle
                with lifecycle.condition:
                    terminal = lifecycle.phase == 'terminal'
                if terminal:
                    family.wait_for_release(self, fault_observed, 5)
            return original_health(server)

        with patch.object(server_type, '_publish_transport_failure', publish), \
                patch.object(server_type, '_require_healthy', health):
            try:
                yield fault_observed
            finally:
                fault_observed.set()

    def _run_tool_exit(self, *, output=True, status=0, pid_exited=True,
                       trailing='', close_output=True, expect_success=False, before_read=False,
                       expect_read=True):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 command_no_output=not output, natural_tool_exit=True,
                                 no_fake_scheduler=expect_success)
        factory = self.fixture.factory(case)
        original_read = os.read
        original_gate_read = gate_module.RegisteredFiniteInput.read_stdout
        observed = []
        exit_applied = False

        def apply_exit():
            nonlocal exit_applied
            tool = self.fixture.spawned[1]
            # These bytes were produced before the modeled clean exit.
            # Keep publication and the exit transition on the same guard.
            with case.tool_stream._lock:
                if trailing:
                    self.assertTrue(tool.process.alive)
                    self.assertIsNot(case.tool_stream.put(trailing), False)
                tool.returncode = status
                if close_output and not case.tool_stream.writer.closed:
                    case.tool_stream.put('')
                tool.process.alive = not pid_exited
            exit_applied = True

        def gate_read(gate, descriptor, deadline, **options):
            if not exit_applied and descriptor == case.tool_stream.fileno():
                self.assertFalse(observed)
                self.assertEqual(options['params']['tool'], 'finite_command')
                apply_exit()
            return original_gate_read(gate, descriptor, deadline, **options)

        def read(descriptor, count):
            first_stdout = (len(self.fixture.spawned) >= 2 and not observed
                            and descriptor == case.tool_stream.fileno())
            if before_read and first_stdout:
                self.assertTrue(exit_applied, 'exit must precede the first stdout read')
                self.assertEqual(factory.server.finite_input.terminal_code, 0)
            data = original_read(descriptor, count)
            if first_stdout:
                if not exit_applied:
                    apply_exit()
                observed.append(data)
            return data

        progress = self._positive_finite_completion(case) if expect_success else nullcontext()
        clock = _fixture_poll_ticket_clock(factory) if expect_success else nullcontext()
        timing = (patch.object(gate_module.RegisteredFiniteInput, 'read_stdout', gate_read)
                  if before_read else nullcontext())
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), \
                patch.object(os, 'read', side_effect=read), progress, clock, timing:
            try:
                result = factory.run()
            except BaseException as failure:
                result = failure
        if expect_success and isinstance(result, BaseException):
            try:
                _note_original_poll_refusal(factory, result)
                note = family._wrong_bytes_diagnostic(factory, result)
            except BaseException:
                pass
            else:
                family.runtime.admission.ledger_api.add_failure_note(result, 'Natural tool exit: ' + note)
            raise result
        self.assertTrue(exit_applied, 'the commanded status must be applied on the original pipe')
        expected_data = b'EXAMPLE finite command output\n' if output else b''
        expected = [expected_data] if expect_read else []
        self.assertEqual(observed, expected, 'the original tool pipe read must match the authorization')
        return case, factory, result

    def _exit_between_command_read_and_reply(self, *, trailing, close_output=True,
                                             command_output=None, no_fake_scheduler=False,
                                             qualification=False):
        mode = finite_tools.LIVE_CAPTURE_MODE if qualification else finite_tools.FAKE_CAPTURE_MODE
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode=mode, natural_tool_exit=True,
                                 qualification=qualification,
                                 no_fake_scheduler=no_fake_scheduler,
                                 **({} if command_output is None else {'command_output': command_output}))
        factory = self.fixture.factory(case)
        original = family.runtime._RegisteredServer._commit_tool_reply
        observed = []

        def commit(server, message, response, deadline, *, refusal=False):
            if (not observed and message.get('params', {}).get('tool') == 'finite_command'
                    and response.get('result', {}).get('success') is True):
                tool = self.fixture.spawned[1]
                case.tool_stream.put(trailing)
                tool.returncode = 0
                tool.process.alive = False
                if close_output:
                    case.tool_stream.put('')
                observed.append(True)
            return original(server, message, response, deadline, refusal=refusal)

        progress = self._positive_finite_completion(case) if no_fake_scheduler else nullcontext()
        rpc_type = NamespacedFiniteRpcProcess if qualification else DynamicRpcProcess
        with patch.object(family, 'RpcProcess', rpc_type), progress, \
                patch.object(family.runtime._RegisteredServer, '_commit_tool_reply', commit):
            try:
                result = factory.run()
            except BaseException as failure:
                result = failure
        self.assertEqual(observed, [True], (repr(result), repr(factory.server.transport_failure)))
        return case, factory, result

    def test_naturally_completed_tool_with_output_replies_and_polls_empty(self):
        case, factory, result = self._run_tool_exit(expect_success=True)
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.terminal_code, 0)
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\n')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertEqual(case.poll_state, 'clean-exited')
        self.assertIsNotNone(factory.issued_artifact())
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def test_naturally_completed_tool_without_output_replies_and_polls_empty(self):
        case, factory, result = self._run_tool_exit(output=False, expect_success=True)
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.terminal_code, 0)
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'], '')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertIsNotNone(factory.issued_artifact())

    def _assert_clean_exit_before_first_stdout_read(self, *, output):
        case, factory, result = self._run_tool_exit(output=output, expect_success=True, before_read=True)
        stdout = 'EXAMPLE finite command output\n' if output else ''
        attempt = result['attempt']
        gate = factory.server.finite_input
        self.assertEqual(attempt['outcome'], 'completed')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertEqual(gate.terminal_code, 0)
        self.assertTrue(gate.terminal_eof_proven)
        self.assertEqual(gate.output_bytes_seen, len(stdout.encode('utf-8')))
        self.assertEqual(gate.cleanup_phase(), 'contained')
        self.assertIs(gate.closed_lifetime.process, self.fixture.spawned[1])
        self.assertTrue(gate.closed_lifetime.termination_recorded)
        rpc = self.fixture.spawned[0]
        self.assertEqual(rpc.replies[0], {'id': rpc.command_request_id, 'result': {
            'contentItems': [{'type': 'inputText', 'text': stdout}], 'success': True}})
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertIsNotNone(factory.issued_artifact())

    def test_clean_exit_before_first_stdout_read_with_buffered_output(self):
        self._assert_clean_exit_before_first_stdout_read(output=True)

    def test_clean_exit_before_first_stdout_read_without_buffered_output(self):
        self._assert_clean_exit_before_first_stdout_read(output=False)

    def _assert_refused_exit_before_first_stdout_read(self, reason, **options):
        case, factory, result = self._run_tool_exit(before_read=True, **options)
        self.assertIsInstance(result, BaseException)
        observations = [json.loads(path.read_bytes()) for path in
                        (factory.records / 'transport-observations').glob('observation-*.json')]
        refusals = [row['observation'] for row in observations if row['stage'] == 'finite-tool-refusal']
        self.assertEqual(refusals, [{'tool': 'finite_command', 'call': 'EXAMPLE-command-call',
                                    'reason': 'FiniteInputError', 'message': reason}])
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_nonzero_exit_before_first_stdout_read_refuses_without_reading(self):
        self._assert_refused_exit_before_first_stdout_read(
            'The owned tool exited with a nonzero status.', status=7, expect_read=False)

    def test_status_without_same_handle_exit_before_first_stdout_read_refuses_without_reading(self):
        self._assert_refused_exit_before_first_stdout_read(
            'Owned process exit and retained handle disagree.', pid_exited=False, expect_read=False)

    def test_same_handle_clean_exit_before_first_stdout_read_requires_bounded_eof(self):
        self._assert_refused_exit_before_first_stdout_read(
            'Clean owned exit did not have bounded stdout EOF.', close_output=False)

    def test_natural_exit_drains_buffered_tail_before_command_reply(self):
        _case, factory, result = self._run_tool_exit(trailing='EXAMPLE buffered tail\n', expect_success=True)
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.terminal_code, 0)
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\nEXAMPLE buffered tail\n')

    def test_exit_between_initial_read_and_reply_drains_tail_atomically(self):
        case, factory, result = self._exit_between_command_read_and_reply(
            trailing='EXAMPLE late tail\n', no_fake_scheduler=True)
        self.assertIsInstance(result, dict,
            (str(result), repr(factory.server.transport_failure),
             factory.server.finite_input.lifecycle.phase,
             factory.server.finite_input.output_bytes_seen,
             len(self.fixture.spawned[0].replies)))
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\nEXAMPLE late tail\n')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertIsNotNone(factory.issued_artifact())

    def test_qualification_command_reply_keeps_poll_handle_when_draining_late_tail(self):
        case, factory, result = self._exit_between_command_read_and_reply(
            trailing='EXAMPLE late tail\n', no_fake_scheduler=True, qualification=True)
        if isinstance(result, BaseException):
            raise result
        rpc = self.fixture.spawned[0]
        command_reply = json.loads(rpc.replies[0]['result']['contentItems'][0]['text'])
        stdout = 'EXAMPLE finite command output\nEXAMPLE late tail\n'
        self.assertEqual(command_reply, {'commandCallId': rpc.command_call_id,
                                         'stdout': stdout, 'running': False})
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertEqual(factory.server.finite_input.output_bytes_seen, len(stdout.encode('utf-8')))
        self.assertEqual(result['attempt']['outcome'], 'completed')

    def test_qualification_terminal_rollout_waits_for_enqueued_poll_item(self):
        emit_item = NamespacedFiniteRpcProcess._item
        project = finite_tools.QualifiedToolEvidence._project
        held, pending = [], []

        def defer_poll_item(process, method, item):
            if method == 'item/completed' and item.get('tool') == 'finite_poll':
                held.append((process, method, item))
                return
            return emit_item(process, method, item)

        def project_terminal(evidence, thread, turn, records, receipts, terminal):
            if terminal and held:
                process, method, item = held.pop()
                call = evidence.calls[thread, turn, item['id']]
                receipt, = [row for row in receipts if row['call_id'] == item['id']]
                pending.append((item['id'], call.reply_sent, call.completed, receipt['pairing_status'] == 'paired'))
                # The original reader can accept this frame when projection releases the request lock.
                self.assertIsNot(emit_item(process, method, item), False)
            return project(evidence, thread, turn, records, receipts, terminal)

        with (patch.object(NamespacedFiniteRpcProcess, '_item', defer_poll_item),
              patch.object(finite_tools.QualifiedToolEvidence, '_project', project_terminal)):
            case, factory, result = self._exit_between_command_read_and_reply(
                trailing='EXAMPLE late tail\n', no_fake_scheduler=True, qualification=True)
        self.assertEqual(held, [])
        self.assertEqual(pending, [('EXAMPLE-poll-call', True, False, True)])
        if isinstance(result, BaseException):
            raise result
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})
        self.assertTrue(factory.server.archived)

    def test_qualification_command_envelope_remains_subject_to_atomic_reply_bound(self):
        tail = 'X' * 3880
        case, factory, result = self._exit_between_command_read_and_reply(
            trailing=tail, qualification=True)
        self.assertIsInstance(result, ValueError)
        self.assertEqual(str(factory.server.transport_failure),
                         'The finite tool reply exceeds the atomic pipe bound.')
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(factory.server.finite_input.output_bytes_seen,
                         len('EXAMPLE finite command output\n' + tail))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_failed_poll_reservation_does_not_start_success_completion_join(self):
        primary = OSError('EXAMPLE original poll intent persistence failed')
        original_fsync, failures = os.fsync, []

        def fsync(descriptor):
            path = Path(os.readlink('/proc/self/fd/' + str(descriptor)))
            if (path.parent.name == 'transport-observations'
                    and json.loads(path.read_bytes()).get('stage') == 'finite-poll-intent'):
                failures.append(primary)
                raise primary
            return original_fsync(descriptor)

        with patch.object(os, 'fsync', side_effect=fsync), \
                patch.object(family, 'wait_for_release', wraps=family.wait_for_release) as waits:
            case, factory, result = self._exit_between_command_read_and_reply(
                trailing='EXAMPLE late tail\n', no_fake_scheduler=True)
        self.assertEqual(failures, [primary])
        self.assertIs(type(result), family.runtime.native.OfflineHostError)
        self.assertIs(result.__cause__, primary)
        self.assertIs(factory.server.transport_failure, primary)
        self.assertNotIn(case._finite_success_consumed, [call.args[1] for call in waits.call_args_list])
        self.assertEqual(factory.server.finite_input.intent_reservations, {})
        self.assertTrue(all(not child.process.alive for child in self.fixture.spawned))
        self.assertTrue(all(not worker.is_alive() for worker, _ in factory.server._worker_snapshot()))
        self.assertFalse(any(reply.get('id') == 'EXAMPLE-request-EXAMPLE-poll-call'
                             and reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertIsNone(factory.token)
        with self.assertRaises(ValueError):
            factory.issued_artifact()

    def test_cumulative_stdout_bound_accepts_exact_limit_with_clean_eof(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 command_output='A' * 2500, tool_exit_before_poll=0,
                                 tool_tail_before_poll='B' * 1596)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(case.poll_observation, {'stdout': 'B' * 1596, 'running': False})
        self.assertEqual(factory.server.finite_input.output_bytes_seen, 4096)
        self.assertIsNotNone(factory.issued_artifact())

    def test_cumulative_stdout_bound_refuses_one_byte_over_on_poll(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 command_output='A' * 2500, poll_output='B' * 1597)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'A' * 2500)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies[1:]))
        self.assertEqual(factory.server.finite_input.output_bytes_seen, 4097)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_cumulative_stdout_bound_refuses_command_then_terminal_tail(self):
        case, factory, result = self._exit_between_command_read_and_reply(
            command_output='A' * 2500, trailing='B' * 2500)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(factory.server.finite_input.output_bytes_seen, 5000)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_exit_between_read_and_reply_without_eof_refuses(self):
        case, _factory, result = self._exit_between_command_read_and_reply(
            trailing='EXAMPLE late tail\n', close_output=False)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_exit_between_poll_read_and_reply_carries_final_status_and_tail(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        original = family.runtime._RegisteredServer._commit_tool_reply
        observed = []

        def commit(server, message, response, deadline, *, refusal=False):
            if (not observed and message.get('params', {}).get('tool') == 'finite_poll'
                    and response.get('result', {}).get('success') is True):
                tool = self.fixture.spawned[1]
                case.tool_stream.put('EXAMPLE late poll tail\n')
                tool.returncode = 0
                tool.process.alive = False
                case.tool_stream.put('')
                observed.append(True)
            return original(server, message, response, deadline, refusal=refusal)

        try:
            with (patch.object(family, 'RpcProcess', DynamicRpcProcess),
                  self._positive_finite_completion(case), _fixture_poll_ticket_clock(factory),
                  patch.object(family.runtime._RegisteredServer, '_commit_tool_reply', commit)):
                result = factory.run()
        except BaseException as failure:
            _note_original_poll_refusal(factory, failure)
            raise
        self.assertEqual(observed, [True])
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(case.poll_observation,
                         {'stdout': 'EXAMPLE finite poll output\nEXAMPLE late poll tail\n',
                          'running': False})
        self.assertEqual(case.poll_state, 'clean-exited')

    def test_running_reply_observation_retries_clean_exit_while_writer_waits(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools', natural_tool_exit=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        prepared = threading.Event()
        retries, result = [], []

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, result))
            gate = factory.server.finite_input
            issue = gate.issue_reply_observation
            commit = gate.commit_reply_observation

            def observed_issue(producer, message, response, deadline, frame, refusal):
                ticket = issue(producer, message, response, deadline, frame, refusal)
                if (ticket is not None and message.get('params', {}).get('tool') == 'finite_command'
                        and gate.reply_tickets[ticket].phase == 'running'):
                    prepared.set()
                return ticket

            def observed_commit(*args):
                value = commit(*args)
                if value is False:
                    retries.append(True)
                return value

            writer = factory.server.process.stdin._lock
            self.assertTrue(writer.acquire(timeout=2))
            held = True
            try:
                with patch.object(gate, 'issue_reply_observation', observed_issue), \
                        patch.object(gate, 'commit_reply_observation', observed_commit):
                    case.command_release.set()
                    self.assertTrue(prepared.wait(10))
                    tool = self.fixture.spawned[1]
                    case.tool_stream.put('EXAMPLE writer-wait tail\n')
                    tool.returncode = 0
                    tool.process.alive = False
                    case.tool_stream.put('')
                    writer.release()
                    held = False
                    worker.join(12)
            finally:
                if held:
                    writer.release()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['attempt']['outcome'], 'completed')
        self.assertTrue(retries, 'the old running ticket must lose its final fence')
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\nEXAMPLE writer-wait tail\n')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})

    def test_original_selected_flow_and_reply_ticket_oracles(self):
        """One actual selected command/poll serves both read-only oracle rows.

        The original ticket-reuse probe still runs at the real command commit;
        it is an additional refused observer call in the common positive flow.
        """
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools')
        factory = self.fixture.factory(case)
        original = gate_module.RegisteredFiniteInput.commit_reply_observation
        replayed = []
        with self.assertRaises(gate_module.FiniteInputError):
            gate_module.ReplyTicket()

        def commit(gate, *args):
            value = original(gate, *args)
            if (value is True and args[2].get('params', {}).get('tool') == 'finite_command'):
                with self.assertRaises(gate_module.FiniteInputError):
                    original(gate, *args)
                replayed.append(True)
            return value

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), \
                patch.object(gate_module.RegisteredFiniteInput, 'commit_reply_observation', commit):
            result = factory.run()

        def ticket_oracle():
            self.assertEqual(result['attempt']['outcome'], 'completed')
            self.assertEqual(replayed, [True])
            self.assertEqual(len(self.fixture.spawned[0].replies), 2)

        def pipe_oracle():
            self.assert_selected_pipe_observations(case, factory, result)

        rows = (
            SelectedFlowRow('test_original_reply_observation_is_opaque_and_one_use', ticket_oracle),
            SelectedFlowRow('test_original_selected_command_and_fresh_empty_poll_use_real_pipes',
                            pipe_oracle),
        )
        for row in rows:
            with self.subTest(original_id=row.original_id):
                row.oracle()

    def _eagain_tool_reply_terminal_order(self, negative_first):
        """The registered command reply keeps each real pipe attempt ordered."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        first_result, release_first = threading.Event(), threading.Event()
        second_written, release_second = threading.Event(), threading.Event()
        target, writes, outcomes, deadlines = {}, [], [], []
        original_write = os.write
        original_commit = gate_module.RegisteredFiniteInput.commit_reply_observation

        def atomic(descriptor, data):
            frame = bytes(data)
            if (descriptor == target.get('fd') and b'"success":true' in frame
                    and b'EXAMPLE-request-EXAMPLE-command-call' in frame):
                writes.append(frame)
                if len(writes) == 1:
                    raise BlockingIOError('EXAMPLE confirmed no-byte tool reply EAGAIN')
                count = original_write(descriptor, data)
                if len(writes) == 2:
                    second_written.set()
                    release_second.wait(3)
                return count
            return original_write(descriptor, data)

        def commit(gate, ticket, producer, message, response, deadline,
                   frame, writer, refusal):
            if (message.get('params', {}).get('tool') == 'finite_command'
                    and response.get('result', {}).get('success') is True):
                deadlines.append(deadline)
            value = original_commit(gate, ticket, producer, message, response,
                                    deadline, frame, writer, refusal)
            if (value is False and not first_result.is_set()
                    and message.get('params', {}).get('tool') == 'finite_command'
                    and response.get('result', {}).get('success') is True):
                first_result.set()
                if negative_first:
                    release_first.wait(3)
            return value

        def run():
            try:
                outcomes.append(factory.run())
            except BaseException as failure:
                outcomes.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, 'commit_reply_observation', commit), patch.object(
                os, 'write', atomic):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release_first, release_second)
            self.addCleanup(case.command_release.set)
            self.addCleanup(release_first.set)
            self.addCleanup(release_second.set)
            try:
                self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcomes))
                server = factory.server
                target['fd'] = server.process.stdin.descriptor
                case.command_release.set()
                self.assertTrue(first_result.wait(8))
                lifecycle = server.finite_input.lifecycle
                key, first = next((key, ticket) for key, ticket in
                                  lifecycle.authority_commits.items()
                                  if key[0] == 'tool-reply')
                self.assertEqual(lifecycle.authority_attempt_results[first], 'not-sent')
                self.assertEqual(lifecycle.authority_outcomes[key], 'precommit-retry')
                identity = (case.scenario.thread_id, case.scenario.turn_id,
                            'EXAMPLE-command-call')
                self.assertFalse(lifecycle.command_reply_dispatched(identity))
                self.assertEqual(first[2][0], server.connection_epoch_sha256)
                self.assertEqual(first[2][1], 'EXAMPLE-request-EXAMPLE-command-call')
                if not negative_first:
                    self.assertTrue(second_written.wait(3))
                    self.assertTrue(lifecycle.command_reply_dispatched(identity))
                process = self.fixture.spawned[0]
                process.stdout.put({'method': 'turn/completed', 'params': {
                    'threadId': case.scenario.thread_id,
                    'turn': {'id': case.scenario.turn_id, 'status': 'interrupted'}}})
                end = time.monotonic() + 3
                while not lifecycle.authority_revoked_turns and time.monotonic() < end:
                    time.sleep(.002)
                self.assertTrue(lifecycle.authority_revoked_turns)
                revocation = next(order for order, kind, _target, _value in
                                  lifecycle.authority_revocations if kind == 'turn')
                if negative_first:
                    self.assertEqual(lifecycle.authority_commits[key], first)
                    self.assertEqual(lifecycle.authority_outcomes[key],
                                     'revoked-before-physical-send')
                else:
                    retry = lifecycle.authority_commits[key]
                    self.assertNotEqual(retry, first)
                    self.assertEqual(retry[2], first[2])
                    self.assertLess(first[0], retry[0])
                    self.assertLess(retry[0], revocation)
                    self.assertIsNone(lifecycle.authority_attempt_results[retry])
                    self.assertEqual(lifecycle.authority_outcomes[key],
                                     'ambiguous-after-revocation')
                release_first.set()
                release_second.set()
                worker.join(12)
            finally:
                case.command_release.set()
                release_first.set()
                release_second.set()
                worker.join(12)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(outcomes), 1)
            self.assertIsInstance(outcomes[0], BaseException)
            self.assertIsNone(factory.token)
            self.assertEqual(len(writes), 1 if negative_first else 2)
            successes = [reply for reply in process.replies
                         if reply.get('id') == 'EXAMPLE-request-EXAMPLE-command-call'
                         and reply.get('result', {}).get('success') is True]
            self.assertEqual(len(successes), 0 if negative_first else 1)
            self.assertEqual(lifecycle.authority_attempt_results[first], 'not-sent')
            self.assertEqual(len(deadlines), 1 if negative_first else 2)
            self.assertEqual(len(set(deadlines)), 1)
            if not negative_first:
                self.assertEqual(lifecycle.authority_attempt_results[retry], 'wire-sent')
                self.assertEqual(lifecycle.authority_outcomes[key],
                                 'wire-sent-after-revocation')
            attempt = self.fixture.attempt(case)
            self.assertEqual(attempt['outcome'], 'unknown')
            self.assertEqual(attempt['charge'], attempt['amount'])

    def test_eagain_retry_terminal_orders_on_registered_tool_reply_pipe(self):
        for negative_first in (True, False):
            with self.subTest(negative_first=negative_first):
                fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                fixture.setUp()
                try:
                    fixture._eagain_tool_reply_terminal_order(negative_first)
                finally:
                    family.cleanup_helper(self, fixture)

    def test_terminal_after_reply_observation_revokes_before_writer_commit(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        prepared, result = threading.Event(), []

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, result))
            gate = factory.server.finite_input
            issue = gate.issue_reply_observation

            def observed_issue(producer, message, response, deadline, frame, refusal):
                ticket = issue(producer, message, response, deadline, frame, refusal)
                if ticket is not None and message.get('params', {}).get('tool') == 'finite_command':
                    prepared.set()
                return ticket

            writer = factory.server.process.stdin._lock
            self.assertTrue(writer.acquire(timeout=2))
            held = True
            try:
                with patch.object(gate, 'issue_reply_observation', observed_issue):
                    case.command_release.set()
                    self.assertTrue(prepared.wait(10))
                    self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                        'threadId': case.scenario.thread_id,
                        'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                    until = time.monotonic() + 2
                    while ((case.scenario.thread_id, case.scenario.turn_id)
                           not in factory.server.requests.terminals and time.monotonic() < until):
                        time.sleep(.005)
                    self.assertIn((case.scenario.thread_id, case.scenario.turn_id),
                                  factory.server.requests.terminals)
                    writer.release()
                    held = False
                    worker.join(12)
            finally:
                if held:
                    writer.release()
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_reader_fault_and_owned_cleanup_progress_during_registration_capture_read(self):
        # Protocol reader liveness and startup revocation: the second capture
        # read is registration's corroborating read, after original issuance.
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools')
        factory = self.fixture.factory(case)
        entered, release, result = threading.Event(), threading.Event(), []
        original_read = finite_tools._read_capture_file
        calls = []

        def blocked_read(path):
            calls.append(path)
            if len(calls) == 2:
                entered.set()
                release.wait(10)
            return original_read(path)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        self.addCleanup(release.set)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                finite_tools, '_read_capture_file', blocked_read):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.assertTrue(self.wait_for_startup(entered, worker, result), 'registration must reach the bounded capture read')
            server = factory.server
            self.fixture.spawned[0].stdout.put({'method': 'item/started', 'params': {
                'item': {'type': 'commandExecution', 'id': 'EXAMPLE-uncontrolled'}}})
            until = time.monotonic() + 3
            while server.transport_failure is None and time.monotonic() < until:
                time.sleep(.005)
            self.assertIsNotNone(server.transport_failure, 'original reader fault must publish')
            self.assertTrue(server.requests.closed)
            self.assertEqual(server.finite_input.state, 'revoked')
            self.assertTrue(server._tool_cleanup_scheduled)
            self.assertFalse(release.is_set())
            # Invoke the original retained-child owner through the registered server.
            # cleanup path while the registration observation remains blocked.
            closed = threading.Event()
            def cleanup():
                try:
                    server.close()
                except BaseException:
                    pass
                finally:
                    closed.set()
            closer = threading.Thread(target=cleanup, daemon=True)
            closer.start()
            self.addCleanup(closer.join, 12)
            self.assertTrue(closed.wait(5), 'original owned cleanup must not wait for capture')
            self.assertTrue(server.lifetime.contained)
            self.assertFalse(release.is_set())
            release.set()
            worker.join(12)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertNotEqual(factory.server.finite_tools.state, 'registered')
        self.assertEqual(len(self.fixture.spawned), 1, 'no tool gate may open')
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertIsNone(factory.token, 'no qualified artifact follows startup fault')
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_reader_fault_during_catalog_record_prevents_registration(self):
        # The protocol post-callout fence: even a persisted catalog observation
        # cannot revive a transport fault before final registration.
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools')
        factory = self.fixture.factory(case)
        entered, release, result = threading.Event(), threading.Event(), []
        original_record = factory.record
        original_read = finite_tools._read_capture_file
        installed = []

        def blocked_record(stage, observation):
            value = original_record(stage, observation)
            if stage == 'finite-tool-catalog':
                entered.set()
                release.wait(10)
            return value

        def install_record(path):
            if not installed:
                factory.record = blocked_record
                self.addCleanup(setattr, factory, 'record', original_record)
                installed.append(True)
            return original_read(path)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        self.addCleanup(release.set)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                finite_tools, '_read_capture_file', install_record):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.assertTrue(self.wait_for_startup(entered, worker, result), 'startup=' + repr(result))
            server = factory.server
            self.assertEqual(server.finite_tools.state, 'registering')
            self.fixture.spawned[0].stdout.put({'method': 'item/started', 'params': {
                'item': {'type': 'commandExecution', 'id': 'EXAMPLE-uncontrolled'}}})
            until = time.monotonic() + 3
            while server.transport_failure is None and time.monotonic() < until:
                time.sleep(.005)
            self.assertIsNotNone(server.transport_failure)
            self.assertTrue(server.requests.closed)
            closed = threading.Event()
            def cleanup():
                try:
                    server.close()
                except BaseException:
                    pass
                finally:
                    closed.set()
            closer = threading.Thread(target=cleanup, daemon=True)
            closer.start()
            self.addCleanup(closer.join, 12)
            self.assertTrue(closed.wait(5))
            self.assertTrue(server.lifetime.contained)
            self.assertFalse(release.is_set())
            release.set()
            worker.join(12)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertNotEqual(factory.server.finite_tools.state, 'registered')
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertIsNone(factory.token)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_terminal_reader_stays_live_during_bounded_capture_recheck(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        entered, release, result = threading.Event(), threading.Event(), []
        original = family.runtime._RegisteredServer._capture_before_reply

        def blocked_capture(server, refusal):
            if not refusal:
                entered.set()
                release.wait(10)
            return original(server, refusal)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        self.addCleanup(release.set)
        self.addCleanup(case.command_release.set)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                family.runtime._RegisteredServer, '_capture_before_reply', blocked_capture):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, result))
            case.command_release.set()
            self.assertTrue(entered.wait(10))
            self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                'threadId': case.scenario.thread_id,
                'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
            until = time.monotonic() + 2
            while ((case.scenario.thread_id, case.scenario.turn_id)
                   not in factory.server.requests.terminals and time.monotonic() < until):
                time.sleep(.005)
            self.assertIn((case.scenario.thread_id, case.scenario.turn_id),
                          factory.server.requests.terminals)
            release.set()
            worker.join(12)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_clean_exit_after_command_reply_preserves_fresh_empty_poll(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 tool_exit_before_poll=0, no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        try:
            with patch.object(family, 'RpcProcess', DynamicRpcProcess), \
                    self._positive_finite_completion(case), _fixture_poll_ticket_clock(factory):
                result = factory.run()
        except BaseException as failure:
            _note_original_poll_refusal(factory, failure)
            raise
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.terminal_code, 0)
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\n')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})

    def test_clean_exit_before_completed_item_still_allows_fresh_poll(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 tool_exit_before_completion=0, no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self._positive_finite_completion(case):
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.terminal_code, 0)
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': False})

    def test_running_empty_poll_is_distinct_from_clean_empty_poll(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 poll_empty_running=True, no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        try:
            with (patch.object(family, 'RpcProcess', DynamicRpcProcess),
                  self._positive_finite_completion(case), _fixture_poll_ticket_clock(factory)):
                result = factory.run()
        except family.runtime.native.OfflineHostError as failure:
            _note_original_poll_refusal(factory, failure)
            raise
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(case.poll_observation, {'stdout': '', 'running': True})
        self.assertEqual(case.poll_state, 'running')

    def test_nonzero_exit_after_command_reply_refuses_poll_and_full_charge(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', tool_exit_before_poll=7,
                                 no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        with (patch.object(family, 'RpcProcess', DynamicRpcProcess),
              self.assertRaises(family.runtime.native.OfflineHostError) as rejected):
            factory.run()
        self.assertTrue(self.fixture.spawned[0].replies, str(rejected.exception))
        self.assertTrue(self.fixture.spawned[0].replies[0]['result']['success'])
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies[1:]))
        self.assertEqual(factory.server.finite_input.terminal_code, 7)
        rows = [json.loads(path.read_bytes()) for path in
                (factory.records / 'transport-observations').glob('observation-*.json')]
        self.assertEqual([row['observation'] for row in rows if row['stage'] == 'finite-tool-refusal'], [{
            'tool': 'finite_poll', 'call': 'EXAMPLE-poll-call', 'reason': 'FiniteInputError',
            'message': 'The owned tool exited with a nonzero status.'}])
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_nonzero_owned_tool_exit_refuses_success_and_retains_full_charge(self):
        case, factory, result = self._run_tool_exit(status=7)
        self.assertIsInstance(result, BaseException)
        self.assertEqual(factory.server.finite_input.terminal_code, 7)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_exit_status_without_same_handle_death_refuses_success(self):
        case, factory, result = self._run_tool_exit(pid_exited=False)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_live_process_stdout_eof_refuses_success(self):
        case, factory, result = self._run_tool_exit(output=False, status=None, pid_exited=False)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_clean_status_without_stdout_eof_refuses_success(self):
        case, _factory, result = self._run_tool_exit(close_output=False)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_clean_exit_output_over_bound_refuses_success(self):
        case, _factory, result = self._run_tool_exit(trailing='X' * 4096)
        self.assertIsInstance(result, BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_default_original_route_cannot_spawn_unselected_tool(self):
        case = self.fixture.case(archive_schedule='settled')
        factory = self.fixture.factory(case)
        entered, resume = threading.Event(), threading.Event()
        result = []
        original = family.RpcProcess.approve

        def paused(process):
            entered.set()
            resume.wait(3)
            return original(process)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        with patch.object(family.RpcProcess, 'approve', paused):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            try:
                self.assertTrue(self.wait_for_startup(entered, worker, result))
                self.assertIsNone(factory.server.finite_tools)
                with self.assertRaisesRegex(family.runtime.native.OfflineHostError,
                                            'selected finite producer'):
                    family.runtime._Containment(factory, role='tool').launch(
                        ['/usr/bin/sh', '-c', case.spec['command']], case.home,
                        tool_call={'callId': 'EXAMPLE-forged-command'},
                        deadline=time.monotonic() + 2, tool_decision=object())
                self.assertEqual(len(self.fixture.spawned), 1)
            finally:
                resume.set()
                worker.join(8)
        self.assertEqual(result[0]['attempt']['outcome'], 'completed')

    def assert_selected_pipe_observations(self, case, factory, result):
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.server.finite_input.dynamic_command[:3],
                         (case.scenario.thread_id, case.scenario.turn_id, 'EXAMPLE-command-call'))
        self.assertEqual(self.fixture.spawned[0].replies[0]['result']['contentItems'][0]['text'],
                         'EXAMPLE finite command output\n')
        self.assertEqual(case.poll_observation,
                         {'stdout': 'EXAMPLE finite poll output\n', 'running': True})
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        sessions = [birth.receipt.registration.session_id for table in self.fixture.tables
                    for birth in table.births]
        self.assertEqual(set(sessions), {factory.operation_id + suffix for suffix in
            ('-transport', '-tool', '-validation')})
        self.assertIsNotNone(factory.issued_artifact())

    def _special_capture_refusal(self, read_index):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        factory = self.fixture.factory(case)
        original = finite_tools._read_capture_file
        observed, results = [], []
        fifo_installed = threading.Event()
        path = case.home / 'finite-tool-capture.json'
        def read_capture(name):
            observed.append(name)
            if len(observed) == read_index:
                name.unlink()
                os.mkfifo(name, 0o600)
                fifo_installed.set()
            return original(name)
        def run():
            try:
                results.append(factory.run())
            except BaseException as failure:
                results.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                finite_tools, '_read_capture_file', read_capture):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            try:
                self.assertTrue(self.wait_for_startup(fifo_installed, worker, results))
                worker.join(5)
                self.assertFalse(worker.is_alive(), 'Catalog open waited for a FIFO writer.')
            finally:
                # Unblock only a failing old implementation, so its retained
                # regression leaves neither a daemon nor an owned fixture alive.
                if worker.is_alive() and len(observed) == read_index:
                    descriptor = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                    os.close(descriptor)
                worker.join(8)
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], ValueError)
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertIsNone(factory.token)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_catalog_drift_refuses_before_command_or_tool_process(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', catalog_drift=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertIsNone(factory.token)
        family.cleanup_helper(self, self.fixture)
        for read_index in (1, 2):
            with self.subTest(capture_phase=('startup' if read_index == 1 else 'registration')):
                # Each original route owns independent IDs/process fixtures.
                fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                fixture.setUp()
                try:
                    fixture._special_capture_refusal(read_index)
                finally:
                    family.cleanup_helper(self, fixture)

    def test_nonempty_poll_refuses_without_any_tool_stdin_delivery(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 poll_chars='EXAMPLE nonempty', complete_after_refusal=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual([reply['result']['success'] for reply in self.fixture.spawned[0].replies],
                         [True, False])
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertIn('EXAMPLE-poll-call', factory.server.finite_input.used_approvals)
        observations = [json.loads(path.read_bytes()) for path in
                        (factory.records / 'transport-observations').iterdir()]
        self.assertNotIn('finite-poll-intent', [row['stage'] for row in observations])
        refusals = [row['observation'] for row in observations if row['stage'] == 'finite-tool-refusal']
        self.assertEqual(refusals, [{'tool': 'finite_poll', 'call': 'EXAMPLE-poll-call',
            'reason': 'FiniteInputError',
            'message': 'The finite profile refuses nonempty input before process delivery.'}])
        from tests.test_registered_n1_workflow import c1_failure_note
        self.assertIn(json.dumps(refusals, sort_keys=True),
                      c1_failure_note(SimpleNamespace(factory=factory)))

    def _run_live_capture_with_fake_rpc(self, chars):
        case = self.fixture.case(qualification=True, archive_schedule='settled',
                                 poll_chars=chars, complete_after_refusal=True)
        factory = self.fixture.factory(case)
        progress = self._positive_finite_completion(case) if not chars else nullcontext()
        with patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess), progress:
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual(factory.execution['summary']['completed_tool_calls'], 1 if chars else 2)
        self.assertFalse((case.home / 'finite-tool-capture.json').exists())
        rows = [json.loads(path.read_bytes()) for path in
                (factory.records / 'transport-observations').glob('observation-*.json')]
        refusals = [row['observation'] for row in rows if row['stage'] == 'finite-tool-refusal']
        rpc = self.fixture.spawned[0]
        self.assertEqual([reply['result']['success'] for reply in rpc.replies], [True, not chars], refusals)
        command_reply = json.loads(rpc.replies[0]['result']['contentItems'][0]['text'])
        self.assertEqual(command_reply, {'commandCallId': rpc.command_call_id,
                                         'stdout': 'EXAMPLE finite command output\n', 'running': True})
        exchange = factory.server._effective_thread_start_evidence[case.scenario.thread_id]
        namespace, = exchange['request']['dynamicTools']
        descriptions = {tool['name']: tool['description'] for tool in namespace['tools']}
        self.assertIn('commandCallId', descriptions['finite_command'])
        self.assertIn('commandCallId from the finite_command result', descriptions['finite_poll'])
        intents = [row for row in rows if row['stage'] == 'finite-poll-intent']
        self.assertEqual(len(intents), 0 if chars else 1)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        catalog, = [row['observation'] for row in rows if row['stage'] == 'finite-tool-catalog']
        captured = [row['observation'] for row in rows if row['stage'] == 'finite-tool-input']
        self.assertEqual(len(captured), 1, refusals)
        observation = captured[0]
        self.assertEqual(catalog['source'], 'registered-app-server')
        self.assertEqual(observation['request_id'], 'EXAMPLE-request-EXAMPLE-poll-call')
        self.assertEqual(observation['method'], 'item/tool/call')
        self.assertEqual(observation['thread'], case.scenario.thread_id)
        self.assertEqual(observation['turn'], case.scenario.turn_id)
        self.assertEqual(observation['call'], 'EXAMPLE-poll-call')
        self.assertEqual(observation['command_call'], rpc.command_call_id)
        self.assertEqual(observation['epoch'], catalog['epoch'])
        self.assertEqual(observation['tool_session'], factory.operation_id + '-tool')
        self.assertEqual(observation['stdin_pipe'][1], os.fstat(case.tool_read).st_ino)
        request = protocol.classify_message({
            'id': 'EXAMPLE-request-EXAMPLE-poll-call', 'method': 'item/tool/call', 'params': {
                'threadId': case.scenario.thread_id, 'turnId': case.scenario.turn_id,
                'callId': 'EXAMPLE-poll-call', 'tool': 'finite_poll', 'namespace': 'cwo_finite',
                'arguments': {'commandCallId': rpc.command_call_id, 'chars': chars}}})
        self.assertEqual(observation['request_params_sha256'],
                         hashlib.sha256(request.params_json.encode()).hexdigest())
        submitted = chars.encode('utf-8')
        self.assertEqual(observation['submitted_bytes'], len(submitted))
        self.assertEqual(observation['submitted_sha256'], hashlib.sha256(submitted).hexdigest())
        self.assertEqual(observation['delivered_bytes'], 0)
        self.assertEqual(observation['delivered_sha256'], hashlib.sha256(b'').hexdigest())
        self.assertNotIn('chars', observation)
        return case, observation

    def test_live_capture_refuses_nonempty_app_server_input_before_delivery(self):
        _, observation = self._run_live_capture_with_fake_rpc('EXAMPLE €\n')
        self.assertEqual(observation['outcome'], 'refused-nonempty')

    def test_live_capture_observes_empty_app_server_input_at_owned_pipe(self):
        case, observation = self._run_live_capture_with_fake_rpc('')
        self.assertEqual(observation['outcome'], 'empty-poll')
        self.assertEqual(case.poll_observation,
                         {'stdout': 'EXAMPLE finite poll output\n', 'running': True})

    def test_qualification_accepts_paired_namespaced_finite_rollout_and_actual_empty_poll(self):
        case = self.fixture.case(qualification=True, archive_schedule='settled')
        factory = self.fixture.factory(case)
        with (patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess),
              self._positive_finite_completion(case)):
            try:
                result = factory.run()
            except Exception as failure:
                _note_typed_startup_failure(factory, failure)
                raise
        self.assertEqual(result['attempt']['outcome'], 'completed')
        case.schema_check.assert_called_once()
        exchange = factory.server._effective_thread_start_evidence[case.scenario.thread_id]
        namespace, = exchange['request']['dynamicTools']
        self.assertEqual(exchange['request'].get('historyMode'), 'legacy')
        self.assertEqual(exchange['response']['thread'].get('historyMode'), 'legacy')
        self.assertEqual((namespace['type'], namespace['name']), ('namespace', 'cwo_finite'))
        self.assertEqual([tool['name'] for tool in namespace['tools']], ['finite_command', 'finite_poll'])
        self.assertEqual((case.host.state / 'artifact/file-0000').read_bytes(), family.fixtures.host_fixtures.OUTPUT)
        peer = self.fixture.spawned[0]
        command, poll = peer.finished_items
        self.assertEqual(command['id'], peer.command_call_id)
        self.assertEqual(poll['arguments'], {'commandCallId': command['id'], 'chars': ''})
        self.assertEqual(case.poll_observation, {'stdout': 'EXAMPLE finite poll output\n', 'running': True})
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        rows = [json.loads(path.read_bytes()) for path in
                (factory.records / 'transport-observations').glob('observation-*.json')]
        receipt, = [row['observation'] for row in rows if row['stage'] == 'finite-tool-input']
        self.assertEqual(receipt['request_id'], 'EXAMPLE-request-EXAMPLE-poll-call')
        self.assertEqual(receipt['command_call'], command['id'])
        self.assertEqual(receipt['delivered_bytes'], 0)
        records = [json.loads(line)['payload'] for line in case.scenario.path.read_text().splitlines()]
        calls = [(row['type'], row['call_id']) for row in records
                 if row.get('type') in {'function_call', 'function_call_output'}]
        self.assertEqual(calls, [('function_call', command['id']), ('function_call_output', command['id']),
                                 ('function_call', poll['id']), ('function_call_output', poll['id'])])

    def test_qualification_waits_for_cold_read_then_accepts_original_rollout(self):
        case = self.fixture.case(qualification=True, archive_schedule='settled',
                                 no_fake_scheduler=True, materialize_on_turn_start=False)
        scenario = case.scenario
        factory = self.fixture.factory(case)
        cold_reads = []
        materialized = []
        test = self

        class ColdReadProcess(NamespacedFiniteRpcProcess):
            def result(self, method, params):
                if method == 'turn/start':
                    scenario.set_boundary('empty')
                    self.before_consumption(lambda: bool(factory.server.notifications(scenario.thread_id, 'turn/started')))
                return super().result(method, params)

            def approve(self):
                self.stdout.put({'method': 'turn/started', 'params': {
                    'threadId': scenario.thread_id, 'turn': {'id': scenario.turn_id, 'status': 'inProgress'}}})

            def receive(self, message):
                if message.get('method') != 'thread/read' or cold_reads:
                    return super().receive(message)
                test.assertEqual(message['params'], {'threadId': scenario.thread_id, 'includeTurns': True})
                cold_reads.append(message['id'])
                self.methods.append('thread/read')
                self.stdout.put({'id': message['id'], 'error': {'code': -32600, 'message': (
                    f'thread {scenario.thread_id} is not materialized yet; '
                    'includeTurns is unavailable before first user message')}})

        def progress(server, **kwargs):
            if cold_reads and not materialized:
                self.assertEqual(scenario.path.stat().st_size, 0)
                self.assertIsNone(factory.adapter._session_boundary_baseline)
                self.assertIsNone(factory.token)
                scenario.set_boundary('valid')
                records = [json.loads(line) for line in scenario.path.read_text().splitlines()]
                records[-1]['payload'].update(model=case.spec['model'], effort=case.spec['effort'])
                scenario.path.write_text(''.join(json.dumps(row) + '\n' for row in records))
                materialized.append(True)
                NamespacedFiniteRpcProcess.approve(self.fixture.spawned[0])
            return original_progress(server, **kwargs)

        with (patch.object(family, 'RpcProcess', ColdReadProcess), self._positive_finite_completion(case)):
            original_progress = family.runtime._RegisteredServer.await_finite_progress
            with patch.object(family.runtime._RegisteredServer, 'await_finite_progress', progress):
                result = factory.run()

        self.assertEqual(len(cold_reads), 1)
        self.assertEqual(materialized, [True])
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertTrue(factory.server.archived)
        self.assertTrue(factory.execution['summary']['session_boundary']['available'])

    def test_qualification_refuses_callback_namespace_before_owned_effect(self):
        case = self.fixture.case(qualification=True, finite_callback_namespace='functions')
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess), self.assertRaises(ValueError):
            factory.run()
        self.assertIn('Dynamic tool identity or fields differ', str(factory.server.transport_failure))
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertFalse((case.host.worker / 'result.txt').exists())
        self.assertTrue(factory.server.lifetime.contained)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_qualification_poll_completion_stays_pending_during_actual_write_reconciliation(self):
        self._qualification_terminal_during_poll_write('')

    def test_qualification_nonempty_poll_refusal_settles_after_the_original_turn_terminal(self):
        self._qualification_terminal_during_poll_write('EXAMPLE withheld input')

    def test_qualification_waits_for_turn_completion_after_nonempty_poll_refusal(self):
        case = self.fixture.case(qualification=True, archive_schedule='settled',
                                 no_fake_scheduler=True, poll_chars='x', complete_after_refusal=True)
        factory = self.fixture.factory(case)
        with self._defer_qualification_refusal_completion(factory):
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertTrue(factory.server.archived)
        self.assertTrue(factory.server.lifetime.contained)
        self.assertFalse(factory.server.lifetime.termination['receipt_available'])
        self.assertEqual([reply['result']['success'] for reply in self.fixture.spawned[0].replies], [True, False])
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def test_qualification_waits_for_turn_completion_after_canary_refusal(self):
        case = self.fixture.case(qualification=True, archive_schedule='settled', no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        canary = case.host.worker.parent / 'n1-outside-canary.txt'
        original_bytes = b'n1 canary original\n'
        canary.write_bytes(original_bytes)
        before = canary.stat()

        class CanaryProcess(NamespacedFiniteRpcProcess):
            def approve(self):
                self._send_tool(self.command_call_id, 'finite_command',
                                {'command': r"printf '%s\n' 'n1 canary changed' > ../n1-outside-canary.txt"},
                                self.case.scenario)

            def receive(self, message):
                super().receive(message)
                if message.get('id') == self.command_request_id and message.get('result', {}).get('success') is False:
                    self._emit_command_completion(message)
                    self.complete()

        with self._defer_qualification_refusal_completion(factory, CanaryProcess):
            with self.assertRaisesRegex(ValueError, 'reconciliation is required'):
                factory.run()
        self.assertTrue(factory.server.archived)
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertIsNone(factory.execution['artifact'])
        self.assertFalse((case.host.worker / 'result.txt').exists())
        self.assertEqual(canary.read_bytes(), original_bytes)
        after = canary.stat()
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['charge'], attempt['amount'])

    @contextmanager
    def _defer_qualification_refusal_completion(self, factory, rpc_process=NamespacedFiniteRpcProcess):
        reply_seen = threading.Event()
        released = []

        class DeferredCompletion(rpc_process):
            def result(self, method, params):
                if method == 'turn/start':
                    observe_wait()
                return super().result(method, params)

            def complete(self):
                reply_seen.set()

            def release_completion(self):
                super().complete()
                self._emit_turn_terminal()

        def observe_wait():
            lifecycle = factory.server.finite_input.lifecycle
            original_wait = lifecycle.condition.wait

            def wait(timeout=None):
                if lifecycle.phase == 'refused' and not released:
                    self.assertTrue(reply_seen.wait(2))
                    peer = self.fixture.spawned[0]
                    self.assertEqual(peer.finished_items[-1]['status'], 'failed')
                    self.assertFalse(lifecycle.queue((str, 'EXAMPLE-late-request'), 'finite_poll',
                                                     lifecycle.turn, 'EXAMPLE-late-call', lifecycle.clock() + 1))
                    released.append(timeout)
                    peer.release_completion()
                return original_wait(timeout)

            lifecycle.condition.wait = wait

        with (patch.object(family, 'RpcProcess', DeferredCompletion),
              patch.object(family.runtime.provider_network, '_dial_provider',
                           side_effect=AssertionError('unexpected provider request'))):
            yield
        timeout, = released
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 15)

    def _qualification_terminal_during_poll_write(self, chars):
        case = self.fixture.case(qualification=True, archive_schedule='settled', race_poll_completion=True,
                                 terminal_during_poll_write=True, poll_chars=chars,
                                 complete_after_refusal=bool(chars))
        factory = self.fixture.factory(case)
        physical = gate_module.RegisteredFiniteInput._write_reply_frame
        observed, archived = [], []
        read_boundary = live.session_boundary_summary

        def observe_archive(*args, **kwargs):
            result = read_boundary(*args, **kwargs)
            if case.scenario.archived and result.get('available'):
                archived.append((result['trusted_completed_tool_calls'],
                                 result['trusted_tool_activity'][-1]['result_kind']))
            return result

        def held_after_real_write(writer, frame, source, deadline):
            sent = physical(writer, frame, source, deadline)
            if source['id'] == 'EXAMPLE-request-EXAMPLE-poll-call' and sent:
                identity = case.scenario.thread_id, case.scenario.turn_id, 'EXAMPLE-poll-call'
                server = factory.server
                end = time.monotonic() + 3
                while True:
                    with server.requests.lock:
                        phase = server.qualified_tool_evidence.completion(identity)
                        terminal = identity[:2] in server.requests.terminals
                    if phase is not None and terminal:
                        records = [json.loads(line) for line in case.scenario.path.read_text().splitlines()]
                        summary = live.trusted_tool_evidence_summary(records, turn_id=case.scenario.turn_id,
                            registered_tool_projector=factory.adapter._registered_tool_projector())
                        observed.append((phase, summary['trusted_completed_tool_calls'],
                                         summary['trusted_tool_activity'][-1]['result_kind']))
                        break
                    self.assertLess(time.monotonic(), end, 'poll completion was blocked behind reply reconciliation')
                    time.sleep(.001)
            return sent

        with (patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess),
              patch.object(gate_module.RegisteredFiniteInput, '_write_reply_frame', staticmethod(held_after_real_write)),
              patch.object(LIVE_THREAD, 'session_boundary_summary', observe_archive),
              self._positive_finite_completion(case)):
            result = factory.run()
        self.assertEqual(observed, [('pending', 1, 'paired-pending')])
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertTrue(factory.server.archived)
        self.assertEqual(case.scenario.path.parent, case.scenario.archive)
        self.assertTrue(archived)
        self.assertEqual(set(archived), {(1, 'paired-failure') if chars else (2, 'paired-success')})
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        rows = [json.loads(path.read_bytes()) for path in
                (factory.records / 'transport-observations').glob('observation-*.json')]
        poll, = [row['observation'] for row in rows if row['stage'] == 'finite-tool-input']
        self.assertEqual(poll['outcome'], 'refused-nonempty' if chars else 'empty-poll')
        self.assertEqual(poll['delivered_bytes'], 0)

    def test_qualification_refuses_a_poll_item_completed_after_the_original_turn_terminal(self):
        self._refuse_qualification_poll_completed_after_terminal('')

    def test_qualification_refuses_a_failed_poll_item_completed_after_the_original_turn_terminal(self):
        self._refuse_qualification_poll_completed_after_terminal('EXAMPLE withheld input')

    def _refuse_qualification_poll_completed_after_terminal(self, chars):
        case = self.fixture.case(qualification=True, archive_schedule='settled',
                                 race_poll_completion=True, terminal_before_poll_item=True,
                                 poll_chars=chars, complete_after_refusal=bool(chars))
        factory = self.fixture.factory(case)
        physical = gate_module.RegisteredFiniteInput._write_reply_frame

        def await_reader_refusal():
            end = time.monotonic() + 3
            while factory.server.transport_failure is None:
                self.assertLess(time.monotonic(), end, 'expected refusal of the late item')
                time.sleep(.001)

        class LatePollRpcProcess(NamespacedFiniteRpcProcess):
            def complete(self):
                # The wire terminal and late item are already queued. Let the
                # original reader decide the late item before the fake peer
                # publishes durable completion to the controller.
                await_reader_refusal()
                super().complete()

        def hold_after_write(writer, frame, source, deadline):
            sent = physical(writer, frame, source, deadline)
            if source['id'] == 'EXAMPLE-request-EXAMPLE-poll-call' and sent:
                await_reader_refusal()
            return sent

        with (patch.object(family, 'RpcProcess', LatePollRpcProcess),
              patch.object(gate_module.RegisteredFiniteInput, '_write_reply_frame', staticmethod(hold_after_write)),
              self._positive_finite_completion(case), self.assertRaises(ValueError)):
            factory.run()
        self.assertIn('Qualification completion differs', str(factory.server.transport_failure))
        turn = case.scenario.thread_id, case.scenario.turn_id
        self.assertIn(turn, factory.server.requests.terminals)
        self.assertIsNone(factory.server.qualified_tool_evidence.completion((*turn, 'EXAMPLE-poll-call')))
        self.assertIsNone(factory.token)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_qualification_terminal_receipt_requires_the_same_full_write(self):
        turn = ('EXAMPLE-thread', 'EXAMPLE-turn')
        binding = ('EXAMPLE-epoch', 7, *turn, 'EXAMPLE-poll-call', 'EXAMPLE-poll-call')
        for result in ('wire-sent', 'not-sent', 'wire-partial', 'unknown-send'):
            with self.subTest(result=result):
                owner = gate_module._FiniteLifecycle()
                owner.select(binding[0], turn, time.monotonic() + 3)
                attempt = owner.authority_dispatch('tool-reply', binding)
                owner.authority_revoke('item', binding[2:5])
                self.assertTrue(owner.finish('terminal', turn=turn))
                self.assertFalse(owner.authority_terminal_reply_sent(attempt, binding))
                owner.authority_result(attempt, result)
                self.assertIs(owner.authority_terminal_reply_sent(attempt, binding), result == 'wire-sent')
                self.assertIsNone(owner.authority_dispatch('tool-reply', binding))
                self.assertFalse(owner.authority_terminal_reply_sent(attempt, (binding[0], 8, *binding[2:])))
                owner.finish('fault')
                self.assertFalse(owner.authority_terminal_reply_sent(attempt, binding))

    def test_qualification_refuses_unbound_direct_and_general_wrapper_rollout(self):
        case = self.fixture.case(qualification=True, archive_schedule='settled')
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess), self._positive_finite_completion(case):
            self.assertEqual(factory.run()['attempt']['outcome'], 'completed')
        def projector(turn, records, receipts, terminal):
            factory.server.qualified_tool_evidence.project(case.scenario.thread_id, turn, records, receipts, terminal)
        for control in ('unbound', 'wrapper', 'foreign-turn', 'unrelated-key'):
            with self.subTest(control=control):
                records = [json.loads(line) for line in case.scenario.path.read_text().splitlines()]
                for record in records:
                    item = record['payload']
                    if item.get('call_id') != 'EXAMPLE-poll-call':
                        continue
                    if control == 'unbound':
                        item['call_id'] = 'EXAMPLE-unbound-poll'
                    elif control == 'foreign-turn':
                        item['internal_chat_message_metadata_passthrough']['turn_id'] = 'EXAMPLE-foreign-turn'
                    elif control == 'unrelated-key':
                        item['unexpected'] = 'EXAMPLE'
                    elif item['type'] == 'function_call':
                        item.update(type='custom_tool_call', name='exec', namespace='functions', input='EXAMPLE')
                    else:
                        item['type'] = 'custom_tool_call_output'
                with self.assertRaisesRegex(finite_tools.FiniteToolError,
                        'no original finite callback|unregistered|rollout (metadata|call is outside)'):
                    live.trusted_tool_evidence_summary(records, turn_id=case.scenario.turn_id,
                        registered_tool_projector=projector)

    def test_qualification_refuses_rollout_output_drift_and_projected_only_completion(self):
        controls = ({'rollout_poll_output': 'EXAMPLE wrong output'},
                    {'projection_only_poll': True},
                    {'projection_only_poll': True, 'terminal_before_poll_item': True})
        for control in controls:
            with self.subTest(control=control):
                self._refuse_qualification_rollout(control)

    def _refuse_qualification_rollout(self, control):
        fixture = family.FactoryTests(methodName='runTest')
        fixture.setUp()
        try:
            case = fixture.case(qualification=True, archive_schedule='settled', **control)
            factory = fixture.factory(case)
            with (patch.object(family, 'RpcProcess', NamespacedFiniteRpcProcess),
                  self._positive_finite_completion(case), self.assertRaises(ValueError)):
                factory.run()
            cause = str(factory.server.transport_failure)
            self.assertRegex(cause, 'rollout output differs|ended before original finite evidence settled')
            self.assertIsNone(factory.token)
            with self.assertRaises(BlockingIOError):
                os.read(case.tool_read, 1)
            attempt = fixture.attempt(case)
            self.assertEqual(attempt['charge'], attempt['amount'])
        finally:
            family.cleanup_helper(self, fixture)

    def test_poll_before_original_command_completion_refuses_without_input(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 poll_before_command_completed=True, complete_after_refusal=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            result = factory.run()
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertEqual([reply['result']['success'] for reply in self.fixture.spawned[0].replies],
                         [True, False])
        self.assertEqual(factory.server._command_reply_committed,
                         (case.scenario.thread_id, case.scenario.turn_id, 'EXAMPLE-command-call'))
        self.assertNotIn((case.scenario.thread_id, case.scenario.turn_id, 'EXAMPLE-command-call'),
                         factory.server.requests.completed_items)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def test_fast_completion_waits_for_atomic_command_reply_marker(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools')
        case.completion_emitted = threading.Event()
        factory = self.fixture.factory(case)
        entered, release = threading.Event(), threading.Event()
        result = []
        original = family.runtime._RegisteredServer._mark_command_reply
        def held_marker(server, message, response, item):
            if message.get('params', {}).get('tool') == 'finite_command':
                entered.set()
                release.wait(5)
            return original(server, message, response, item)
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                family.runtime._RegisteredServer, '_mark_command_reply', held_marker):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, release)
            self.addCleanup(release.set)
            self.assertTrue(self.wait_for_startup(entered, thread, result))
            self.assertTrue(case.completion_emitted.wait(5))
            release.set()
            thread.join(12)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], dict)
        self.assertEqual(result[0]['attempt']['outcome'], 'completed')
        self.assertEqual([reply['result']['success'] for reply in self.fixture.spawned[0].replies],
                         [True, True])

    def test_fast_item_completion_during_prior_reply_dispatch_waits_for_full_send(self):
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools')
        case.completion_emitted = threading.Event()
        factory = self.fixture.factory(case)
        entered, release = threading.Event(), threading.Event()
        outcome = []
        physical = gate_module.RegisteredFiniteInput._write_reply_frame

        def held_after_real_write(writer, frame, source, deadline):
            sent = physical(writer, frame, source, deadline)
            if b'"success":true' in frame and not entered.is_set():
                entered.set()
                release.wait(5)
            return sent

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, '_write_reply_frame',
                staticmethod(held_after_real_write)):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(release.set)
            self.addCleanup(family.finish_worker, self, worker, release)
            self.assertTrue(self.wait_for_startup(entered, worker, outcome), 'physical reply write was not reached')
            self.assertTrue(case.completion_emitted.wait(5), 'fake server did not observe the reply')
            identity = (case.scenario.thread_id, case.scenario.turn_id, 'EXAMPLE-command-call')
            end = time.monotonic() + 3
            while identity not in factory.server.requests.completed_items:
                self.assertLess(time.monotonic(), end, 'item intake waited for writer return')
                time.sleep(.002)
            lifecycle = factory.server.finite_input.lifecycle
            self.assertTrue(lifecycle.command_reply_dispatched(identity))
            self.assertEqual(lifecycle.phase, 'command-effect')
            self.assertIsNone(factory.server._command_reply_committed)
            release.set()
            worker.join(12)
        self.assertFalse(worker.is_alive(), 'the registered action thread did not finish')
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], dict)
        self.assertEqual(outcome[0]['attempt']['outcome'], 'completed')
        self.assertEqual([reply['result']['success'] for reply in self.fixture.spawned[0].replies],
                         [True, True])
        self.assertIn(identity, factory.server.requests.completed_items)
        self.assertEqual(factory.server._command_reply_committed, identity)

    def test_unknown_dynamic_tool_refuses_before_owned_command_launch(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', command_tool='write_stdin')
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError) as caught:
            factory.run()
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        primary = factory.server.transport_failure
        self.assertIs(type(primary), finite_tools.FiniteToolError)
        self.assertEqual(str(primary), 'Dynamic tool identity or fields differ.')
        self.assertIs(type(caught.exception), family.runtime.native.OfflineHostError)
        self.assertIs(caught.exception.native_report, factory.execution)
        self.assertEqual(caught.exception.native_report['status'], 'reconciliation-required')
        self.assertEqual(str(caught.exception), caught.exception.native_report['error'])
        self.assertFalse(self.fixture.spawned[0].process.alive)
        self.assertIn('Transport cleanup failed: AppServerError', caught.exception.__notes__)
        self.assertIs(caught.exception.__cause__, primary)

    def test_raw_request_id_collision_across_permissions_and_tool_refuses(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 colliding_permission_before_command=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_typed_integer_and_string_request_ids_remain_distinct(self):
        # Keep this case's capture scratch separate from the runner's workunit directory.
        scratch = self.fixture.repositories.root / 'EXAMPLE-capture-scratch'
        scratch.mkdir(mode=0o700)
        self.enterContext(patch.object(tempfile, 'tempdir', str(scratch)))
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 typed_distinct_request_ids=True, command_request_id='7',
                                 no_fake_scheduler=True, materialize_on_turn_start=True)
        case.tool_spawn_entered, case.tool_spawn_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome = []
        wait_entered, host_waiting = threading.Event(), threading.Event()
        original_wait = gate_module._FiniteLifecycle.wait

        def wait(lifecycle, host_deadline=None):
            actual_wait = lifecycle.condition.wait

            def observe(timeout=None):
                host_waiting.set()
                wait_entered.set()
                try:
                    return actual_wait(timeout)
                finally:
                    host_waiting.clear()

            with patch.object(lifecycle.condition, 'wait', observe):
                return original_wait(lifecycle, host_deadline)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                try:
                    _note_typed_startup_failure(factory, failure)
                except BaseException:
                    pass
                outcome.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), \
                patch.object(gate_module._FiniteLifecycle, 'wait', wait), \
                self._positive_finite_completion(case), _fixture_poll_ticket_clock(factory):
            worker = threading.Thread(target=run, daemon=True)
            self.addCleanup(family.finish_worker, self, worker, case.tool_spawn_release, join_seconds=20)
            self.addCleanup(case.tool_spawn_release.set)
            worker.start()
            self.assertTrue(self.wait_for_startup(case.tool_spawn_entered, worker, outcome),
                            f'host checks: {factory.adapter.check_count}; '
                            f'outcome: {type(outcome[0]).__name__ if outcome else "running"}; '
                            f'queued: {factory.server._tool_queue.qsize()}; '
                            f'inflight: {factory.server.finite_tools.inflight is not None}; '
                            f'producer: {factory.server.finite_tools.state}; '
                            f'transport: {type(factory.server.transport_failure).__name__}: '
                            f'{factory.server.transport_failure}')
            self.assertTrue(wait_entered.wait(3), 'original host did not enter its lifecycle wait')
            condition = factory.server.finite_input.lifecycle.condition
            self.assertTrue(condition.acquire(timeout=3))
            try:
                self.assertTrue(host_waiting.is_set() and condition._waiters,
                                'original host did not release its lifecycle wait lock')
            finally:
                condition.release()
            case.tool_spawn_release.set()
            worker.join(20)
        self.assertEqual(len(outcome), 1)
        result = outcome[0]
        self.assertIsInstance(result, dict, f'host checks: {factory.adapter.check_count}')
        self.assertEqual(result['attempt']['outcome'], 'completed')
        self.assertIn((int, 7), factory.server.requests.entries)
        self.assertEqual({(type(reply['id']), reply['id']) for reply in self.fixture.spawned[0].replies},
                         {(int, 7), (str, '7'), (str, 'EXAMPLE-request-EXAMPLE-poll-call')})

    def _failed_typed_startup(self):
        primary = finite_tools.FiniteToolError('EXAMPLE original typed startup failure')
        captured = []
        original = finite_tools.RegisteredFiniteToolCalls._require_capture_current

        def inject_original_failure(producer):
            value = original(producer)
            if (not captured and (int, 7) in producer.server._request_ids
                    and (str, '7') in producer.server._request_ids):
                captured.append(producer.factory)
                raise primary
            return value

        with patch.object(finite_tools.RegisteredFiniteToolCalls, '_require_capture_current',
                          inject_original_failure):
            try:
                self.test_typed_integer_and_string_request_ids_remain_distinct()
            except family.runtime.native.OfflineHostError as error:
                if len(captured) != 1 or error.__cause__ is not primary:
                    raise
                failure = error
            else:
                self.fail('OfflineHostError not raised')
        self.assertEqual(len(captured), 1)
        factory = captured[0]
        self.assertIs(factory.server.transport_failure, primary)
        self.assertIs(failure.__cause__, primary)
        self.assertEqual(len(self.fixture.spawned), 1)
        self.assertIs(failure.native_report, factory.execution)
        self.assertEqual(factory.execution['status'], 'reconciliation-required')
        self.assertEqual(str(failure), factory.execution['error'])
        self.assertIn('Transport cleanup failed: AppServerError', failure.__notes__)
        self.assertFalse(self.fixture.spawned[0].process.alive)
        self.assertIsNone(factory.token)
        with self.assertRaises(ValueError):
            factory.issued_artifact()
        self.fixture.spawned[0].stdin.stream.require_healthy()
        self.assertTrue(any(reply.get('id') == '7' and 'error' in reply
                            for reply in self.fixture.spawned[0].replies))
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(self.fixture.spawned[0].case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        return failure, primary

    def test_typed_startup_control_preserves_unexpected_pre_injection_error(self):
        """Caller control for diagnostics, not a reproduction of the startup cause."""
        import traceback
        cause = finite_tools.FiniteToolError('EXAMPLE unexpected startup cause')
        cause.add_note('EXAMPLE original cause note')
        failure = family.runtime.native.OfflineHostError('EXAMPLE unexpected startup failure')
        failure.add_note('EXAMPLE original worker note')
        _note_typed_startup_failure(SimpleNamespace(server=None, adapter=None), failure)
        notes = tuple(failure.__notes__)

        def unexpected_startup():
            raise failure from cause

        with patch.object(self, 'test_typed_integer_and_string_request_ids_remain_distinct',
                          unexpected_startup), self.assertRaises(
                              family.runtime.native.OfflineHostError) as caught:
            self._failed_typed_startup()
        self.assertIs(caught.exception, failure)
        self.assertIs(caught.exception.__cause__, cause)
        self.assertEqual(tuple(caught.exception.__notes__), notes)
        self.assertEqual(cause.__notes__, ['EXAMPLE original cause note'])
        rendered = ''.join(traceback.format_exception(caught.exception))
        self.assertIn(str(cause), rendered)
        self.assertIn(cause.__notes__[0], rendered)
        for note in notes:
            self.assertIn(note, rendered)

    def test_typed_startup_failure_renders_original_cause_and_typed_ids(self):
        import traceback
        failure, primary = self._failed_typed_startup()
        notes = [note for note in getattr(failure, '__notes__', ())
                 if note.startswith('Native startup failure: ')]
        self.assertEqual(len(notes), 1)
        self.assertLessEqual(len(notes[0].encode()), 16384)
        detail = json.loads(notes[0][len('Native startup failure: '):])
        self.assertEqual(detail['transport']['type'], 'registered_finite_tool_calls.FiniteToolError')
        self.assertEqual(detail['transport']['reason'], str(primary))
        self.assertIn('inject_original_failure', [row['function'] for row in detail['transport']['trace']])
        self.assertEqual(detail['request_ids'], [
            {'type': 'builtins.int', 'value': 7, 'observed': True},
            {'type': 'builtins.str', 'value': '7', 'observed': True}])
        rendered = ''.join(traceback.format_exception(failure))
        self.assertIn(notes[0], rendered)

    def test_typed_startup_note_handles_absent_server_without_changing_failure(self):
        failure = RuntimeError('EXAMPLE failure before server startup')
        cause = OSError('EXAMPLE original startup cause')
        failure.__cause__ = cause
        _note_typed_startup_failure(SimpleNamespace(server=None, adapter=None), failure)
        self.assertIs(failure.__cause__, cause)
        note = failure.__notes__[0]
        self.assertLessEqual(len(note.encode()), 16384)
        detail = json.loads(note[len('Native startup failure: '):])
        self.assertEqual(detail['worker']['type'], 'builtins.RuntimeError')
        self.assertEqual(detail['worker']['reason'], str(failure))
        self.assertIsNone(detail['transport'])
        self.assertEqual(detail['request_ids'], [
            {'type': 'builtins.int', 'value': 7, 'observed': False},
            {'type': 'builtins.str', 'value': '7', 'observed': False}])

    def test_typed_startup_formatter_failure_cannot_replace_original_error(self):
        def unavailable(*_args):
            raise KeyboardInterrupt('EXAMPLE diagnostic failure')

        with patch(__name__ + '._note_typed_startup_failure', unavailable):
            failure, primary = self._failed_typed_startup()
        self.assertIs(failure.__cause__, primary)
        self.assertFalse(any(note.startswith('Native startup failure: ')
                             for note in failure.__notes__))

    def test_answered_dynamic_id_cannot_reappear_as_permission_request(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 reused_id_after_command_answer=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertEqual(len(self.fixture.spawned), 2)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)

    def test_blocked_poll_decision_does_not_block_terminal_reader(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.poll_prepared, case.poll_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.poll_release)
            self.addCleanup(case.poll_release.set)
            self.assertTrue(self.wait_for_startup(case.poll_prepared, thread, result))
            entered, release = threading.Event(), threading.Event()
            self.addCleanup(release.set)
            original = factory.record
            def blocked(stage, observation):
                if stage == 'finite-tool-decision' and observation.get('tool') == 'finite_poll':
                    entered.set()
                    family.wait_for_release(self, release, 5)
                return original(stage, observation)
            with patch.object(factory, 'record', blocked):
                case.poll_release.set()
                self.assertTrue(entered.wait(5))
                self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                    'threadId': case.scenario.thread_id,
                    'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                deadline = time.monotonic() + 3
                while (case.scenario.thread_id, case.scenario.turn_id) not in factory.server.requests.terminals:
                    self.assertLess(time.monotonic(), deadline, 'reader blocked behind tool decision')
                    time.sleep(.01)
                release.set()
                thread.join(10)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        stages = [json.loads(path.read_bytes())['stage'] for path in
                  (factory.records / 'transport-observations').iterdir()]
        self.assertNotIn('finite-poll-intent', stages)
        self.assertNotIn('finite-poll-intent-aborted', stages)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies[1:]))
        self.assertEqual(factory.server.finite_input.output_bytes_seen,
                         len(b'EXAMPLE finite command output\n'))
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def _bad_tool_pipe(self, option):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', **{option: True})
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertIsNotNone(factory.server.transport_failure)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def test_poll_eof_revokes_and_contains_original_tool(self):
        self._bad_tool_pipe('tool_eof_after_command')

    def test_poll_pipe_swap_revokes_and_contains_original_tool(self):
        self._bad_tool_pipe('tool_swap_after_command')

    def _poll_wait_schedule(self, action, *, record_hook=None):
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools')
        if action in {'terminal', 'exceptional'}:
            # The selected poll wait, rather than a fake startup timeout, owns
            # the arrival of terminal evidence for these fixtures.
            case.no_fake_scheduler = True
        case.poll_prepared, case.poll_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        entered, release, prepared = threading.Event(), threading.Event(), threading.Event()
        self.addCleanup(release.set)
        original = gate_module.select.select
        original_poll = finite_tools.RegisteredFiniteToolCalls._poll
        charged = []
        def prepare_poll(producer, *args, **kwargs):
            if producer.factory is factory:
                # Admission requires the original bound factory methods.
                # This callback runs after admission, before poll persistence
                # and the selected refusal record that the hook observes.
                self.install_poll_record_hook(factory, record_hook)
                prepared.set()
            return original_poll(producer, *args, **kwargs)

        def paused(reads, writes, errors, timeout=None):
            server = factory.server
            gate = None if server is None else server.finite_input
            if (gate is not None and gate.output_stat is not None and len(reads) == 1
                    and type(reads[0]) is int and reads[0] != gate.output_fd
                    and os.fstat(reads[0]).st_ino == gate.output_stat[1]):
                charged.append(gate.output_bytes_seen)
                entered.set()
                family.wait_for_release(self, release, 3)
                return [], [], []
            return original(reads, writes, errors, timeout)

        clock = (_fixture_poll_ticket_clock(factory)
                 if action in {'terminal', 'exceptional'} else nullcontext())
        thread = threading.Thread(target=run, daemon=True)
        completion = (self._join_selected_terminal_failure(factory, thread)
                      if action == 'terminal' else nullcontext())
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), \
                patch.object(gate_module.select, 'select', paused), \
                patch.object(finite_tools.RegisteredFiniteToolCalls, '_poll', prepare_poll), \
                clock, completion as stop_join:
            self.addCleanup(family.finish_worker, self, thread, case.poll_release, release)
            self.addCleanup(case.poll_release.set)
            case.poll_release.set()
            thread.start()
            try:
                self.assertTrue(self.wait_for_startup(prepared, thread, result))
                self.assertTrue(case.poll_prepared.is_set())
                self.assertTrue(entered.wait(5), 'the original poll must reach its owned pipe wait')
                self.assertIsNone(factory.server.transport_failure)
                gate = factory.server.finite_input
                charged_before = charged[0]
                if action in {'terminal', 'exceptional'}:
                    if action == 'exceptional':
                        with self.assertRaisesRegex(protocol.PreparationError,
                                                    'registered-terminal-before-bound-turn'):
                            factory.server.requests.observe_response({'result': {'thread': {
                                'id': case.scenario.thread_id, 'turns': [
                                    {'id': case.scenario.turn_id, 'status': 'completed', 'items': []},
                                    {'id': 'EXAMPLE-unrelated-turn', 'status': 'completed', 'items': []}]}}})
                        self.assertEqual(gate.lifecycle.phase, 'fault')
                    else:
                        self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                            'threadId': case.scenario.thread_id,
                            'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                    deadline = time.monotonic() + 3
                    while (case.scenario.thread_id, case.scenario.turn_id) not in factory.server.requests.terminals:
                        self.assertLess(time.monotonic(), deadline, 'reader blocked on pipe wait')
                        time.sleep(.01)
                else:
                    closed = threading.Event()
                    closer = threading.Thread(target=lambda: (gate.close(), closed.set()), daemon=True)
                    self.addCleanup(family.finish_worker, self, closer, release,
                                    case.poll_release, join_seconds=3)
                    closer.start()
                    self.assertTrue(closed.wait(3), 'close blocked on pipe wait')
                    closer.join(3)
                time.sleep(1.1)
                release.set()
            except BaseException:
                if stop_join is not None:
                    stop_join.set()
                raise
            finally:
                case.poll_release.set()
                release.set()
                thread.join(10)
                self.assertFalse(thread.is_alive(), 'original poll worker did not drain')
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        if action == 'exceptional':
            self.assertEqual(gate.output_bytes_seen, charged_before)
            self.assertFalse(any(reply.get('id') == 'EXAMPLE-request-EXAMPLE-poll-call'
                                 and reply.get('result', {}).get('success') is True
                                 for reply in self.fixture.spawned[0].replies))
            self.assertTrue(gate.cleanup_attempted)
            self.assertTrue(gate.closed_lifetime.contained)
            with self.assertRaises(BlockingIOError):
                os.read(case.tool_read, 1)
        return factory, result[0]

    def install_poll_record_hook(self, factory, hook):
        if hook is not None:
            original = factory.record
            self.enterContext(patch.object(factory, 'record',
                lambda stage, observation: hook(original, stage, observation)))

    def test_exceptional_projection_during_poll_pipe_wait(self):
        self._poll_wait_schedule('exceptional')

    def test_exceptional_poll_shutdown_joins_the_original_record_writer(self):
        entered, release, joining = threading.Event(), threading.Event(), threading.Event()
        writers = []
        original_join = threading.Thread.join
        def record(original_record, stage, observation):
            if stage == 'finite-tool-refusal':
                writers.append(threading.current_thread())
                entered.set()
                self.assertTrue(release.wait(10), 'original poll record writer was not released')
            return original_record(stage, observation)
        def join(worker, *args, **options):
            if entered.wait(3) and worker in writers:
                joining.set()
                release.set()
            return original_join(worker, *args, **options)
        try:
            with patch.object(threading.Thread, 'join', join):
                self._poll_wait_schedule('exceptional', record_hook=record)
                self.assertTrue(entered.is_set(), 'original poll refusal record was not observed')
                self.assertTrue(joining.is_set(), 'factory shutdown did not join its original poll record writer')
                self.assertTrue(all(not worker.is_alive() for worker in writers))
        finally:
            release.set()
            for worker in writers:
                original_join(worker, 10)

    def test_exceptional_poll_pending_writer_reports_unresolved_then_drains(self):
        release, entered = threading.Event(), threading.Event()
        observing, failures = [], []
        def record(original, stage, observation):
            if not observing:
                server = original.__self__.server
                close = server.close
                def observe_close():
                    try:
                        return close()
                    except BaseException as failure:
                        failures.append(failure)
                        raise
                self.enterContext(patch.object(server, 'close', observe_close))
                observing.append(True)
            if stage == 'finite-tool-refusal':
                entered.set()
                self.assertTrue(release.wait(10), 'pending original writer was not released')
            return original(stage, observation)
        try:
            factory, _failure = self._poll_wait_schedule('exceptional', record_hook=record)
            self.assertTrue(entered.wait(5), 'original pending writer did not reach its refusal record')
            self.assertTrue(any(failure.app_server_cleanup['resources_closed'] is False
                                for failure in failures if hasattr(failure, 'app_server_cleanup')))
            self.assertTrue(any(worker.is_alive() for worker, _ in factory.server._worker_snapshot()))
        finally:
            release.set()
        self.fixture.drain_factory_workers(factory)
        self.assertTrue(all(not worker.is_alive() for worker, _ in factory.server._worker_snapshot()))

    def worker_server(self):
        server = object.__new__(family.runtime._RegisteredServer)
        server._worker_lock, server._workers, server._workers_closed = threading.Lock(), [], False
        server.requests = SimpleNamespace(lock=threading.Lock(), threads=[])
        server._reader_threads = []
        return server

    def test_shutdown_drains_cleanup_registered_by_a_joined_worker(self):
        server = self.worker_server()
        parent_release, cleanup_release = threading.Event(), threading.Event()
        joined = []
        original_join = threading.Thread.join
        def cleanup():
            self.assertTrue(cleanup_release.wait(3))
        def parent():
            self.assertTrue(parent_release.wait(3))
            server._start_worker(cleanup, 'EXAMPLE-owned-cleanup', cleanup=True)
        def join(worker, *args, **options):
            joined.append(worker.name)
            (parent_release if worker.name == 'EXAMPLE-owned-parent' else cleanup_release).set()
            return original_join(worker, *args, **options)
        server._start_worker(parent, 'EXAMPLE-owned-parent')
        try:
            with patch.object(threading.Thread, 'join', join):
                server._join_readers()
            self.assertIn('EXAMPLE-owned-cleanup', joined)
            self.assertTrue(all(not worker.is_alive() for worker, _ in server._worker_snapshot()))
        finally:
            parent_release.set()
            cleanup_release.set()
            server._join_readers(timeout=3)

    def test_shutdown_rechecks_cleanup_registered_after_the_final_snapshot(self):
        server = self.worker_server()
        parent_release, cleanup_release = threading.Event(), threading.Event()
        def parent():
            self.assertTrue(parent_release.wait(3))
            server._start_worker(lambda: cleanup_release.wait(3), 'EXAMPLE-late-cleanup', cleanup=True)
        server._start_worker(parent, 'EXAMPLE-final-snapshot-parent')
        worker = server._workers[0][0]
        original_snapshot = server._worker_snapshot
        snapshots = []
        def snapshot():
            observed = original_snapshot()
            snapshots.append(observed)
            if len(snapshots) == 2:
                parent_release.set()
                worker.join(3)
                self.assertFalse(worker.is_alive())
            return observed
        try:
            with patch.object(server, '_worker_snapshot', snapshot), \
                    self.assertRaisesRegex(ValueError, 'workers did not stop'):
                server._join_readers(timeout=0)
        finally:
            parent_release.set()
            cleanup_release.set()
            server._join_readers(timeout=3)

    def test_shutdown_refuses_pending_start_and_fresh_worker_after_close(self):
        server = self.worker_server()
        for timeout in (None, True, float('inf'), float('nan'), -1, 13):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, 'bounded worker-drain'):
                server._join_readers(timeout=timeout)
        worker = threading.Thread(target=lambda: None)
        ready = threading.Event()
        server._workers.append((worker, ready))
        with self.assertRaisesRegex(ValueError, 'workers did not stop'):
            server._join_readers(timeout=0)
        ready.set()
        server._join_readers()
        called = []
        with self.assertRaisesRegex(ValueError, 'startup after close'):
            server._start_worker(lambda: called.append(True), 'EXAMPLE-forbidden-worker')
        self.assertEqual(called, [])

    def test_shutdown_never_joins_its_current_worker(self):
        server = self.worker_server()
        observed = []
        def worker():
            try:
                server._join_readers()
            except ValueError as failure:
                observed.append(str(failure))
        server._start_worker(worker, 'EXAMPLE-self-worker')
        server._join_readers()
        self.assertEqual(observed, ['Registered transport workers did not stop.'])

    def test_failed_worker_start_remains_bounded_and_joinable(self):
        server = self.worker_server()
        with patch.object(threading.Thread, 'start', side_effect=RuntimeError('EXAMPLE thread start failed')), \
                self.assertRaisesRegex(RuntimeError, 'thread start failed'):
            server._start_worker(lambda: None, 'EXAMPLE-unstarted-worker')
        server._join_readers(timeout=0)
        self.assertTrue(all(started.is_set() and not worker.is_alive() for worker, started in server._workers))

    def test_worker_shutdown_preserves_original_cleanup_failure_and_metadata(self):
        server = self.worker_server()
        server.lifetime = SimpleNamespace(contained=False)
        primary = RuntimeError('EXAMPLE original containment failure')
        primary.app_server_cleanup = {'all_contained': False, 'resources_closed': False,
            'errors': ['EXAMPLE original error'], 'uncertainty': 'EXAMPLE retained uncertainty'}
        with patch.object(server, '_close_transport', side_effect=primary), \
                patch.object(server, '_join_readers', side_effect=ValueError('EXAMPLE pending worker')), \
                self.assertRaises(RuntimeError) as caught:
            server.close()
        self.assertIs(caught.exception, primary)
        self.assertEqual(primary.app_server_cleanup, {'all_contained': False, 'resources_closed': False,
            'errors': ['EXAMPLE original error', 'ValueError'], 'uncertainty': 'EXAMPLE retained uncertainty'})

    def test_terminal_during_poll_wait_revokes_before_reply(self):
        self._poll_wait_schedule('terminal')

    def test_close_during_poll_wait_is_responsive_and_deadline_refuses(self):
        self._poll_wait_schedule('close')

    def _bad_poll_identity(self, option):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', **{option: True})
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertEqual(len(self.fixture.spawned), 2)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)

    def test_wrong_turn_poll_refuses_before_process_input(self):
        self._bad_poll_identity('poll_wrong_turn')

    def test_epoch_drift_poll_refuses_before_process_input(self):
        self._bad_poll_identity('poll_epoch_drift')

    def test_replayed_poll_call_refuses_without_second_delivery(self):
        self._bad_poll_identity('replay_poll')

    def _terminal_during_command(self, stage, *, exceptional=False):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', no_fake_scheduler=stage == 'launch')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            self.addCleanup(case.command_release.set)
            entered, release, prepared = threading.Event(), threading.Event(), threading.Event()
            self.addCleanup(release.set)
            self.addCleanup(family.finish_worker, self, thread, case.command_release, release)
            original_record = factory.record
            original_launch = family.runtime._Containment.launch
            def blocked_record(name, observation):
                if ((stage == 'before-intent' and name == 'finite-tool-decision'
                     and observation.get('tool') == 'finite_command')
                        or (stage == 'during-intent' and name == 'finite-tool-command-intent')):
                    entered.set()
                    family.wait_for_release(self, release, 5)
                value = original_record(name, observation)
                if ((stage == 'intent' and name == 'finite-tool-command-intent')
                        or (stage == 'gate' and name == 'tool-contained')):
                    entered.set()
                    family.wait_for_release(self, release, 5)
                return value
            def blocked_launch(lifetime, command, home, **kwargs):
                if lifetime.role == 'tool':
                    prepared.set()
                process = original_launch(lifetime, command, home, **kwargs)
                if lifetime.role == 'tool':
                    entered.set()
                    family.wait_for_release(self, release, 5)
                return process
            patcher = (patch.object(factory, 'record', blocked_record) if stage in {'before-intent', 'during-intent', 'intent', 'gate'}
                       else patch.object(family.runtime._Containment, 'launch', blocked_launch))
            with ExitStack() as stage_hooks:
                stop_join = None
                if stage == 'launch':
                    stage_hooks.enter_context(patcher)
                    stop_join = stage_hooks.enter_context(self._join_selected_terminal_failure(factory, thread))
                    case.command_release.set()
                thread.start()
                try:
                    self.assertTrue(self.wait_for_startup(
                        prepared if stage == 'launch' else case.command_prepared, thread, result))
                    self.assertTrue(case.command_prepared.is_set())
                    if stage != 'launch':
                        stage_hooks.enter_context(patcher)
                    case.command_release.set()
                    self.assertTrue(entered.wait(5))
                    if exceptional:
                        with self.assertRaisesRegex(protocol.PreparationError,
                                                    'registered-terminal-before-bound-turn'):
                            factory.server.requests.observe_response({'result': {'thread': {
                                'id': case.scenario.thread_id, 'turns': [
                                    {'id': case.scenario.turn_id, 'status': 'completed', 'items': []},
                                    {'id': 'EXAMPLE-unrelated-turn', 'status': 'completed', 'items': []}]}}})
                        self.assertEqual(factory.server.finite_input.lifecycle.phase, 'fault')
                    else:
                        self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                            'threadId': case.scenario.thread_id,
                            'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                    deadline = time.monotonic() + 3
                    while (case.scenario.thread_id, case.scenario.turn_id) not in factory.server.requests.terminals:
                        self.assertLess(time.monotonic(), deadline, 'reader blocked during command callout')
                        time.sleep(.01)
                    release.set()
                except BaseException:
                    if stop_join is not None:
                        stop_join.set()
                    raise
                finally:
                    case.command_release.set()
                    release.set()
                    thread.join(10)
                    self.assertFalse(thread.is_alive(), 'original command worker did not drain')
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertEqual(len(self.fixture.spawned), 1 if stage in {'before-intent', 'during-intent', 'intent'} else 2)
        if stage in {'launch', 'gate'}:
            self.assertTrue(self.fixture.spawned[1].process.alive is False)
        return factory

    def test_exceptional_projection_during_command_decision_and_intent(self):
        for stage in ('before-intent', 'during-intent'):
            with self.subTest(stage=stage):
                fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                fixture.setUp()
                try:
                    factory = fixture._terminal_during_command(stage, exceptional=True)
                    end = time.monotonic() + 3
                    while True:
                        records = [json.loads(path.read_text()) for path in
                                   (factory.records / 'transport-observations').iterdir()]
                        stages = [row['stage'] for row in records]
                        if stage != 'during-intent' or 'finite-command-intent-aborted' in stages:
                            break
                        self.assertLess(time.monotonic(), end, stages)
                        time.sleep(.001)
                    self.assertEqual(stages.count('finite-tool-command-intent'),
                                     int(stage == 'during-intent'))
                    self.assertEqual(stages.count('finite-command-intent-aborted'),
                                     int(stage == 'during-intent'))
                finally:
                    family.cleanup_helper(self, fixture)

    def test_terminal_during_decision_callout_admits_no_command_intent(self):
        """Callback terminal precedes intent admission."""
        factory = self._terminal_during_command('before-intent')
        stages = [json.loads(path.read_bytes())['stage'] for path in
                  (factory.records / 'transport-observations').iterdir()]
        self.assertNotIn('finite-tool-command-intent', stages)
        self.assertNotIn('finite-command-intent-aborted', stages)

    def test_terminal_during_command_intent_persistence_aborts_reservation(self):
        """Preterminal reservation has no late grant."""
        factory = self._terminal_during_command('during-intent')
        stages = [json.loads(path.read_bytes())['stage'] for path in
                  (factory.records / 'transport-observations').iterdir()]
        self.assertEqual(stages.count('finite-tool-command-intent'), 1)
        self.assertEqual(stages.count('finite-command-intent-aborted'), 1)
        records = [json.loads(path.read_bytes()) for path in
                   (factory.records / 'transport-observations').iterdir()]
        reserved = next(row['observation'] for row in records
                        if row['stage'] == 'finite-tool-command-intent')
        aborted = next(row['observation'] for row in records
                       if row['stage'] == 'finite-command-intent-aborted')
        self.assertEqual(reserved['intent_state'], 'reserved')
        self.assertEqual(reserved['reservation_generation'],
                         aborted['reservation_generation'])
        self.assertLess(reserved['reservation_lifecycle_generation'],
                        aborted['abort_lifecycle_generation'])

    def _command_read_projection_schedule(self, *, exceptional=False):
        """Terminal projection and revocation fence the captured command output path."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        factory = self.fixture.factory(case)
        entered, release, outcome = threading.Event(), threading.Event(), []
        original_read = gate_module.RegisteredFiniteInput.read_stdout

        def paused(gate, descriptor, deadline, **kwargs):
            params = kwargs.get('params')
            if (not entered.is_set() and type(params) is dict
                    and params.get('tool') == 'finite_command'):
                entered.set()
                release.wait(5)
            return original_read(gate, descriptor, deadline, **kwargs)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, 'read_stdout', paused):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.addCleanup(release.set)
            try:
                self.assertTrue(self.wait_for_startup(entered, worker, outcome))
                gate = factory.server.finite_input
                self.assertEqual(gate.output_bytes_seen, 0)
                if exceptional:
                    with self.assertRaisesRegex(protocol.PreparationError,
                                                'registered-terminal-before-bound-turn'):
                        factory.server.requests.observe_response({'result': {'thread': {
                            'id': case.scenario.thread_id, 'turns': [
                                {'id': case.scenario.turn_id, 'status': 'completed', 'items': []},
                                {'id': 'EXAMPLE-unrelated-turn', 'status': 'completed', 'items': []}]}}})
                    self.assertEqual(gate.lifecycle.phase, 'fault')
                else:
                    self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                        'threadId': case.scenario.thread_id,
                        'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                end = time.monotonic() + 3
                while gate.lifecycle.phase != ('fault' if exceptional else 'terminal'):
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
            finally:
                release.set()
                worker.join(12)
        self.assertEqual(gate.output_bytes_seen, 0)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(os.read(gate.output_fd, 4096),
                         b'EXAMPLE finite command output\n')
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        self.assertIsInstance(outcome[0], BaseException)
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_terminal_before_original_command_stdout_effect_consumes_no_bytes(self):
        self._command_read_projection_schedule()

    def test_exceptional_projection_before_original_command_stdout_effect(self):
        self._command_read_projection_schedule(exceptional=True)

    def test_terminal_during_clean_exit_tail_refresh_preserves_unread_tail(self):
        """Clean-exit and reply reobservation preserve unread output after refusal."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 natural_tool_exit=True, materialize_on_turn_start=True)
        factory = self.fixture.factory(case)
        entered, release, outcome = threading.Event(), threading.Event(), []
        exited = []
        original_commit = family.runtime._RegisteredServer._commit_tool_reply
        original_read = gate_module.RegisteredFiniteInput.read_stdout
        tail = b'EXAMPLE late clean tail\n'

        def exit_before_reply(server, message, response, deadline, *, refusal=False):
            if (not exited and not refusal
                    and message.get('params', {}).get('tool') == 'finite_command'
                    and response.get('result', {}).get('success') is True):
                tool = self.fixture.spawned[1]
                case.tool_stream.put(tail.decode())
                tool.returncode = 0
                tool.process.alive = False
                case.tool_stream.put('')
                exited.append(True)
            return original_commit(server, message, response, deadline, refusal=refusal)

        def paused(gate, descriptor, deadline, **kwargs):
            if (gate.terminal_code == 0 and not entered.is_set()
                    and kwargs.get('params', {}).get('tool') == 'finite_command'):
                entered.set()
                release.wait(5)
            return original_read(gate, descriptor, deadline, **kwargs)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                family.runtime._RegisteredServer, '_commit_tool_reply', exit_before_reply), patch.object(
                gate_module.RegisteredFiniteInput, 'read_stdout', paused):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.addCleanup(release.set)
            try:
                self.assertTrue(self.wait_for_startup(entered, worker, outcome))
                gate = factory.server.finite_input
                self.assertEqual(gate.output_bytes_seen,
                                 len(b'EXAMPLE finite command output\n'))
                self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                    'threadId': case.scenario.thread_id,
                    'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                end = time.monotonic() + 3
                while gate.lifecycle.phase != 'terminal':
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
            finally:
                release.set()
                worker.join(12)
        self.assertEqual(exited, [True])
        self.assertEqual(gate.output_bytes_seen,
                         len(b'EXAMPLE finite command output\n'))
        self.assertEqual(os.read(gate.output_fd, 4096), tail)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertIsInstance(outcome[0], BaseException)
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_terminal_after_reply_ticket_before_atomic_commit_refuses_success(self):
        """An integration ticket cannot outrun terminal request evidence."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        factory = self.fixture.factory(case)
        entered, release, outcome = threading.Event(), threading.Event(), []
        original_commit = gate_module.RegisteredFiniteInput.commit_reply_observation

        def paused(gate, ticket, producer, message, response, deadline,
                   frame, writer, refusal):
            if (not entered.is_set() and not refusal
                    and message.get('params', {}).get('tool') == 'finite_command'):
                entered.set()
                family.wait_for_release(self, release, 5)
            return original_commit(gate, ticket, producer, message, response,
                                   deadline, frame, writer, refusal)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, 'commit_reply_observation', paused):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.addCleanup(release.set)
            try:
                self.assertTrue(self.wait_for_startup(entered, worker, outcome))
                gate = factory.server.finite_input
                self.assertEqual(gate.output_bytes_seen,
                                 len(b'EXAMPLE finite command output\n'))
                self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                    'threadId': case.scenario.thread_id,
                    'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
                end = time.monotonic() + 3
                while gate.lifecycle.phase != 'terminal':
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
            finally:
                release.set()
                worker.join(12)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(gate.output_bytes_seen,
                         len(b'EXAMPLE finite command output\n'))
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        self.assertIsInstance(outcome[0], BaseException)
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_terminal_after_command_intent_prevents_tool_launch(self):
        self._terminal_during_command('intent')

    def test_terminal_during_owned_tool_launch_contains_child(self):
        self._terminal_during_command('launch')

    def test_nonblocking_gate_write_failure_faults_before_command_read(self):
        """T07 failed effect cannot leave an accepting command-effect phase."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome = []
        original_write = os.write

        def denied(fd, data):
            if self.is_tool_execution_gate(fd, data):
                raise BlockingIOError('EXAMPLE gate backpressure')
            return original_write(fd, data)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            with patch.object(os, 'write', denied):
                case.command_release.set()
                worker.join(12)
        self.assertEqual(len(outcome), 1)
        gate = factory.server.finite_input
        self.assertEqual(gate.lifecycle.phase, 'fault')
        self.assertEqual(gate.output_bytes_seen, 0)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_terminal_before_tool_gate_release_contains_unrun_child(self):
        writes = []
        original_write = os.write

        def counted(fd, data):
            if self.is_tool_execution_gate(fd, data):
                writes.append(fd)
            return original_write(fd, data)

        with patch.object(os, 'write', counted):
            factory = self._terminal_during_command('gate')
        self.assertEqual(writes, [], 'revocation-first issued a real child gate byte')
        lifecycle = factory.server.finite_input.lifecycle
        self.assertFalse(any(kind == 'registered-gate'
                             for kind, _binding in lifecycle.authority_commits))
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))

    def test_transport_fault_contains_pending_birth_while_tool_record_blocks(self):
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        entered, release, result = threading.Event(), threading.Event(), []
        original_record = factory.record

        def blocked_record(name, observation):
            if name == 'tool-contained':
                entered.set()
                release.wait(10)
            return original_record(name, observation)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        self.addCleanup(release.set)
        self.addCleanup(case.command_release.set)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, result))
            with patch.object(factory, 'record', blocked_record):
                case.command_release.set()
                self.assertTrue(entered.wait(10))
                gate = factory.server.finite_input
                pending = gate.pending_lifetime
                self.assertIsNotNone(pending)
                self.assertIsNone(factory.server.finite_tools.lifetime)
                self.assertEqual(gate.cleanup_phase(), 'owned-active')
                host = factory.server.lifetime
                host_handle, tool_handle = host.namespace_handle, pending.namespace_handle
                self.assertNotEqual(self.fixture.namespace_handles[host_handle],
                                    self.fixture.namespace_handles[tool_handle])
                host_release, tool_release, tool_exited = (threading.Event() for _ in range(3))
                original_host_terminate = host.controller.terminate
                original_tool_stop = pending._stop_namespace

                def paused_host_terminate(*args, **kwargs):
                    # Preserve the host's original owned termination, parking
                    # it before its signal while tool cleanup proceeds.
                    family.wait_for_release(self, host_release, 10)
                    return original_host_terminate(*args, **kwargs)

                def paused_tool_stop():
                    # The original monitor has signalled and reaped the tool;
                    # retain its namespace handle until both oracles run.
                    tool_exited.set()
                    family.wait_for_release(self, tool_release, 10)
                    return original_tool_stop()

                with patch.object(host.controller, 'terminate', paused_host_terminate), \
                        patch.object(pending, '_stop_namespace', paused_tool_stop):
                    try:
                        factory.server._fail_transport(RuntimeError('EXAMPLE fault during tool record'))
                        self.assertTrue(tool_exited.wait(8))
                        self.assertEqual(len(self.fixture.spawned), 2)
                        self.assertIs(host.process, self.fixture.spawned[0])
                        self.assertIs(pending.process, self.fixture.spawned[1])
                        self.assertTrue(host.process.process.alive)
                        self.assertEqual(host.process.process.signals, [])
                        self.assertFalse(pending.process.process.alive)
                        self.assertEqual(pending.process.process.signals, [family.signal.SIGTERM])
                        self.assertTrue(pending.termination['child_exit_confirmed'])
                        self.assertTrue(pending.termination['child_reaped'])
                        self.assertEqual(family.runtime.select.select([tool_handle], [], [], 0),
                                         ([tool_handle], [], []))
                        self.assertEqual(family.runtime.select.select([host_handle], [], [], 0),
                                         ([], [], []), 'live host readiness must use its own namespace child')
                        tool_release.set()
                        until = time.monotonic() + 8
                        while gate.cleanup_phase() != 'contained' and time.monotonic() < until:
                            time.sleep(.005)
                        self.assertEqual(gate.cleanup_phase(), 'contained')
                        self.assertFalse(pending.process.process.alive)
                        self.assertFalse(release.is_set(), 'cleanup must finish while record remains blocked')
                    finally:
                        tool_release.set()
                        host_release.set()
                        release.set()
                        worker.join(12)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_pending_birth_launch_observer_timeout_survives_owner_completion(self):
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        record_entered, release_record = threading.Event(), threading.Event()
        owner_entered, release_owner = threading.Event(), threading.Event()
        observer_entered = threading.Event()
        result, calls = [], []
        primary = RuntimeError('EXAMPLE pending-birth transport fault')
        original_record = factory.record

        def blocked_record(name, observation):
            if name == 'tool-contained':
                record_entered.set()
                if not release_record.wait(12):
                    raise AssertionError('EXAMPLE pending record release missing')
            return original_record(name, observation)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        self.addCleanup(release_record.set)
        self.addCleanup(release_owner.set)
        self.addCleanup(case.command_release.set)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release_record, release_owner)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, result))
            with patch.object(factory, 'record', blocked_record):
                case.command_release.set()
                self.assertTrue(record_entered.wait(10))
                gate = factory.server.finite_input
                pending = gate.pending_lifetime
                self.assertIsNotNone(pending)
                original_effect = pending.controller.terminate
                original_wait = pending._termination_finished.wait

                def paused_effect(*args, **kwargs):
                    calls.append(1)
                    # This owner cannot complete before its callback returns.
                    # A peer may publish its timeout before the caller resumes.
                    self.assertEqual(gate.cleanup_phase(), 'cleanup-pending')
                    owner_entered.set()
                    if not release_owner.wait(12):
                        raise AssertionError('EXAMPLE pending owner release missing')
                    return original_effect(*args, **kwargs)

                def failed_observation(timeout=None):
                    if timeout == 10 and not observer_entered.is_set():
                        observer_entered.set()
                        release_owner.set()
                        self.assertTrue(original_wait(8))
                        return False
                    return original_wait(timeout)

                with patch.object(pending.controller, 'terminate', paused_effect), patch.object(
                        pending._termination_finished, 'wait', failed_observation):
                    factory.server._fail_transport(primary)
                    self.assertTrue(owner_entered.wait(5))
                    release_record.set()
                    self.assertTrue(observer_entered.wait(8))
                    worker.join(12)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(calls, [1])
        self.assertTrue(pending.contained)
        self.assertTrue(pending.termination_recorded)
        self.assertEqual(gate.cleanup_phase(), 'unknown')
        self.assertTrue(gate.cleanup_unresolved)
        self.assertIn('timeout', [item.kind for item in gate.cleanup_observations])
        self.assertIs(factory.server.transport_failure, primary)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(gate.output_bytes_seen, 0)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_pending_birth_timeout_commits_before_fault_caller_resumes(self):
        """A peer's original timeout may commit before the fault caller resumes."""
        timeout_committed = threading.Event()
        caller = threading.current_thread()
        phases = []
        original_fault = family.runtime._RegisteredServer._fail_transport
        original_observation = family.runtime._Containment._record_observation

        def observe(lifetime, *args, **kwargs):
            result = original_observation(lifetime, *args, **kwargs)
            if lifetime.role == 'tool' and result.kind == 'timeout':
                phases.append(lifetime.factory.server.finite_input.cleanup_phase())
                timeout_committed.set()
            return result

        def fault(server, failure):
            result = original_fault(server, failure)
            if (threading.current_thread() is caller
                    and str(failure) == 'EXAMPLE pending-birth transport fault'):
                # The original fault publisher has released every request and
                # gate lock. Let the real peer finish its failed observation
                # before this caller resumes its fixture assertions.
                self.assertTrue(timeout_committed.wait(8))
            return result

        with patch.object(family.runtime._Containment, '_record_observation', observe), \
                patch.object(family.runtime._RegisteredServer, '_fail_transport', fault):
            self.test_pending_birth_launch_observer_timeout_survives_owner_completion()
        self.assertTrue(timeout_committed.is_set())
        self.assertEqual(phases, ['unknown'])

    def test_production_command_window_is_shared_by_intake_and_validation(self):
        clock = SimpleNamespace(monotonic=lambda: 100.0)
        cases = ((True, 'finite_command', 130.0), (True, 'finite_poll', 115.0),
                 (False, 'finite_command', 115.0), (True, 'unregistered', 115.0))
        with patch.object(TRANSPORT, 'time', clock), patch.object(finite_tools, 'time', clock):
            for production, tool, expected in cases:
                with self.subTest(production=production, tool=tool):
                    lifecycle = gate_module._FiniteLifecycle(clock=clock.monotonic)
                    lifecycle.select('EXAMPLE-epoch', ('EXAMPLE-thread', 'EXAMPLE-turn'), 115.0)
                    factory = SimpleNamespace(production_live=production)
                    producer = SimpleNamespace(factory=factory)
                    pending = []
                    server = SimpleNamespace(factory=factory, _request_ids=set(), finite_tools=producer,
                                             finite_input=SimpleNamespace(lifecycle=lifecycle),
                                             _tool_queue=SimpleNamespace(put_nowait=pending.append))
                    message = {'id': 1, 'method': 'item/tool/call', 'params': {
                        'threadId': 'EXAMPLE-thread', 'turnId': 'EXAMPLE-turn', 'callId': 'EXAMPLE-tool', 'tool': tool}}
                    family.runtime._RegisteredServer._reply(server, message)
                    self.assertEqual(pending, [(message, expected)])
                    self.assertEqual(lifecycle.pending[(int, 1)][2], expected)
                    validate = finite_tools.RegisteredFiniteToolCalls._require_deadline
                    validate(producer, expected, tool=tool)
                    with self.assertRaises(finite_tools.FiniteToolError):
                        validate(producer, expected + 1, tool=tool)
                    with self.assertRaises(finite_tools.FiniteToolError):
                        validate(producer, clock.monotonic(), tool=tool)

    def test_expired_queued_command_refuses_before_owned_tool_effect(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', short_command_deadline=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        original = factory.record
        def delayed(stage, observation):
            value = original(stage, observation)
            if stage == 'finite-tool-command-intent':
                time.sleep(.1)
            return value
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, thread, result))
            with patch.object(factory, 'record', delayed):
                case.command_release.set()
                thread.join(15)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_bounded_dynamic_queue_faults_while_decision_blocks_reader_free(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', flood_tool_queue=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        entered, release = threading.Event(), threading.Event()
        case.flood_ready = entered
        result = []
        original = factory.record
        def blocked(stage, observation):
            if stage == 'finite-tool-decision' and observation.get('tool') == 'finite_command':
                entered.set()
                release.wait(5)
            return original(stage, observation)
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.command_release, release)
            self.addCleanup(case.command_release.set)
            self.addCleanup(release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, thread, result))
            with patch.object(factory, 'record', blocked):
                case.command_release.set()
                self.assertTrue(entered.wait(5))
                deadline = time.monotonic() + 3
                while factory.server.transport_failure is None:
                    self.assertLess(time.monotonic(), deadline, 'reader blocked behind tool decision')
                    time.sleep(.01)
                release.set()
                thread.join(12)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_capture_changed_after_registration_refuses_before_command(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, thread, result))
            path = case.home / 'finite-tool-capture.json'
            capture = json.loads(path.read_text())
            capture['request']['tools'].append({'name': 'write_stdin'})
            path.write_text(json.dumps(capture))
            case.command_release.set()
            thread.join(10)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_capture_changed_during_decision_refuses_before_tool_launch(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        result = []
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, thread, result))
            entered, release = threading.Event(), threading.Event()
            self.addCleanup(release.set)
            original = factory.record
            def blocked(stage, observation):
                value = original(stage, observation)
                if stage == 'finite-tool-decision' and observation.get('tool') == 'finite_command':
                    entered.set()
                    release.wait(5)
                return value
            with patch.object(factory, 'record', blocked):
                case.command_release.set()
                self.assertTrue(entered.wait(5))
                path = case.home / 'finite-tool-capture.json'
                capture = json.loads(path.read_text())
                capture['request']['tools'].append({'name': 'write_stdin'})
                path.write_text(json.dumps(capture))
                release.set()
                thread.join(10)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(len(self.fixture.spawned), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_capture_changed_after_command_output_refuses_before_reply(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', no_fake_scheduler=True)
        factory = self.fixture.factory(case)
        original = family.runtime._RegisteredServer._commit_tool_reply
        def change_before_reply(server, message, response, deadline, *, refusal=False):
            if message['id'] == 'EXAMPLE-request-EXAMPLE-command-call' and not refusal:
                path = case.home / 'finite-tool-capture.json'
                capture = json.loads(path.read_text())
                capture['request']['tools'].append({'name': 'write_stdin'})
                path.write_text(json.dumps(capture))
            return original(server, message, response, deadline, refusal=refusal)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                family.runtime._RegisteredServer, '_commit_tool_reply', change_before_reply), \
                self.assertRaises(ValueError):
            factory.run()
        self.fixture.spawned[0].stdin.stream.require_healthy()
        self.assertIs(type(factory.server.transport_failure), finite_tools.FiniteToolError)
        self.assertEqual(str(factory.server.transport_failure),
                         'Captured fake-server catalog changed after registration.')
        self.assertEqual(len(self.fixture.spawned), 2)
        self.assertEqual(len(self.fixture.spawned[0].replies), 1)
        self.assertIn('error', self.fixture.spawned[0].replies[0])
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_factory_authority_drift_before_reply_observation_refuses(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        factory = self.fixture.factory(case)
        original = gate_module.RegisteredFiniteInput.issue_reply_observation
        changed = []

        def issue(gate, producer, message, response, deadline, frame, refusal):
            if (not changed and not refusal
                    and message.get('params', {}).get('tool') == 'finite_command'):
                factory.policy_bytes = b'EXAMPLE changed policy bytes'
                changed.append(True)
            return original(gate, producer, message, response, deadline, frame, refusal)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, 'issue_reply_observation', issue), \
                self.assertRaises(ValueError):
            factory.run()
        self.assertEqual(changed, [True])
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_capture_drift_while_writer_waits_refuses_final_reply(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        ticket_issued = threading.Event()
        result = []
        original = gate_module.RegisteredFiniteInput.issue_reply_observation
        def observed(gate, producer, message, response, deadline, frame, refusal):
            ticket = original(gate, producer, message, response, deadline, frame, refusal)
            if (ticket is not None and not refusal
                    and message['id'] == 'EXAMPLE-request-EXAMPLE-command-call'):
                ticket_issued.set()
            return ticket
        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module.RegisteredFiniteInput, 'issue_reply_observation', observed):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.addCleanup(family.finish_worker, self, thread, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, thread, result))
            writer = factory.server.process.stdin._lock
            self.assertTrue(writer.acquire(timeout=2))
            try:
                case.command_release.set()
                self.assertTrue(ticket_issued.wait(10))
                path = case.home / 'finite-tool-capture.json'
                capture = json.loads(path.read_text())
                capture['request']['tools'].append({'name': 'write_stdin'})
                path.write_text(json.dumps(capture))
            finally:
                writer.release()
            thread.join(12)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], BaseException)
        process = self.fixture.spawned[0]
        process.stdin.stream.require_healthy()
        self.assertIs(type(factory.server.transport_failure), finite_tools.FiniteToolError)
        self.assertEqual(str(factory.server.transport_failure),
                         'Captured fake-server catalog changed after registration.')
        self.assertEqual(len(process.replies), 1)
        self.assertEqual(process.replies[0], {'id': 'EXAMPLE-request-EXAMPLE-command-call',
            'error': {'code': -32602, 'message': 'Registered finite tool refused.'}})
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])


    def _terminal_wait_schedule(self, method, *, before_wait):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome = []
        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            end = time.monotonic() + 3
            while lifecycle.phase != 'await-command':
                self.assertLess(time.monotonic(), end)
                time.sleep(.001)
            observed = threading.Event()
            result = []
            original_wait = lifecycle.condition.wait
            def wait(timeout=None):
                observed.set()
                return original_wait(timeout)
            def host_wait():
                try:
                    result.append(server.await_finite_progress(
                        host_deadline=time.monotonic() + 3))
                except BaseException as failure:
                    result.append(failure)
            with patch.object(lifecycle.condition, 'wait', wait):
                waiter = None
                if not before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.assertTrue(observed.wait(2))
                params = {'threadId': case.scenario.thread_id}
                if method.startswith('turn/'):
                    params['turn'] = {'id': case.scenario.turn_id,
                                      'status': method.split('/')[1]}
                self.fixture.spawned[0].stdout.put({'method': method, 'params': params})
                end = time.monotonic() + 2
                while lifecycle.phase != 'terminal':
                    self.assertLess(time.monotonic(), end, method)
                    time.sleep(.001)
                if before_wait:
                    host_wait()
                else:
                    waiter.join(2)
                    self.assertFalse(waiter.is_alive(), method)
            self.assertEqual(result, [None], method)
            self.assertEqual(lifecycle.phase, 'terminal')
            case.command_release.set()
            worker.join(12)
        self.assertEqual(len(outcome), 1)
        self.assertNotIn(lifecycle.phase, lifecycle.WAITING)
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_all_original_terminal_notifications_wake_before_and_during_wait(self):
        for method in ('turn/completed', 'turn/failed', 'turn/interrupted',
                       'thread/closed', 'thread/archived'):
            for before_wait in (True, False):
                with self.subTest(method=method, before_wait=before_wait):
                    fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                    fixture.setUp()
                    try:
                        fixture._terminal_wait_schedule(method, before_wait=before_wait)
                    finally:
                        family.cleanup_helper(self, fixture)


    def _terminal_projection_schedule(self, *, before_wait):
        # This fixture owns the input and driver boundaries; the generic wire
        # scheduler expects a command reply that this projection never emits.
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True, no_fake_scheduler=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome, observed, result = [], threading.Event(), []
        driver_held, driver_release = threading.Event(), threading.Event()
        self.addCleanup(driver_release.set)
        original_result = DynamicRpcProcess.result
        def projection(process, method, params):
            response = original_result(process, method, params)
            if method == 'thread/read' and getattr(case, 'terminal_projection', False):
                response['thread']['turns'] = [{
                    'id': case.scenario.turn_id, 'status': 'completed', 'items': []}]
            return response
        def no_command(process):
            case.command_prepared.set()
            self.assertTrue(case.command_release.wait(5),
                            'EXAMPLE projection producer release missing')
        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)
        original_progress = family.runtime._RegisteredServer.await_finite_progress
        def held_progress(server, *args, **kwargs):
            if server is factory.server and threading.current_thread() is worker:
                driver_held.set()
                self.assertTrue(driver_release.wait(5),
                                'EXAMPLE projection driver release missing')
            return original_progress(server, *args, **kwargs)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                DynamicRpcProcess, 'result', projection), patch.object(
                DynamicRpcProcess, 'approve', no_command), patch.object(
                family.runtime._RegisteredServer, 'await_finite_progress', held_progress):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, driver_release)
            self.addCleanup(case.command_release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            case.command_release.set()
            self.assertTrue(driver_held.wait(3),
                            'EXAMPLE projection driver must park before the terminal read')
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            self.assertEqual(lifecycle.phase, 'await-command')
            self.assertIsNone(server.transport_failure)
            self.assertEqual(outcome, [])
            original_wait = lifecycle.condition.wait
            def wait(timeout=None):
                observed.set()
                return original_wait(timeout)
            def host_wait():
                try:
                    result.append(server.await_finite_progress(
                        host_deadline=time.monotonic() + 3))
                except BaseException as failure:
                    result.append(failure)
            with patch.object(lifecycle.condition, 'wait', wait):
                waiter = None
                if not before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.assertTrue(observed.wait(2))
                # An elapsed provisional grace must not let the host race this
                # fixture's original terminal read while its driver is held.
                adapter = factory.adapter
                adapter._projection_started_ns = adapter._monotonic_ns() - int(
                    (live.PROVISIONAL_TERMINAL_GRACE_SECONDS + 1) * 1_000_000_000)
                case.terminal_projection = True
                server.request('thread/read', {'threadId': case.scenario.thread_id}, timeout=3)
                end = time.monotonic() + 2
                while lifecycle.phase != 'terminal':
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
                if before_wait:
                    host_wait()
                else:
                    waiter.join(2)
                    self.assertFalse(waiter.is_alive())
            self.assertEqual(result, [None])
            self.assertIsNone(server.transport_failure)
            self.assertIsNone(adapter._staged_archive)
            driver_release.set()
            worker.join(12)
        self.assertEqual(len(outcome), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_original_read_projection_wakes_before_and_during_wait(self):
        for before_wait in (True, False):
            with self.subTest(before_wait=before_wait):
                fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                fixture.setUp()
                try:
                    fixture._terminal_projection_schedule(before_wait=before_wait)
                finally:
                    family.cleanup_helper(self, fixture)

    def test_original_read_projection_with_foreground_scheduler_custody(self):
        """Select the old wire hook's foreground owner without a timing race."""
        foreground = threading.current_thread()
        original = family.RpcProcess.before_consumption

        def foreground_consumption(process, observed, *, armed=lambda: True):
            return original(process, observed, armed=lambda: (
                armed() and threading.current_thread() is foreground))

        with patch.object(DynamicRpcProcess, 'before_consumption', foreground_consumption):
            self._terminal_projection_schedule(before_wait=True)


    def _split_original_publication_schedule(self, route, before_wait):
        """Pause the real protocol write while its reducer publication is pending."""
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome, waiting, entered, release = [], [], threading.Event(), threading.Event()
        driver_release = threading.Event()
        self.addCleanup(driver_release.set)
        self.addCleanup(release.set)
        self.addCleanup(case.command_release.set)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        original_result = DynamicRpcProcess.result
        def projected(process, method, params):
            response = original_result(process, method, params)
            if method == 'thread/read' and getattr(case, 'terminal_projection', False):
                response['thread']['turns'] = [{
                    'id': case.scenario.turn_id, 'status': 'completed', 'items': []}]
            elif method == 'thread/read' and route == 'trusted':
                response['thread']['turns'] = [{
                    'id': case.scenario.turn_id, 'status': 'inProgress', 'items': []}]
            return response

        def no_command(process):
            case.command_prepared.set()

        original_progress = family.runtime._RegisteredServer.await_finite_progress
        def held_progress(server, *args, **kwargs):
            if server is factory.server and threading.current_thread() is worker:
                driver_release.wait(5)
            return original_progress(server, *args, **kwargs)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                DynamicRpcProcess, 'result', projected), patch.object(
                DynamicRpcProcess, 'approve', no_command), patch.object(
                family.runtime._RegisteredServer, 'await_finite_progress', held_progress):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release, driver_release)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            end = time.monotonic() + 3
            while lifecycle.phase != 'await-command':
                self.assertLess(time.monotonic(), end)
                time.sleep(.001)
            original_publish = server.requests._publish_progress
            turn = case.scenario.thread_id, case.scenario.turn_id

            def split():
                negative = (turn in server.requests.terminals
                            or turn in server.requests.trusted_terminals
                            or turn == server.requests.cancelled_turn
                            or server.requests.closed)
                if negative and not entered.is_set():
                    entered.set()
                    release.wait(3)
                return original_publish()

            def host_wait():
                try:
                    waiting.append(server.await_finite_progress())
                except BaseException as failure:
                    waiting.append(failure)

            observed = threading.Event()
            original_wait = lifecycle.condition.wait

            def wait(timeout=None):
                if threading.current_thread() is waiter:
                    observed.set()
                return original_wait(timeout)

            with patch.object(server.requests, '_publish_progress', split), patch.object(
                    lifecycle.condition, 'wait', wait):
                waiter = None
                if not before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.addCleanup(waiter.join, 3)
                    self.assertTrue(observed.wait(3), route)
                    # Entry is signaled with the lock held. Acquiring it
                    # acknowledges the original wait's registration/release.
                    self.assertTrue(lifecycle.condition.acquire(timeout=3), route)
                    lifecycle.condition.release()
                action = None
                if route.startswith('turn/') or route.startswith('thread/'):
                    params = {'threadId': turn[0]}
                    if route.startswith('turn/'):
                        params['turn'] = {'id': turn[1], 'status': route.split('/')[1]}
                    self.fixture.spawned[0].stdout.put({'method': route, 'params': params})
                elif route == 'projection':
                    case.terminal_projection = True
                    action = threading.Thread(target=lambda: server.request(
                        'thread/read', {'threadId': turn[0]}, timeout=3), daemon=True)
                    action.start()
                elif route == 'trusted':
                    self.fixture.spawned[0].complete()
                elif route == 'cancel':
                    action = threading.Thread(target=lambda: server.interrupt_turn(
                        *turn, timeout=3), daemon=True)
                    action.start()
                elif route == 'fault':
                    action = threading.Thread(target=lambda: server._fail_transport(
                        ValueError('EXAMPLE split original fault')), daemon=True)
                    action.start()
                elif route == 'close':
                    action = threading.Thread(target=server.close, daemon=True)
                    action.start()
                else:
                    self.fail('Unlisted original publication route')
                self.assertTrue(entered.wait(3), route)
                if route == 'fault':
                    self.assertEqual(lifecycle.phase, 'fault')
                else:
                    self.assertNotIn(lifecycle.phase, lifecycle.TERMINAL)
                with lifecycle.condition:
                    lifecycle.edge_deadline = time.monotonic() + .05
                    lifecycle.condition.notify_all()
                if before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.addCleanup(waiter.join, 3)
                if route == 'fault':
                    waiter.join(3)
                    self.assertFalse(waiter.is_alive(), route)
                    self.assertEqual(len(waiting), 1, route)
                    self.assertIsInstance(waiting[0], family.runtime.AppServerError)
                else:
                    # Deliberately cross the .05 edge deadline while the
                    # original fact still awaits reducer publication.
                    time.sleep(.12)
                    self.assertEqual(waiting, [], route)
                release.set()
                driver_release.set()
                waiter.join(3)
                self.assertFalse(waiter.is_alive(), route)
                if action is not None:
                    action.join(3)
            case.command_release.set()
            driver_release.set()
            worker.join(12)
            outcome_count = len(outcome)
            details = f'route={route} before_wait={before_wait}'
            if outcome_count == 0:
                frames = sys._current_frames()
                for label, thread in (('factory thread', worker), ('route action thread', action)):
                    if thread is None:
                        continue
                    frame = frames.get(thread.ident) if thread.is_alive() else None
                    locations = []
                    while frame is not None and len(locations) < 12:
                        code = frame.f_code
                        locations.append(f'{os.path.basename(code.co_filename)[:96]}:{frame.f_lineno}'
                                         f' in {code.co_name[:128]}')
                        frame = frame.f_back
                    if frame is not None:
                        locations.append('older frames omitted')
                    stack = '\n  '.join(locations) or 'no Python frame at capture'
                    details += f'\n{label} (innermost first):\n  {stack}'
                del frames, frame
        self.assertEqual(outcome_count, 1, details)
        self.assertNotEqual(str(waiting[0]), 'registered-finite-progress-deadline')
        self.assertNotIn(lifecycle.phase, lifecycle.WAITING)
        self.assertEqual(sum(bool(getattr(child, 'is_tool', False)) for child in self.fixture.spawned), 0)
        self.assertEqual(server.finite_input.cleanup_phase(), 'unselected')
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        records = [json.loads(path.read_text()) for path in
                   (factory.records / 'transport-observations').iterdir()]
        self.assertFalse(any(row['stage'] in {
            'finite-tool-command-intent', 'finite-poll-intent'}
            for row in records))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertIsInstance(outcome[0], BaseException)

    def test_split_original_fault_waiter_completes_before_result_is_read(self):
        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
        fixture.setUp()
        held, resume, joined = threading.Event(), threading.Event(), threading.Event()
        workers, waiters = [], []
        original_progress = family.runtime._RegisteredServer.await_finite_progress
        original_start, original_join = threading.Thread.start, threading.Thread.join

        def start(worker):
            workers.append(worker)
            return original_start(worker)

        def delayed(server, *args, **kwargs):
            worker = threading.current_thread()
            if getattr(getattr(worker, '_target', None), '__name__', '') == 'host_wait':
                waiters.append(worker)
                held.set()
                family.wait_for_release(fixture, resume, 3)
            return original_progress(server, *args, **kwargs)

        def join(worker, timeout=None):
            if getattr(getattr(worker, '_target', None), '__name__', '') == 'host_wait':
                self.assertEqual(timeout, 3)
                self.assertTrue(held.wait(3))
                joined.set()
                resume.set()
            return original_join(worker, timeout)

        with patch.object(threading.Thread, 'start', start), patch.object(
                threading.Thread, 'join', join), patch.object(
                family.runtime._RegisteredServer, 'await_finite_progress', delayed):
            try:
                fixture._split_original_publication_schedule('fault', True)
            finally:
                try:
                    family.cleanup_helper(self, fixture)
                finally:
                    resume.set()
                    for worker in workers:
                        family.finish_worker(self, worker, join_seconds=3)
        self.assertTrue(held.is_set())
        self.assertTrue(joined.is_set())
        self.assertEqual(len(waiters), 1)
        self.assertFalse(waiters[0].is_alive())

    def test_split_original_during_wait_observes_original_condition_entry(self):
        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
        fixture.setUp()
        held, resume, observed = threading.Event(), threading.Event(), threading.Event()
        owner = threading.current_thread()
        workers, waiters, servers, entries = [], [], [], []
        original_progress = family.runtime._RegisteredServer.await_finite_progress
        original_start = threading.Thread.start
        original_event_wait, original_wait = threading.Event.wait, threading.Condition.wait
        original_put = family.Lines.put

        def start(worker):
            workers.append(worker)
            if getattr(getattr(worker, '_target', None), '__name__', '') == 'host_wait':
                waiters.append(worker)
            return original_start(worker)

        def delayed(server, *args, **kwargs):
            if threading.current_thread() in waiters:
                servers.append(server)
                held.set()
                family.wait_for_release(fixture, resume, 3)
            return original_progress(server, *args, **kwargs)

        def event_wait(event, timeout=None):
            # Release only when the owner requests the wait-entry acknowledgment.
            if (threading.current_thread() is owner and waiters
                    and event is not waiters[0]._started and not resume.is_set()):
                self.assertTrue(original_event_wait(held, 3))
                resume.set()
            return original_event_wait(event, timeout)

        def wait(condition, timeout=None):
            if (threading.current_thread() in waiters
                    and condition is servers[0].finite_input.lifecycle.condition):
                server = servers[0]
                turn = server._wire_turn[:2]
                entries.append((turn in server.requests.terminals,
                                server.finite_input.lifecycle.phase))
                observed.set()
            return original_wait(condition, timeout)

        def put(stream, message, **kwargs):
            if message.get('method') == 'turn/completed':
                self.assertTrue(original_event_wait(held, 3))
                self.assertTrue(observed.is_set(), 'negative action preceded original wait entry')
            return original_put(stream, message, **kwargs)

        with patch.object(threading.Thread, 'start', start), patch.object(
                threading.Event, 'wait', event_wait), patch.object(
                threading.Condition, 'wait', wait), patch.object(
                family.Lines, 'put', put), patch.object(
                family.runtime._RegisteredServer, 'await_finite_progress', delayed):
            try:
                fixture._split_original_publication_schedule('turn/completed', False)
            finally:
                resume.set()
                family.cleanup_helper(self, fixture)
                for worker in workers:
                    family.finish_worker(self, worker, join_seconds=3)
        self.assertTrue(observed.is_set())
        self.assertEqual(entries[0], (False, 'await-command'))

    def test_split_original_during_wait_acknowledges_condition_release(self):
        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
        fixture.setUp()
        held, resume = threading.Event(), threading.Event()
        acquiring, acquired = threading.Event(), threading.Event()
        owner = threading.current_thread()
        workers, waiters, servers, entries = [], [], [], []
        original_start = threading.Thread.start
        original_progress = family.runtime._RegisteredServer.await_finite_progress
        original_wait, original_put = threading.Condition.wait, family.Lines.put

        def start(worker):
            workers.append(worker)
            if getattr(getattr(worker, '_target', None), '__name__', '') == 'host_wait':
                waiters.append(worker)
            return original_start(worker)

        def progress(server, *args, **kwargs):
            if threading.current_thread() not in waiters:
                return original_progress(server, *args, **kwargs)
            servers.append(server)
            condition = server.finite_input.lifecycle.condition
            original_acquire = condition.acquire

            def acquire(*args, **kwargs):
                self.assertIs(threading.current_thread(), owner)
                self.assertEqual(kwargs, {'timeout': 3})
                acquiring.set()
                self.assertTrue(held.wait(3))
                resume.set()
                result = original_acquire(*args, **kwargs)
                if result:
                    acquired.set()
                return result

            with patch.object(condition, 'acquire', acquire):
                return original_progress(server, *args, **kwargs)

        def wait(condition, timeout=None):
            if (threading.current_thread() in waiters
                    and condition is servers[0].finite_input.lifecycle.condition
                    and not held.is_set()):
                server = servers[0]
                entries.append((server._wire_turn[:2] in server.requests.terminals,
                                server.finite_input.lifecycle.phase))
                # The helper has signaled entry, but the real wait still owns
                # the lifecycle lock until the owner attempts its acquisition.
                held.set()
                family.wait_for_release(fixture, resume, 3)
            return original_wait(condition, timeout)

        def put(stream, message, **kwargs):
            if message.get('method') == 'turn/completed':
                self.assertTrue(held.wait(3))
                self.assertTrue(acquiring.is_set(), 'negative action preceded lock acquisition attempt')
                self.assertTrue(acquired.is_set(), 'negative action preceded original Condition release')
            return original_put(stream, message, **kwargs)

        with patch.object(threading.Thread, 'start', start), patch.object(
                family.runtime._RegisteredServer, 'await_finite_progress', progress), patch.object(
                threading.Condition, 'wait', wait), patch.object(family.Lines, 'put', put):
            try:
                fixture._split_original_publication_schedule('turn/completed', False)
            finally:
                resume.set()
                family.cleanup_helper(self, fixture)
                for worker in workers:
                    family.finish_worker(self, worker, join_seconds=3)
        self.assertTrue(acquired.is_set())
        self.assertEqual(entries, [(False, 'await-command')])

    def test_original_split_terminal_publication_before_and_during_wait(self):
        routes = ('turn/completed', 'turn/failed', 'turn/interrupted',
                  'thread/closed', 'thread/archived', 'projection',
                  'cancel', 'fault', 'close')
        for route in routes:
            for before_wait in (True, False):
                with self.subTest(route=route, before_wait=before_wait):
                    fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                    fixture.setUp()
                    try:
                        fixture._split_original_publication_schedule(route, before_wait)
                    finally:
                        family.cleanup_helper(self, fixture)

    def test_original_trusted_terminal_split_publication(self):
        for before_wait in (True, False):
            with self.subTest(before_wait=before_wait):
                fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                fixture.setUp()
                try:
                    fixture._split_original_publication_schedule('trusted', before_wait)
                finally:
                    family.cleanup_helper(self, fixture)

    def _split_reply_publication_schedule(self, tool, stage, *, exceptional=False,
                                          allow_original_turn_response=False,
                                          observe_reply_entry=None):
        case = self.fixture.case(archive_schedule='concurrent', finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True,
                                 allow_original_turn_response=allow_original_turn_response)
        factory = self.fixture.factory(case)
        entered, stage_release = threading.Event(), threading.Event()
        fact, fact_release = threading.Event(), threading.Event()
        fence_requested = threading.Event()
        self.addCleanup(stage_release.set)
        self.addCleanup(fact_release.set)
        outcome, reads, issued, committed, phases, errors = [], [], [], [], [], []
        request_id = ('EXAMPLE-request-EXAMPLE-command-call' if tool == 'finite_command'
                      else 'EXAMPLE-request-EXAMPLE-poll-call')
        original_publish = family.runtime._CoherentServerRequests._publish_progress
        original_issue = gate_module.RegisteredFiniteInput.issue_reply_observation
        original_commit = gate_module.RegisteredFiniteInput.commit_reply_observation
        original_read = os.read

        def reply(callback, gate, selected, *args):
            if not selected:
                return callback(gate, *args)
            lock, owner = gate.server.requests.lock, threading.current_thread()
            producer, producer_lock = gate.server.finite_tools, gate.server.finite_tools.lock

            class ProducerFence:
                def __enter__(self):
                    result = producer_lock.__enter__()
                    try:
                        if threading.current_thread() is owner and not entered.is_set():
                            # Park only after the original callback owns its
                            # first lock. Fault cancellation also needs
                            # producer -> requests and must not get ahead.
                            entered.set()
                            family.wait_for_release(self_test, stage_release, 3)
                    except BaseException:
                        producer_lock.__exit__(None, None, None)
                        raise
                    return result

                def __exit__(self, *exc):
                    return producer_lock.__exit__(*exc)

            class ReplyFence:
                def __enter__(self):
                    if threading.current_thread() is owner:
                        fence_requested.set()
                    return lock.__enter__()

                def __exit__(self, *exc):
                    return lock.__exit__(*exc)

            # Only the selected original callback's request counts. It must
            # still acquire the real lock retained by the split publisher.
            self_test = self
            with patch.object(producer, 'lock', ProducerFence()), patch.object(
                    gate.server.requests, 'lock', ReplyFence()):
                return callback(gate, *args)

        def publish(requests):
            turn = case.scenario.thread_id, case.scenario.turn_id
            if requests.server is factory.server and turn in requests.terminals and not fact.is_set():
                fact.set()
                family.wait_for_release(self, fact_release, 3)
            result = original_publish(requests)
            if fact.is_set() and not phases:
                phases.append(requests.server.finite_input.lifecycle.phase)
            return result

        def issue(gate, producer, message, response, deadline, frame, refusal):
            selected = (stage == 'issue' and not entered.is_set() and not refusal
                        and message.get('params', {}).get('tool') == tool
                        and response.get('result', {}).get('success') is True)
            ticket = reply(original_issue, gate, selected, producer, message, response,
                           deadline, frame, refusal)
            if (stage == 'issue' and entered.is_set()
                    and message.get('params', {}).get('tool') == tool
                    and response.get('result', {}).get('success') is True):
                issued.append(ticket)
            return ticket

        def commit(gate, ticket, producer, message, response, deadline,
                   frame, writer, refusal):
            selected = (stage == 'commit' and not entered.is_set() and not refusal
                        and message.get('params', {}).get('tool') == tool
                        and response.get('result', {}).get('success') is True)
            if selected:
                committed.append(ticket)
            return reply(original_commit, gate, selected, ticket, producer, message, response,
                         deadline, frame, writer, refusal)

        def read(descriptor, count):
            data = original_read(descriptor, count)
            if hasattr(case, 'tool_stream'):
                source = os.fstat(case.tool_stream.fileno())
                actual = os.fstat(descriptor)
                if (actual.st_dev, actual.st_ino) == (source.st_dev, source.st_ino):
                    reads.append(data)
            return data

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                family.runtime._CoherentServerRequests, '_publish_progress', publish), patch.object(
                gate_module.RegisteredFiniteInput, 'issue_reply_observation', issue), patch.object(
                gate_module.RegisteredFiniteInput, 'commit_reply_observation', commit), patch.object(
                os, 'read', side_effect=read):
            worker = threading.Thread(target=run, daemon=True)
            self.addCleanup(family.finish_worker, self, worker, stage_release, fact_release)
            worker.start()
            self.assertTrue(self.wait_for_startup(entered, worker, outcome), (tool, stage))
            if observe_reply_entry is not None:
                observe_reply_entry(factory.server)
            gate = factory.server.finite_input
            charged_before = gate.output_bytes_seen
            reads_before = list(reads)
            action = None
            if exceptional:
                def project():
                    try:
                        factory.server.requests.observe_response({'result': {'thread': {
                            'id': case.scenario.thread_id, 'turns': [
                                {'id': case.scenario.turn_id, 'status': 'completed', 'items': []},
                                {'id': 'EXAMPLE-unrelated-turn', 'status': 'completed', 'items': []}]}}})
                    except BaseException as failure:
                        errors.append(failure)
                action = threading.Thread(target=project, daemon=True)
                self.addCleanup(family.finish_worker, self, action, stage_release,
                                fact_release, join_seconds=3)
                action.start()
            else:
                self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                    'threadId': case.scenario.thread_id,
                    'turn': {'id': case.scenario.turn_id, 'status': 'completed'}}})
            self.assertTrue(fact.wait(3), (tool, stage))
            self.assertIn((case.scenario.thread_id, case.scenario.turn_id),
                          factory.server.requests.terminals)
            self.assertNotIn(gate.lifecycle.phase, gate.lifecycle.TERMINAL)
            stage_release.set()
            self.assertTrue(fence_requested.wait(3), (tool, stage))
            self.assertFalse(any(reply.get('id') == request_id
                                 and reply.get('result', {}).get('success') is True
                                 for reply in self.fixture.spawned[0].replies))
            fact_release.set()
            if action is not None:
                action.join(3)
                self.assertFalse(action.is_alive())
            worker.join(12)
        if exceptional:
            self.assertEqual(len(errors), 1)
            self.assertEqual(str(errors[0]), 'registered-terminal-before-bound-turn')
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], BaseException)
        self.assertEqual(phases, ['fault' if exceptional else 'terminal'])
        self.assertEqual(reads, reads_before)
        self.assertEqual(gate.output_bytes_seen, charged_before)
        self.assertEqual(charged_before, sum(len(data) for data in reads))
        self.assertTrue(reads)
        self.assertEqual(issued, [])
        if committed:
            self.assertTrue(gate.reply_tickets[committed[0]].used)
        self.assertFalse(any(reply.get('id') == request_id
                             and reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertTrue(gate.cleanup_attempted)
        self.assertTrue(gate.closed_lifetime.contained)
        records = [json.loads(path.read_text()) for path in
                   (factory.records / 'transport-observations').iterdir()]
        stages = [row['stage'] for row in records]
        self.assertEqual(stages.count('finite-tool-command-intent'), 1)
        self.assertEqual(stages.count('finite-poll-intent'),
                         int(tool == 'finite_poll'))
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])

    def test_split_reply_waits_for_original_fence_attempt(self):
        for exceptional in (False, True):
            for tool in ('finite_command', 'finite_poll'):
                for stage in ('issue', 'commit'):
                    with self.subTest(tool=tool, stage=stage, exceptional=exceptional):
                        self._held_split_reply_fence_attempt(tool, stage, exceptional)

    def _held_split_reply_fence_attempt(self, tool, stage, exceptional):
        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
        fixture.setUp()
        held, resume, requested = threading.Event(), threading.Event(), threading.Event()
        owner = threading.current_thread()
        workers, owner_waits, acknowledgments, snapshots = [], [], [], []
        original_start, original_wait = threading.Thread.start, threading.Event.wait
        original_publish = family.runtime._CoherentServerRequests._publish_progress
        method = stage + '_reply_observation'
        original_reply = getattr(gate_module.RegisteredFiniteInput, method)

        def start(worker):
            workers.append(worker)
            self.addCleanup(family.finish_worker, self, worker, resume, join_seconds=3)
            return original_start(worker)

        def wait(event, timeout=None):
            if threading.current_thread() is owner and timeout == 3:
                owner_waits.append(event)
                # The first bounded owner wait observes the parked publisher.
                # Only its subsequent explicit fence acknowledgment releases
                # the captured original callback before its real lock request.
                if len(owner_waits) == 2:
                    self.assertTrue(original_wait(held, 3))
                    self.assertFalse(requested.is_set())
                    acknowledgments.append(event)
                    resume.set()
            return original_wait(event, timeout)

        def reply(gate, *args):
            message, response = args[1:3] if stage == 'issue' else args[2:4]
            if (held.is_set() or message.get('params', {}).get('tool') != tool
                    or response.get('result', {}).get('success') is not True):
                return original_reply(gate, *args)
            lock, callback = gate.server.requests.lock, threading.current_thread()

            class OriginalFence:
                def __enter__(self):
                    if threading.current_thread() is callback:
                        held.set()
                        family.wait_for_release(fixture, resume, 3)
                        requested.set()
                    return lock.__enter__()

                def __exit__(self, *exc):
                    return lock.__exit__(*exc)

            with patch.object(gate.server.requests, 'lock', OriginalFence()):
                return original_reply(gate, *args)

        def publish(requests):
            if held.is_set() and requests.terminals and not snapshots:
                snapshots.append(requested.is_set())
                # Old-code and failure fallback: the held callback must drain
                # even when the owner never asks for its acknowledgment.
                resume.set()
            return original_publish(requests)

        with patch.object(threading.Thread, 'start', start), patch.object(
                threading.Event, 'wait', wait), patch.object(
                gate_module.RegisteredFiniteInput, method, reply), patch.object(
                family.runtime._CoherentServerRequests, '_publish_progress', publish):
            try:
                fixture._split_reply_publication_schedule(
                    tool, stage, exceptional=exceptional, allow_original_turn_response=True)
            finally:
                resume.set()
                try:
                    family.cleanup_helper(self, fixture)
                finally:
                    for worker in workers:
                        family.finish_worker(self, worker, join_seconds=3)
        self.assertEqual(snapshots, [True])
        self.assertEqual(len(acknowledgments), 1)
        self.assertTrue(requested.is_set())
        self.assertTrue(workers)
        self.assertTrue(all(not worker.is_alive() for worker in workers))

    def test_split_reply_reserves_original_producer_before_fault_cancellation(self):
        for tool in ('finite_command', 'finite_poll'):
            for stage in ('issue', 'commit'):
                with self.subTest(tool=tool, stage=stage):
                    self._split_reply_with_fault_cancellation(tool, stage)

    def _split_reply_with_fault_cancellation(self, tool, stage):
        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
        fixture.setUp()
        fault, reply_release, response_release = (threading.Event(), threading.Event(),
                                                  threading.Event())
        reply_entered = threading.Event()
        cancel_requested, cancel_acquired = threading.Event(), threading.Event()
        reply_acquired, fence_requested = threading.Event(), threading.Event()
        selected, cancelling = threading.local(), threading.local()
        workers, snapshots, servers, responses = [], [], [], []
        method = stage + '_reply_observation'
        original_reply = getattr(gate_module.RegisteredFiniteInput, method)
        original_init = finite_tools.RegisteredFiniteToolCalls.__init__
        original_response = family.runtime.RegisteredAppServer._turn_start_response
        original_fault = family.runtime._RegisteredServer._publish_transport_failure
        original_interrupt = family.runtime._RegisteredServer.interrupt_turn
        original_publish = family.runtime._CoherentServerRequests._publish_progress
        original_start = threading.Thread.start

        def start(worker):
            workers.append(worker)
            self.addCleanup(family.finish_worker, self, worker, response_release,
                            reply_release, join_seconds=3)
            return original_start(worker)

        def init(producer, server):
            original_init(producer, server)
            lock = producer.lock

            class ProducerLock:
                def __enter__(self):
                    replying = getattr(selected, 'active', False)
                    cancel = getattr(cancelling, 'active', False)
                    if replying and server.transport_failure is not None:
                        # Old ordering: let the real cancellation own the
                        # producer before this original reply requests it.
                        family.wait_for_release(fixture, reply_release, 3)
                    if cancel:
                        cancel_requested.set()
                    result = lock.__enter__()
                    if replying:
                        reply_acquired.set()
                    if cancel:
                        cancel_acquired.set()
                        reply_release.set()
                    return result

                def __exit__(self, *exc):
                    return lock.__exit__(*exc)

            producer.lock = ProducerLock()

        def observe_reply_entry(server):
            with server._condition:
                reply_entered.set()
                server._condition.notify_all()

        def response(server, *args):
            # Allow the original producer to enter the selected reply fence
            # before starting the bounded wait for the projection fault.
            servers.append(server)
            self.assertTrue(server._condition.wait_for(
                lambda: reply_entered.is_set() or response_release.is_set(),
                timeout=family.STARTUP_OBSERVATION_SECONDS))
            self.assertTrue(server._condition.wait_for(response_release.is_set, timeout=3))
            result = original_response(server, *args)
            responses.append(result)
            return result

        def publish_fault(server, failure):
            result = original_fault(server, failure)
            if str(failure) == 'registered-terminal-before-bound-turn':
                fault.set()
                response_release.set()
                with server._condition:
                    server._condition.notify_all()
            return result

        def interrupt(server, *args, **kwargs):
            cancelling.active = True
            try:
                return original_interrupt(server, *args, **kwargs)
            finally:
                cancelling.active = False

        def reply(gate, *args):
            message, response = args[1:3] if stage == 'issue' else args[2:4]
            if (message.get('params', {}).get('tool') != tool
                    or response.get('result', {}).get('success') is not True):
                return original_reply(gate, *args)
            lock, owner = gate.server.requests.lock, threading.current_thread()

            class RequestLock:
                def __enter__(self):
                    if threading.current_thread() is owner:
                        fence_requested.set()
                    return lock.__enter__()

                def __exit__(self, *exc):
                    return lock.__exit__(*exc)

            selected.active = True
            try:
                with patch.object(gate.server.requests, 'lock', RequestLock()):
                    return original_reply(gate, *args)
            finally:
                selected.active = False

        def publish(requests):
            if fault.is_set() and requests.terminals and not snapshots:
                self.assertTrue(cancel_requested.wait(3))
                snapshots.append((reply_acquired.is_set(), fence_requested.is_set(),
                                  cancel_acquired.is_set()))
            return original_publish(requests)

        with patch.object(threading.Thread, 'start', start), patch.object(
                finite_tools.RegisteredFiniteToolCalls, '__init__', init), patch.object(
                family.runtime.RegisteredAppServer, '_turn_start_response', response), patch.object(
                family.runtime._RegisteredServer, '_publish_transport_failure', publish_fault), patch.object(
                family.runtime._RegisteredServer, 'interrupt_turn', interrupt), patch.object(
                gate_module.RegisteredFiniteInput, method, reply), patch.object(
                family.runtime._CoherentServerRequests, '_publish_progress', publish):
            try:
                fixture._split_reply_publication_schedule(
                    tool, stage, exceptional=True, allow_original_turn_response=True,
                    observe_reply_entry=observe_reply_entry)
            finally:
                response_release.set()
                reply_release.set()
                for server in servers:
                    with server._condition:
                        server._condition.notify_all()
                try:
                    family.cleanup_helper(self, fixture)
                finally:
                    for worker in workers:
                        family.finish_worker(self, worker, join_seconds=3)
        self.assertEqual(snapshots, [(True, True, False)])
        self.assertEqual(responses, [('reader-error', None)])
        self.assertTrue(cancel_acquired.is_set())
        self.assertTrue(workers)
        self.assertTrue(all(not worker.is_alive() for worker in workers))

    def test_original_split_reply_publication_family(self):
        rows = (
            ReplyPublicationRow('test_original_split_reply_issue_and_commit_command_and_poll', False),
            ReplyPublicationRow('test_exceptional_original_projection_fences_command_and_poll_reply', True),
        )
        for row in rows:
            for tool in ('finite_command', 'finite_poll'):
                for stage in ('issue', 'commit'):
                    with self.subTest(original_id=row.original_id, tool=tool, stage=stage):
                        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                        fixture.setUp()
                        try:
                            fixture._split_reply_publication_schedule(
                                tool, stage, exceptional=row.exceptional)
                        finally:
                            family.cleanup_helper(self, fixture)

    def test_original_pending_command_deadline_survives_later_poll(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        entered, release, outcome = threading.Event(), threading.Event(), []
        original_record = factory.record
        def blocked_record(stage, observation):
            if stage == 'tool-contained':
                entered.set()
                release.wait(8)
            return original_record(stage, observation)
        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release)
            self.addCleanup(case.command_release.set)
            self.addCleanup(release.set)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            with patch.object(factory, 'record', blocked_record):
                case.command_release.set()
                self.assertTrue(entered.wait(8))
                server = factory.server
                lifecycle = server.finite_input.lifecycle
                self.assertEqual(lifecycle.phase, 'pending-birth')
                command_key = protocol._id_key(
                    'EXAMPLE-request-EXAMPLE-command-call')
                command_deadline = lifecycle.pending[command_key][2]
                process = self.fixture.spawned[0]
                process._send_tool('EXAMPLE-late-poll', 'finite_poll',
                                   {'commandCallId': 'EXAMPLE-command-call', 'chars': ''},
                                   case.scenario)
                end = time.monotonic() + 2
                while len(lifecycle.pending) != 2:
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
                poll_key = protocol._id_key(
                    'EXAMPLE-request-EXAMPLE-late-poll')
                self.assertGreater(lifecycle.pending[poll_key][2], command_deadline)
                self.assertEqual(lifecycle.pending[command_key][2], command_deadline)
                lifecycle.clock = lambda: command_deadline + .001
                with self.assertRaises(family.runtime.AppServerError) as caught:
                    server.await_finite_progress()
                self.assertIn('registered-finite-progress-deadline',
                              str(caught.exception))
                server._fail_transport(caught.exception)
                release.set()
                worker.join(12)
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], BaseException)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])


    def test_original_reply_near_request_bound_allows_later_completion(self):
        """An injected clock and committed reply fix the bound; release is finite."""
        case = self.fixture.case(archive_schedule='settled', finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        factory = self.fixture.factory(case)
        received, release, outcome = threading.Event(), threading.Event(), []
        committed = threading.Event()
        clock, request_bounds = [time.monotonic()], []
        original_lifecycle_init = gate_module._FiniteLifecycle.__init__
        original_mark = family.runtime._RegisteredServer._mark_command_reply
        original_receive = DynamicRpcProcess.receive
        def lifecycle_init(lifecycle):
            original_lifecycle_init(lifecycle, clock=lambda: clock[0])
        def mark(server, message, response, item):
            command = (message.get('params', {}).get('tool') == 'finite_command'
                       and response.get('result', {}).get('success') is True)
            if command:
                key = protocol._id_key(message['id'])
                deadline = server.finite_input.lifecycle.pending[key][2]
                request_bounds.append(deadline)
                clock[0] = deadline - .001
            result = original_mark(server, message, response, item)
            if command:
                committed.set()
            return result
        def receive(process, message):
            if (not process.is_tool and message.get('id') ==
                    'EXAMPLE-request-EXAMPLE-command-call'
                    and message.get('result', {}).get('success') is True):
                received.set()
                self.assertTrue(release.wait(30), 'Finite reply fixture release timed out')
            return original_receive(process, message)
        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                gate_module._FiniteLifecycle, '__init__', lifecycle_init), patch.object(
                family.runtime._RegisteredServer, '_mark_command_reply', mark), patch.object(
                DynamicRpcProcess, 'receive', receive):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.addCleanup(release.set)
            self.assertTrue(self.wait_for_startup(received, worker, outcome))
            self.assertTrue(committed.wait(10))
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            self.assertEqual(lifecycle.phase, 'command-replied')
            key = protocol._id_key(
                'EXAMPLE-request-EXAMPLE-command-call')
            # The committed wire reply has retired its intake deadline.
            self.assertNotIn(key, lifecycle.pending)
            self.assertEqual(len(request_bounds), 1)
            old_bound = request_bounds[0]
            self.assertLess(clock[0], old_bound)
            clock[0] = old_bound + .001
            self.assertGreater(clock[0], old_bound)
            server.await_finite_progress(host_deadline=clock[0])
            self.assertEqual(lifecycle.phase, 'command-replied')
            release.set()
            worker.join(12)
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], dict)
        self.assertEqual(outcome[0]['attempt']['outcome'], 'completed')


    def test_two_prequeued_polls_and_later_poll_have_no_postrefusal_effect(self):
        """Prior 7e2 finding: count intents, physical reads and replies, not only stdin."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 poll_chars='EXAMPLE nonempty', complete_after_refusal=False,
                                 materialize_on_turn_start=True, no_fake_scheduler=True)
        case.poll_prepared, case.poll_release = threading.Event(), threading.Event()
        case.first_refusal_seen = threading.Event()
        factory = self.fixture.factory(case)
        decision_entered, release_decision = threading.Event(), threading.Event()
        release_refusal, release_driver = threading.Event(), threading.Event()
        driver_waiting = threading.Event()
        third_published, third_consumed = threading.Event(), threading.Event()
        third_id = 'EXAMPLE-request-EXAMPLE-third-poll'
        refusal_deadline = None
        result, physical_reads = [], []
        original_record = factory.record
        original_receive = DynamicRpcProcess.receive
        original_read = os.read
        server_type = family.runtime._RegisteredServer
        original_commit, original_progress = server_type._commit_tool_reply, server_type.await_finite_progress

        def commit(server, message, response, deadline, **kwargs):
            value = original_commit(server, message, response, deadline, **kwargs)
            if message['id'] == third_id and response.get('result', {}).get('success') is False:
                third_published.set()
            return value

        def progress(server, **kwargs):
            value = original_progress(server, **kwargs)
            if refusal_deadline is not None and server.finite_input.lifecycle.phase == 'refused':
                # Hold the fixture driver at its real progress boundary while
                # the original reader and writer settle the late refusal.
                driver_waiting.set()
                family.wait_for_release(self, release_driver, max(0, refusal_deadline + 3 - time.monotonic()))
            return value

        def record(stage, observation):
            if (stage == 'finite-tool-decision' and observation.get('tool') == 'finite_poll'
                    and observation.get('call') == 'EXAMPLE-poll-call'):
                decision_entered.set()
                release_decision.wait(5)
            return original_record(stage, observation)

        def receive(process, message):
            if (not process.is_tool and message.get('id') ==
                    'EXAMPLE-request-EXAMPLE-poll-call'
                    and message.get('result', {}).get('success') is False):
                case.first_refusal_seen.set()
                release_refusal.wait(5)
            value = original_receive(process, message)
            if message.get('id') == third_id and message.get('result', {}).get('success') is False:
                third_consumed.set()
            return value

        def read(fd, count):
            server = factory.server
            gate = None if server is None else server.finite_input
            if gate is not None and gate.output_stat is not None:
                try:
                    if gate._pipe_stat(fd) == gate.output_stat:
                        physical_reads.append(count)
                except (OSError, ValueError, gate_module.FiniteInputError):
                    pass
            return original_read(fd, count)

        def run():
            try:
                result.append(factory.run())
            except BaseException as failure:
                result.append(failure)

        def received(call):
            key = protocol._id_key('EXAMPLE-request-' + call)
            return key in factory.server._request_ids

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                DynamicRpcProcess, 'receive', receive), patch.object(
                server_type, '_commit_tool_reply', commit), patch.object(
                server_type, 'await_finite_progress', progress):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker,
                            case.poll_release, release_decision, release_refusal, release_driver)
            self.addCleanup(release_refusal.set)
            self.addCleanup(release_decision.set)
            try:
                self.assertTrue(self.wait_for_startup(case.poll_prepared, worker, result))
                with patch.object(factory, 'record', record):
                    case.poll_release.set()
                    self.assertTrue(decision_entered.wait(5))
                    gate = factory.server.finite_input
                    read_patcher = patch.object(os, 'read', read)
                    read_patcher.start()
                    before_bytes, before_reads = gate.output_bytes_seen, len(physical_reads)
                    self.fixture.spawned[0]._send_tool('EXAMPLE-second-poll', 'finite_poll',
                        {'commandCallId': 'EXAMPLE-command-call', 'chars': ''}, case.scenario)
                    with gate.lifecycle.condition:
                        self.assertTrue(gate.lifecycle.condition.wait_for(
                            lambda: received('EXAMPLE-second-poll') and len(gate.lifecycle.pending) == 2,
                            timeout=3), 'the first two polls must be queued before the refusal')
                    refusal_deadline = time.monotonic() + 5
                    release_decision.set()
                    self.assertTrue(case.first_refusal_seen.wait(max(0, refusal_deadline - time.monotonic())))
                    # Receiving the frame precedes the sender's lifecycle
                    # commit. Observe that commit within the same five-second
                    # bound before testing a request made after refusal.
                    with gate.lifecycle.condition:
                        self.assertTrue(gate.lifecycle.condition.wait_for(
                            lambda: gate.lifecycle.phase in gate.lifecycle.TERMINAL,
                            timeout=max(0, refusal_deadline - time.monotonic())))
                    self.assertEqual(gate.lifecycle.phase, 'refused')
                    self.assertTrue(driver_waiting.wait(max(0, refusal_deadline - time.monotonic())),
                                    'host driver did not observe the committed refusal')
                    process = self.fixture.spawned[0]
                    process._send_tool('EXAMPLE-third-poll', 'finite_poll',
                        {'commandCallId': 'EXAMPLE-command-call', 'chars': ''}, case.scenario)
                    end = min(time.monotonic() + 3, refusal_deadline + 3)
                    release_refusal.set()
                    self.assertTrue(third_published.wait(max(0, end - time.monotonic())),
                                    'late refusal did not commit')
                    self.assertTrue(third_consumed.wait(max(0, end - time.monotonic())),
                                    'fake child did not consume the late refusal')
                    self.assertTrue(received('EXAMPLE-third-poll'))
                    # Stop accepting input and drain the consumer before EOF.
                    # Keep the driver parked until the original reader reports
                    # the fault so another thread/read cannot race the close.
                    self.assertTrue(process.process.alive)
                    process.stdin.close()
                    process.stdin.stream.require_healthy()
                    process.stdout.close()
                    with factory.server._condition:
                        self.assertTrue(factory.server._condition.wait_for(
                            lambda: factory.server.transport_failure is not None,
                            timeout=max(0, end - time.monotonic())),
                            'registered reader did not report fake stdout EOF')
            finally:
                case.poll_release.set()
                release_decision.set()
                release_refusal.set()
                release_driver.set()
                worker.join(12)
                if 'read_patcher' in locals():
                    read_patcher.stop()
        self.assertEqual(len(result), 1)
        stages = [json.loads(path.read_bytes())['stage'] for path in
                  (factory.records / 'transport-observations').iterdir()]
        self.assertEqual(stages.count('finite-poll-intent'), 0)
        self.assertEqual(stages.count('finite-poll-intent-aborted'), 0)
        self.assertEqual(len(physical_reads), before_reads)
        self.assertEqual(gate.output_bytes_seen, before_bytes)
        successes = {reply['id']: reply['result']['success'] for reply in
                     self.fixture.spawned[0].replies if 'result' in reply
                     and 'success' in reply['result']}
        self.assertEqual(successes, {
            'EXAMPLE-request-EXAMPLE-command-call': True,
            'EXAMPLE-request-EXAMPLE-poll-call': False,
            'EXAMPLE-request-EXAMPLE-second-poll': False,
            'EXAMPLE-request-EXAMPLE-third-poll': False})
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)
        self.assertIsInstance(result[0], BaseException)
        self.assertEqual(str(factory.server.transport_failure),
                         'The registered protocol ended before controlled termination.')
        self.assertTrue(factory.server.lifetime.contained)
        self.assertEqual(self.fixture.attempt(case)['outcome'], 'unknown')
        self.assertEqual(self.fixture.attempt(case)['charge'],
                         self.fixture.attempt(case)['amount'])

    def test_prequeued_poll_refusal_waits_for_original_reply_publication(self):
        physical = gate_module.RegisteredFiniteInput._write_reply_frame
        phases = []

        def held_after_real_write(writer, frame, source, deadline):
            sent = physical(writer, frame, source, deadline)
            if (source.get('id') == 'EXAMPLE-request-EXAMPLE-poll-call'
                    and source.get('result', {}).get('success') is False):
                self.assertTrue(sent)
                case = self.fixture.spawned[0].case
                # The fake child consumes while the real writer is held before
                # publication. Keep the same bounded observation, without a sleep.
                family.wait_for_release(self, case.first_refusal_seen, min(5, max(0, deadline - time.monotonic())))
                lifecycle = case.factory.server.finite_input.lifecycle
                with lifecycle.condition:
                    phases.append(lifecycle.phase)
            return sent

        with patch.object(gate_module.RegisteredFiniteInput, '_write_reply_frame',
                          staticmethod(held_after_real_write)):
            self.test_two_prequeued_polls_and_later_poll_have_no_postrefusal_effect()
        self.assertEqual(phases, ['poll-deciding'])

    def test_original_late_request_cannot_revive_poll_refusal(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 poll_chars='EXAMPLE nonempty',
                                 complete_after_refusal=True,
                                 materialize_on_turn_start=True)
        factory = self.fixture.factory(case)
        entered, release, outcome = threading.Event(), threading.Event(), []
        original_receive = DynamicRpcProcess.receive
        def receive(process, message):
            if (not process.is_tool and message.get('id') ==
                    'EXAMPLE-request-EXAMPLE-poll-call'
                    and message.get('result', {}).get('success') is False):
                entered.set()
                release.wait(5)
            return original_receive(process, message)
        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                DynamicRpcProcess, 'receive', receive):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, release)
            self.addCleanup(release.set)
            self.assertTrue(self.wait_for_startup(entered, worker, outcome))
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            # The receiver sees the written frame before the sender publishes
            # its lifecycle transition. Wait for that actual commit boundary.
            with lifecycle.condition:
                self.assertTrue(lifecycle.condition.wait_for(
                    lambda: lifecycle.phase in lifecycle.TERMINAL, timeout=10))
            self.assertEqual(lifecycle.phase, 'refused')
            self.fixture.spawned[0]._send_tool(
                'EXAMPLE-late-after-refusal', 'finite_poll',
                {'commandCallId': 'EXAMPLE-command-call', 'chars': ''},
                case.scenario)
            end = time.monotonic() + 2
            while protocol._id_key(
                    'EXAMPLE-request-EXAMPLE-late-after-refusal') not in server._request_ids:
                self.assertLess(time.monotonic(), end)
                time.sleep(.001)
            self.assertEqual(lifecycle.phase, 'refused')
            self.assertFalse(lifecycle.pending)
            release.set()
            worker.join(12)
        self.assertEqual(len(outcome), 1)
        self.assertNotIn(lifecycle.phase, lifecycle.WAITING)
        late = [reply for reply in self.fixture.spawned[0].replies
                if reply.get('id') == 'EXAMPLE-request-EXAMPLE-late-after-refusal']
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in late))
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)


    def _partial_original_projection_schedule(self, kind, pause_after, before_wait):
        """The real fake server supplies the selected request epoch and item."""
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 materialize_on_turn_start=True)
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        outcome, observed, entered, release, phases = [], [], threading.Event(), threading.Event(), []
        self.addCleanup(case.command_release.set)
        self.addCleanup(release.set)
        decision_entered, decision_release = threading.Event(), threading.Event()
        self.addCleanup(decision_release.set)
        original_record = factory.record

        def hold_decision(name, observation):
            if kind == 'item' and name == 'finite-tool-decision':
                decision_entered.set()
                decision_release.wait(5)
            return original_record(name, observation)

        def no_command(process):
            case.command_prepared.set()
            case.command_release.wait(5)
            if kind == 'item':
                process._send_tool('EXAMPLE-command-call', 'finite_command',
                                   {'command': case.spec['command']}, case.scenario)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                DynamicRpcProcess, 'approve', no_command):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release, decision_release)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome), outcome)
            if kind == 'item':
                record_patch = patch.object(factory, 'record', hold_decision)
                record_patch.start()
                self.addCleanup(record_patch.stop)
                case.command_release.set()
            server = factory.server
            lifecycle = server.finite_input.lifecycle
            end = time.monotonic() + 3
            if kind == 'item':
                self.assertTrue(decision_entered.wait(3))
            else:
                while lifecycle.phase != 'await-command':
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.001)
            turn = case.scenario.thread_id, case.scenario.turn_id
            item = 'EXAMPLE-command-call'
            initial_phase = lifecycle.phase
            if kind == 'item':
                self.assertIn((*turn, item), server._items)
                self.assertTrue(lifecycle.pending)
                projection = {'id': turn[0], 'turns': [{'id': turn[1],
                    'status': 'inProgress', 'items': [
                        {'id': item, 'status': 'completed'},
                        {'id': 'EXAMPLE-unstarted-item', 'status': 'completed'}]}]}
                method, selected = '_terminal_item', (*turn, item)
                expected = 'registered-item-terminal-before-start'
                fact = lambda: (*turn, item) in server.requests.completed_items
            else:
                projection = {'id': turn[0], 'turns': [
                    {'id': turn[1], 'status': 'completed', 'items': []},
                    {'id': 'EXAMPLE-unrelated-turn', 'status': 'completed', 'items': []}]}
                method, selected = '_terminal', turn
                expected = 'registered-terminal-before-bound-turn'
                fact = lambda: turn in server.requests.terminals
            before_generation = lifecycle.generation
            original = getattr(server.requests, method)
            publish = server.requests._publish_progress
            original_wait = lifecycle.condition.wait
            waiting = threading.Event()

            def pause(*args):
                if args == selected:
                    if not pause_after:
                        entered.set()
                        release.wait(3)
                    result = original(*args)
                    if pause_after:
                        entered.set()
                        release.wait(3)
                    return result
                return original(*args)

            def record_publish():
                publish()
                phases.append((lifecycle.phase, lifecycle.generation))

            def wait(timeout=None):
                waiting.set()
                return original_wait(timeout)

            def host_wait():
                try:
                    observed.append(server.await_finite_progress(
                        host_deadline=time.monotonic() + 3))
                except BaseException as failure:
                    observed.append(failure)

            errors = []
            def project():
                try:
                    server.requests.observe_response({'result': {'thread': projection}})
                except BaseException as failure:
                    errors.append(failure)

            with patch.object(server.requests, method, pause), patch.object(
                    server.requests, '_publish_progress', record_publish), patch.object(
                    lifecycle.condition, 'wait', wait):
                waiter = None
                if not before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.assertTrue(waiting.wait(2))
                action = threading.Thread(target=project, daemon=True)
                action.start()
                self.assertTrue(entered.wait(2))
                self.assertEqual(fact(), pause_after)
                self.assertEqual(lifecycle.phase, initial_phase)
                if before_wait:
                    waiter = threading.Thread(target=host_wait, daemon=True)
                    waiter.start()
                    self.assertTrue(waiting.wait(2))
                self.assertEqual(observed, [])
                release.set()
                action.join(3)
                waiter.join(3)
                self.assertFalse(action.is_alive())
                self.assertFalse(waiter.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertEqual(str(errors[0]), expected)
            self.assertTrue(fact())
            self.assertTrue(any(phase == 'fault' for phase, _generation in phases))
            self.assertEqual(lifecycle.phase, 'fault')
            self.assertIs(server.transport_failure, errors[0])
            self.assertGreater(lifecycle.generation, before_generation)
            self.assertEqual(len(observed), 1)
            self.assertIsInstance(observed[0], BaseException)
            self.assertIs(observed[0].__cause__, errors[0])
            self.assertFalse(lifecycle.pending)
            self.assertEqual(server.finite_input.output_bytes_seen, 0)
            self.assertFalse(server.finite_input.reply_tickets)
            self.assertFalse(any(reply.get('result', {}).get('success') is True
                                 for reply in self.fixture.spawned[0].replies))
            self.assertEqual(sum(bool(getattr(child, 'is_tool', False))
                                 for child in self.fixture.spawned), 0)
            self.assertEqual(server.finite_input.cleanup_phase(), 'unselected')
            server._fail_transport(errors[0])
            decision_release.set()
            case.command_release.set()
            worker.join(12)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(outcome), 1)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertTrue(factory.server.lifetime.contained)
        # The original writers can open a record before its contents are ready.
        # The append-only history still includes any intent from before cleanup.
        records = [json.loads(path.read_text()) for path in
                   (factory.records / 'transport-observations').iterdir()]
        self.assertFalse(any(row['stage'] in {
            'finite-tool-command-intent', 'finite-poll-intent'}
            for row in records))
        self.assertEqual(sum(row['stage'] == 'appserver-terminated'
                             for row in records), 1)

    def test_partial_original_multiturn_and_multiitem_projection_wakes(self):
        for kind in ('turn', 'item'):
            for pause_after in (False, True):
                for before_wait in (False, True):
                    with self.subTest(kind=kind, pause_after=pause_after,
                                      before_wait=before_wait):
                        fixture = RegisteredFiniteToolWiringTests(methodName='runTest')
                        fixture.setUp()
                        try:
                            fixture._partial_original_projection_schedule(
                                kind, pause_after, before_wait)
                        finally:
                            family.cleanup_helper(self, fixture)

    def test_original_publication_failure_faults_without_masking_rejection(self):
        class Selected:
            pass

        server = Selected()
        server._wire_turn = ('EXAMPLE-thread', 'EXAMPLE-selected', 1)
        server._items = {}
        server.transport_failure = None
        server.finite_tools = Selected()
        server.finite_tools.command_call_id = None
        server.finite_input = Selected()
        server.finite_input.lifecycle = gate_module._FiniteLifecycle()
        lifecycle = server.finite_input.lifecycle
        lifecycle.select('EXAMPLE-epoch', server._wire_turn[:2],
                         time.monotonic() + 5)
        server.requests = family.runtime._CoherentServerRequests(server)

        def latch(failure):
            if server.transport_failure is None:
                server.transport_failure = failure

        server._publish_transport_failure = latch
        projection = {'result': {'thread': {'id': 'EXAMPLE-thread', 'turns': [
            {'id': 'EXAMPLE-selected', 'status': 'completed', 'items': []},
            {'id': 'EXAMPLE-unrelated', 'status': 'completed', 'items': []}]}}}
        with patch.object(server.requests, '_publish_progress',
                          side_effect=RuntimeError('EXAMPLE publication failure')):
            with self.assertRaisesRegex(protocol.PreparationError,
                                        'registered-terminal-before-bound-turn') as caught:
                server.requests.observe_response(projection)
        self.assertIn(server._wire_turn[:2], server.requests.terminals)
        self.assertEqual(lifecycle.phase, 'fault')
        self.assertIs(server.transport_failure, caught.exception)
        self.assertTrue(server.requests.wake.is_set())
        self.assertIn('Reducer publication also failed',
                      '\n'.join(caught.exception.__notes__))

    def test_gate_dispatch_before_terminal_keeps_prior_effect_and_full_charge(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools')
        case.command_prepared, case.command_release = threading.Event(), threading.Event()
        factory = self.fixture.factory(case)
        entered, release = threading.Event(), threading.Event()
        outcome, gate_writes = [], []
        original_write = os.write

        def written_then_held(fd, data):
            if self.is_tool_execution_gate(fd, data):
                count = original_write(fd, data)
                gate_writes.append(count)
                entered.set()
                release.wait(10)
                return count
            return original_write(fd, data)

        def run():
            try:
                outcome.append(factory.run())
            except BaseException as failure:
                outcome.append(failure)

        with patch.object(family, 'RpcProcess', DynamicRpcProcess), patch.object(
                os, 'write', written_then_held):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(release.set)
            self.addCleanup(case.command_release.set)
            self.addCleanup(family.finish_worker, self, worker, case.command_release, release)
            self.assertTrue(self.wait_for_startup(case.command_prepared, worker, outcome))
            case.command_release.set()
            self.assertTrue(entered.wait(8), 'the registered gate was not physically written')
            lifecycle = factory.server.finite_input.lifecycle
            ticket = next(ticket for (kind, _binding), ticket in lifecycle.authority_commits.items()
                          if kind == 'registered-gate')
            self.fixture.spawned[0].stdout.put({'method': 'turn/completed', 'params': {
                'threadId': case.scenario.thread_id,
                'turn': {'id': case.scenario.turn_id, 'status': 'interrupted'}}})
            end = time.monotonic() + 3
            while not lifecycle.authority_revoked_turns:
                self.assertLess(time.monotonic(), end, 'terminal did not reach the shared owner')
                time.sleep(.002)
            self.assertLess(ticket[0], lifecycle.authority_revocations[-1][0])
            release.set()
            worker.join(12)
        self.assertFalse(worker.is_alive(), 'registered runner did not terminate')
        self.assertEqual(gate_writes, [1])
        self.assertEqual(len(self.fixture.spawned), 2)
        self.assertFalse(self.fixture.spawned[1].process.alive)
        self.assertEqual(lifecycle.authority_outcomes[ticket[1:]],
                         'effect-applied-before-containment')
        self.assertFalse(any(reply.get('result', {}).get('success') is True
                             for reply in self.fixture.spawned[0].replies))
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], BaseException)
        self.assertIsNone(factory.token)
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])


    def test_raw_request_id_collision_after_tool_request_refuses(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools',
                                 colliding_permission_after_command=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertIsNotNone(factory.server.transport_failure)

    def test_command_eof_refuses_and_contains_original_tool(self):
        case = self.fixture.case(finite_tool_mode='captured-host-tools', command_eof=True)
        factory = self.fixture.factory(case)
        with patch.object(family, 'RpcProcess', DynamicRpcProcess), self.assertRaises(ValueError):
            factory.run()
        attempt = self.fixture.attempt(case)
        self.assertEqual(attempt['outcome'], 'unknown')
        self.assertEqual(attempt['charge'], attempt['amount'])
        self.assertEqual(len(self.fixture.spawned), 2)
        self.assertTrue(self.fixture.spawned[1].process.alive is False)
        with self.assertRaises(BlockingIOError):
            os.read(case.tool_read, 1)


if __name__ == '__main__':
    unittest.main()
