"""Observe registered finite tool requests, replies and retained rollout facts."""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
import json
import threading
import time
from typing import Any, TYPE_CHECKING

from cwo_core import protocol_frames as protocol

if TYPE_CHECKING:
    from ..registered_findings_commands import FindingsCommandResult

FINITE_TOOL_NAMESPACE = 'cwo_finite'
FINITE_COMMAND = 'finite_command'
FINITE_POLL = 'finite_poll'
_HISTORY_PASSTHROUGH = 'internal_chat_message_metadata_passthrough'
_HISTORY_ITEM_FIELDS = {'id', 'id_allocation', _HISTORY_PASSTHROUGH}


class FiniteToolError(ValueError):
    """A finite tool request was refused before any process input."""
    __module__ = 'registered_finite_tool_calls'


def finite_tool_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def is_bounded_tool_text(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 256


def unique_finite_tool_fields(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    value = {}
    for key, item in pairs:
        if key in value:
            raise FiniteToolError('Duplicate captured model-request field.')
        value[key] = item
    return value


@dataclass
class QualifiedCall:
    request_key: tuple
    epoch: str
    tool: str
    arguments: bytes
    poll_input: str | None = None
    reply: tuple[bool, str] | None = None
    reply_deadline: float | None = None
    reply_sent: bool = False
    reply_failed: bool = False
    completed: bool = False
    request_sha256: str | None = None
    reply_sha256: str | None = None
    completion_sha256: str | None = None
    findings_charged: bool = False
    findings_launched: bool = False
    findings_result: FindingsCommandResult | None = None
    findings_refusal: str | None = None


def _typed_reply(content, success):
    if (type(success) is not bool or type(content) is not list or len(content) != 1
            or type(content[0]) is not dict or set(content[0]) != {'type', 'text'}
            or content[0]['type'] != 'inputText' or type(content[0]['text']) is not str):
        raise FiniteToolError('Qualification requires the original typed finite tool result.')
    return success, content[0]['text']


class QualifiedToolEvidence:
    """One qualification transport's original call, write and notification facts.

    All mutations occur under the original server request lock. Reads take
    that lock after the trusted rollout descriptor has been captured.
    """

    def __init__(self, server):
        self.server = server
        self.calls = {}
        self.completed_turn = None
        self.settlement = threading.Condition(server.requests.lock)

    @staticmethod
    def _identity(params):
        return params['threadId'], params['turnId'], params['callId']

    def admit(self, request, params, *, request_sha256: str | None = None):
        identity = self._identity(params)
        self.calls[identity] = QualifiedCall(protocol.request_id_key(request.request_id),
            self.server.connection_epoch_sha256, params['tool'], finite_tool_json_bytes(params['arguments']),
            request_sha256=request_sha256)
        self.settlement.notify_all()

    def poll_input(self, observed, outcome, delivered):
        identity = observed['thread'], observed['turn'], observed['call']
        with self.server.requests.lock:
            call = self.calls.get(identity)
            if (call is None or call.tool != FINITE_POLL or call.epoch != observed['epoch']
                    or call.request_key != protocol.request_id_key(observed['request_id'])
                    or call.poll_input is not None or delivered != b''
                    or outcome not in {'empty-poll', 'refused-nonempty'}):
                raise FiniteToolError('Qualification poll input observation differs from the original call.')
            call.poll_input = outcome

    def begin_reply(self, message, response, deadline):
        result = response.get('result')
        if result is None:
            return None
        params = message['params']
        call = self.calls.get(self._identity(params))
        reply = _typed_reply(result.get('contentItems'), result.get('success'))
        if (call is None or call.epoch != self.server.connection_epoch_sha256
                or call.request_key != protocol.request_id_key(message['id']) or call.tool != params['tool']
                or call.arguments != finite_tool_json_bytes(params['arguments']) or call.reply is not None):
            raise FiniteToolError('Qualification reply differs from the original finite call.')
        if call.tool == FINITE_POLL and call.poll_input != ('empty-poll' if reply[0] else 'refused-nonempty'):
            if reply[0] or call.poll_input is not None:
                raise FiniteToolError('Qualification poll result differs from its zero-byte input record.')
            return None
        call.reply = reply
        call.reply_deadline = deadline
        return call

    def cancel_reply(self, call):
        if call is not None:
            if call.completed:
                self.fail_reply(call)
                raise FiniteToolError('Qualification completion preceded an unwritten tool reply.')
            call.reply = None
            call.reply_deadline = None

    def fail_reply(self, call):
        if call is not None:
            with self.settlement:
                call.reply_failed = True
                self.settlement.notify_all()

    def finish_reply(self, call, committed):
        if call is not None:
            call.reply_sent = committed
            call.reply_failed = not committed
            self.settlement.notify_all()

    def observe_turn_terminal(self, params):
        turn = params.get('turn', {})
        identity = params.get('threadId'), turn.get('id')
        if turn.get('status') == 'completed' and self._completion_turn_open(identity):
            self.completed_turn = identity

    def can_settle_terminal_reply(self, call, turn):
        return (call is not None and call.completed and not call.reply_failed
                and self.completed_turn == turn
                and self.server.transport_failure is None and not self.server.requests.closed
                and self.server.requests.cancelled_turn != self.completed_turn)

    def _completion_turn_open(self, turn):
        requests = self.server.requests
        wire_turn = self.server._wire_turn
        return (wire_turn is not None and wire_turn[:2] == turn
                and not requests.closed
                and turn not in requests.terminals and turn not in requests.trusted_terminals
                and turn != requests.cancelled_turn and self.server.transport_failure is None)

    def complete(self, params, item):
        identity = params.get('threadId'), params.get('turnId'), item.get('id')
        call = self.calls.get(identity)
        reply = _typed_reply(item.get('contentItems'), item.get('success'))
        if (call is None or call.epoch != self.server.connection_epoch_sha256
                or not self._completion_turn_open(identity[:2])
                or item.get('namespace') != FINITE_TOOL_NAMESPACE or item.get('tool') != call.tool
                or finite_tool_json_bytes(item.get('arguments')) != call.arguments
                or item.get('status') != ('completed' if reply[0] else 'failed')
                or call.completed or call.reply != reply):
            raise FiniteToolError('Qualification completion differs from the original finite reply attempt.')
        call.completed = True
        self.settlement.notify_all()

    def completion(self, identity):
        call = self.calls.get(identity)
        if call is None or not call.completed:
            return None
        return 'committed' if call.reply_sent else 'pending'

    def project(self, thread, turn, records, receipts, terminal):
        # The reader may observe the durable call before the original callback
        # is accepted. Only an exact original completion can attest a result.
        with self.server.requests.lock:
            self._project(thread, turn, records, receipts, terminal)

    def _project(self, thread, turn, records, receipts, terminal):
        calls, outputs = _rollout_finite_pairs(records, turn)
        if len(calls) != len(receipts):
            raise FiniteToolError('Qualification rollout contains unregistered or unmatched tool activity.')
        for receipt in receipts:
            call_id = receipt['call_id']
            raw = calls.get(call_id)
            if raw is None or raw[0] != receipt['tool']:
                raise FiniteToolError('Qualification rollout tool identity differs from the paired receipt.')
            output = outputs.get(call_id)
            expected = ('paired', 'paired-unknown') if output is not None else ('unpaired', 'unpaired-call')
            if (receipt.get('pairing_status'), receipt['typed_result']['kind']) != expected:
                raise FiniteToolError('Qualification rollout is not one exact direct call and text result.')
            identity = thread, turn, call_id
            call = (self._wait_original_call(identity) if output is None and not terminal
                    else self.calls.get(identity))
            result = self._result(raw, output, call)
            if result == 'paired-pending' and terminal:
                self._wait_terminal_reply(identity[:2], call, output)
                result = self._result(raw, output, call)
            receipt['typed_result']['kind'] = result
            receipt['_registered_finite'] = True
        if terminal and any(identity[:2] == (thread, turn) and identity[2] not in calls
                            for identity in self.calls):
            raise FiniteToolError('Qualification terminal rollout omitted an original finite call.')

    def _wait_original_call(self, identity):
        # An advancing rollout can briefly lead the protocol reader. Wait
        # on its existing next obligation with the request lock released.
        turn = identity[:2]
        if identity not in self.calls and self._completion_turn_open(turn):
            lifecycle = self.server.finite_input.lifecycle
            with lifecycle.condition:
                deadlines = [entry[2] for entry in lifecycle.pending.values()]
                if lifecycle.edge_deadline is not None:
                    deadlines.append(lifecycle.edge_deadline)
            if deadlines:
                self.settlement.wait_for(
                    lambda: identity in self.calls or not self._completion_turn_open(turn),
                    timeout=max(0, min(deadlines) - time.monotonic()))
        return self.calls.get(identity)

    def _wait_terminal_reply(self, turn, call, output):
        # The durable terminal can precede original item intake or full-write
        # reconciliation. Release the request lock within the original bound.
        if output is not None and call.reply_deadline is not None:
            self.settlement.wait_for(lambda: self._reply_settled_or_unavailable(turn, call),
                                     timeout=max(0, call.reply_deadline - time.monotonic()))
            if call.completed and call.reply_sent:
                return
        raise FiniteToolError('Qualification turn ended before original finite evidence settled.')

    def _reply_settled_or_unavailable(self, turn, call):
        return (call.reply_failed or (call.completed and call.reply_sent)
                or not (self._completion_turn_open(turn) or self.can_settle_terminal_reply(call, turn)))

    def _result(self, raw, output, call):
        if call is None:
            raise FiniteToolError('Qualification rollout has no original finite callback.')
        if call.epoch != self.server.connection_epoch_sha256 or (call.tool, call.arguments) != raw:
            raise FiniteToolError('Qualification rollout arguments differ from the original finite call.')
        if output is None:
            return 'paired-pending'
        if call.reply is None or call.reply[1] != output:
            raise FiniteToolError('Qualification rollout output differs from the original finite reply.')
        if not call.completed or not call.reply_sent:
            return 'paired-pending'
        return 'paired-success' if call.reply[0] else 'paired-failure'


def _rollout_finite_pairs(records, turn):
    calls, outputs, item_ids = {}, {}, set()
    for record in records:
        item = record.get('payload')
        if record.get('type') != 'response_item' or type(item) is not dict:
            continue
        kind = item.get('type')
        if kind not in ('function_call', 'function_call_output'):
            continue
        _check_rollout_history(item, turn)
        if item['id'] in item_ids:
            raise FiniteToolError('Qualification rollout metadata repeats a response item ID.')
        item_ids.add(item['id'])
        if kind == 'function_call':
            call, tool, arguments = _rollout_finite_call(item)
            if call in calls:
                raise FiniteToolError('Repeated qualification rollout call.')
            calls[call] = tool, arguments
        else:
            call = item.get('call_id')
            if (set(item) - _HISTORY_ITEM_FIELDS != {'type', 'call_id', 'output'} or not is_bounded_tool_text(call)
                    or call not in calls or call in outputs or type(item['output']) is not str):
                raise FiniteToolError('Qualification rollout output shape or order differs.')
            outputs[call] = item['output']
    return calls, outputs


def _uint64(value):
    return type(value) is int and 0 <= value < 2 ** 64


def _history_item_allocation(value):
    return (type(value) is dict and not set(value) - {'prefix', 'salt', 'ordinal', 'value', 'suffix'}
            and is_bounded_tool_text(value.get('salt')) and _uint64(value.get('ordinal')) and _uint64(value.get('value'))
            and all(key not in value or is_bounded_tool_text(value[key]) for key in ('prefix', 'suffix')))


def _history_payload_metadata(item, turn):
    metadata = item.get(_HISTORY_PASSTHROUGH)
    if type(metadata) is not dict or set(metadata) - {'turn_id', 'create_time'} or metadata.get('turn_id') != turn:
        return False
    created = metadata.get('create_time', 0)
    return type(created) in (int, float) and 0 <= created < 2 ** 64


def _check_rollout_history(item, turn):
    if (not is_bounded_tool_text(item.get('id')) or not _history_payload_metadata(item, turn)
            or ('id_allocation' in item and not _history_item_allocation(item['id_allocation']))):
        raise FiniteToolError('Qualification rollout metadata differs from the original turn or retained item shape.')


def _rollout_finite_call(item):
    call, tool, arguments = item.get('call_id'), item.get('name'), item.get('arguments')
    if (set(item) - _HISTORY_ITEM_FIELDS != {'type', 'call_id', 'name', 'namespace', 'arguments'}
            and set(item) - _HISTORY_ITEM_FIELDS != {'type', 'call_id', 'name', 'namespace', 'arguments', 'status'}):
        raise FiniteToolError('Qualification rollout call is outside the direct finite namespace.')
    if (item.get('status', 'completed') != 'completed'
            or item.get('namespace') != FINITE_TOOL_NAMESPACE or not is_bounded_tool_text(call)
            or tool not in (FINITE_COMMAND, FINITE_POLL) or type(arguments) is not str):
        raise FiniteToolError('Qualification rollout call is outside the direct finite namespace.')
    try:
        parsed = json.loads(arguments, object_pairs_hook=unique_finite_tool_fields)
        if type(parsed) is dict:
            return call, tool, finite_tool_json_bytes(parsed)
    except (ValueError, RecursionError) as exc:
        raise FiniteToolError('Qualification rollout lacks exact finite arguments.') from exc
    raise FiniteToolError('Qualification rollout lacks exact finite arguments.')


def parse_finite_tool_request(
    message: object, *, namespace: str | None = None, permitted_tools: Collection[str] = (FINITE_COMMAND, FINITE_POLL),
    classify: Callable[[object], object] | None = None,
) -> tuple[protocol.ServerRequest, dict[str, Any]]:
    """Validate the selected tool and optional result format hint while retaining the original request."""
    request = (protocol.classify_message if classify is None else classify)(message)
    if type(request) is not protocol.ServerRequest or request.method != 'item/tool/call':
        raise FiniteToolError('Only the pinned dynamic tool request is supported.')
    params = json.loads(request.params_json)
    if (params.keys() - {'namespace', 'supportedResultFormat'} != {'arguments', 'callId', 'threadId', 'tool', 'turnId'}
            or ('supportedResultFormat' in params and params['supportedResultFormat'] != 'structuredContent')
            or any(not is_bounded_tool_text(params.get(key)) for key in ('callId', 'threadId', 'turnId'))
            or params.get('namespace') != namespace or params['tool'] not in permitted_tools
            or type(params['arguments']) is not dict):
        raise FiniteToolError('Dynamic tool identity or fields differ.')
    return request, params
