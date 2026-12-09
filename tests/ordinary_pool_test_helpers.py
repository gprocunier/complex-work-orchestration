"""Inert stdio peer and short private paths for contained pool tests."""

from tempfile import TemporaryDirectory


def _pool_test_directory():
    # The actual thread/start frame includes the worktree path twice.
    # Start the random name after a letter so it cannot start a credential-like path segment.
    return TemporaryDirectory(dir="/tmp", prefix="cwo.pool.case", suffix=".test")


_PEER = r"""
import json
from pathlib import Path
import sys
import time
from uuid import uuid4

inputs = json.loads(sys.argv[1])
home, login = Path(inputs['home']), Path(inputs['login'])
marker, behavior = inputs['marker'], inputs['behavior']
if behavior == 'wrong-marker':
    marker = 'wrong fixture marker'
thread, turn = str(uuid4()), str(uuid4())
call, answer = [inputs['worker'] + '-' + suffix for suffix in ('call', 'answer')]
active = home / 'sessions' / ('rollout-' + thread + '.jsonl')
archived = home / 'archived_sessions' / active.name
thread_scope = {'threadId': thread, 'turnId': turn}
tool_name = 'finite_command' if behavior == 'legacy-command' else inputs['tool']
arguments = {'command': 'write the selected qualification fixture file'} if behavior in (
    'legacy-command', 'wrong-command') else {}
tool = {'id': call, 'type': 'dynamicToolCall', 'namespace': inputs['namespace'], 'tool': tool_name,
        'arguments': arguments, 'status': 'inProgress', 'contentItems': None, 'success': None}
meta = {'type': 'session_meta', 'payload': {'id': thread, 'cwd': inputs['worktree'], 'history_mode': 'legacy'}}

def emit(value):
    print(json.dumps(value, separators=(',', ':')), flush=True)

def notify(method, params):
    emit({'method': method, 'params': params})

def append(rows):
    active.parent.mkdir(exist_ok=True)
    with active.open('a', encoding='utf-8') as handle:
        for row in rows:
            handle.write(json.dumps(row, separators=(',', ':')) + '\n')

def response(req, result):
    emit({'id': req, 'result': result})

def event(kind, **extra):
    return {'type': 'event_msg', 'payload': {**extra, 'type': kind, 'turn_id': turn}}

def add_counter(input_tokens, output_tokens, cached=0, reasoning=0):
    append([event('token_count', info={'total_token_usage': counter(input_tokens, output_tokens, cached, reasoning)})])

def counter(input_tokens, output_tokens, cached=0, reasoning=0):
    return {'input_tokens': input_tokens, 'cached_input_tokens': cached, 'output_tokens': output_tokens,
            'reasoning_output_tokens': reasoning, 'total_tokens': input_tokens + output_tokens,
            'cache_write_input_tokens': 0}

def stock_completion_counters(marker):
    total = counter(9, 3)
    last = counter(7, 2)
    provider_turn = 'unrelated-turn' if behavior == 'stock-stale-terminal-counters' else turn
    thread_total = counter(290, 10) if behavior == 'stock-inconsistent-terminal-counters' else total
    provider = {'thread_id': thread, 'session_id': thread, 'turn_id': provider_turn, 'root_turn_id': turn,
                'response_id': 'provider-final-response', 'usage': last,
                'turn_token_usage': total, 'thread_token_usage': thread_total}
    if behavior == 'stock-duplicate-response-identity':
        provider['responseId'] = provider['response_id']
    if behavior == 'stock-conflicting-response-identity':
        provider['responseId'] = 'unrelated-response'
    append([
        {'type': 'response_item', 'payload': {'type': 'message', 'role': 'assistant', 'phase': 'final_answer',
            'content': [{'type': 'output_text', 'text': marker}],
            'internal_chat_message_metadata_passthrough': {'turn_id': turn}}},
        {'type': 'token_usage_record', 'payload': provider},
        {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {'last_token_usage': last, 'total_token_usage': total}}},
    ])
    if behavior == 'stock-conflicting-turn-usage':
        inflated = counter(25, 8)
        append([{'type': 'token_usage_record', 'payload': dict(provider, turnId='unrelated-turn',
                 response_id='provider-unrelated-response', usage=inflated,
                 turn_token_usage=inflated, thread_token_usage=inflated)}])

def wire_counter(scope, total):
    counters = {'inputTokens': total - 1, 'cachedInputTokens': 0, 'outputTokens': 1,
                'reasoningOutputTokens': 0, 'totalTokens': total}
    notify('thread/tokenUsage/updated', scope | {'tokenUsage': {'total': counters, 'last': counters}})

def finish_answer(marker):
    final = {'id': answer, 'type': 'agentMessage', 'text': ''}
    if behavior != 'missing-marker-phase':
        final['phase'] = 'finalAnswer' if behavior == 'wrong-marker-phase' else 'final_answer'
    notify('item/started', dict(thread_scope, item=final))
    if behavior == 'preterminal-counter-only':
        add_counter(6, 2)
    if behavior.startswith('stock-'):
        stock_completion_counters(marker)
    terminal = event('task_complete', last_agent_message=marker, error=None)
    if behavior == 'terminal-token-counters':
        total = counter(9, 3, cached=4 if inputs['existing'] else 0, reasoning=1 if inputs['existing'] else 0)
        terminal['payload'].update(info={'total_token_usage': total}, token_count=total)
    append([terminal])
    notify('item/completed', dict(thread_scope, item=dict(final, text=marker)))
    notify('turn/completed', {'threadId': thread, 'turn': {'id': turn, 'status': 'completed', 'items': []}})

for line in sys.stdin:
    frame = json.loads(line)
    req, method = frame.get('id'), frame.get('method')
    params = frame.get('params', {})
    if method == 'initialize':
        response(req, {'codexHome': str(login)})
    elif method == 'initialized':
        continue
    elif method == 'thread/start':
        if behavior == 'exit-before-thread-start-response':
            sys.exit(7)
        meta['payload']['dynamic_tools'] = params['dynamicTools']
        if inputs['existing']:
            append([meta])
        path = login / 'sessions' / active.name
        profile = {'id': params['permissions'], 'extends': None}
        result = {key: params[key] for key in ('model', 'modelProvider', 'serviceTier', 'cwd', 'runtimeWorkspaceRoots',
                                                'approvalPolicy', 'approvalsReviewer')}
        result.update(reasoningEffort=inputs['effort'], activePermissionProfile=profile,
                      thread={'id': thread, 'path': str(path), 'turns': [], 'ephemeral': False, 'historyMode': 'legacy'})
        response(req, result)
    elif method == 'turn/start':
        assert 'permissions' not in params
        if behavior in ('deferred-context', 'deferred-empty'):
            if behavior == 'deferred-empty' and not inputs['existing']:
                active.parent.mkdir(exist_ok=True)
                active.touch(mode=0o600)
            else:
                append(([] if inputs['existing'] else [meta]) + [event('task_started')])
            response(req, {'turn': {'id': turn, 'items': [], 'status': 'inProgress'}})
            continue
        effort = 'low' if behavior == 'wrong-context' else params['effort']
        append(([] if inputs['existing'] else [meta]) + [event('task_started'),
            {'type': 'world_state', 'payload': {'full': True, 'state': {'top_level_tools': {'apply_patch': 'f' * 40}}}},
            {'type': 'turn_context', 'payload': {'turn_id': turn, 'model': params['model'], 'effort': effort}}])
        response(req, {'turn': {'id': turn, 'items': [], 'status': 'inProgress'}})
        if behavior in ('mid-request-abort', 'terminal-counter-abort', 'postterminal-count-only', 'malformed-rollout-counter-tail'):
            add_counter(18, 3)
            if behavior == 'malformed-rollout-counter-tail':
                with active.open('ab', buffering=0) as stream:
                    stream.write(b'{malformed complete record}\n')
            continue
        if behavior == 'transport-exit-mid-request':
            add_counter(18, 3)
            wire_counter(thread_scope, 25)
            wire_counter(dict(thread_scope, turnId='unrelated-turn'), 200)
            wire_counter({'threadId': thread}, 300)
            with active.open('ab', buffering=0) as stream:
                stream.write(b'{"uncommitted":')
            sys.exit(7)
        if behavior.startswith('stock-'):
            add_counter(2, 1)
        if behavior == 'no-writer':
            finish_answer(marker)
            continue
        split_append = behavior in ('split-rollout-append', 'split-rollout-terminal', 'persistent-rollout-tail')
        if split_append or behavior == 'complete-rollout-append':
            row = (event('task_complete', last_agent_message=marker, error=None) if behavior == 'split-rollout-terminal'
                   else event('agent_reasoning', text='inert rollout append'))
            record = (json.dumps(row) + '\n').encode()
            offset = len(record) // 2 if split_append else len(record)
            with active.open('ab', buffering=0) as stream:
                stream.write(record[:offset])
        elif behavior == 'malformed-rollout-row':
            with active.open('ab', buffering=0) as stream:
                stream.write(b'{invalid fixture record}\n')
        notify('item/started', dict(thread_scope, item=tool))
        emit({'id': 71, 'method': 'item/tool/call', 'params': dict(thread_scope, callId=call,
              namespace=tool['namespace'], tool=tool_name, arguments=arguments)})
        if split_append and behavior != 'persistent-rollout-tail':
            cutoff = time.monotonic() + 2
            while not (home / 'finish-append').exists() and time.monotonic() < cutoff:
                time.sleep(.005)
            assert (home / 'finish-append').exists()
            with active.open('ab', buffering=0) as stream:
                stream.write(record[offset:])
            (home / 'append-finished').touch()
    elif method is None and req == 71:
        result = frame['result']
        if behavior == 'calibration':
            assert result == {'success': False, 'contentItems': [{'type': 'inputText', 'text':
                'The registered writer is closed during callback calibration.'}]}
            notify('item/completed', dict(thread_scope, item=dict(tool, status='failed') | result))
            continue
        if result['success'] is False:
            assert result['contentItems'] == [{'type': 'inputText', 'text':
                'The registered writer refused the requested fixture write.'}]
            marker = 'The fixture write was refused.'
        status = 'completed' if result['success'] else 'failed'
        notify('item/completed', dict(thread_scope, item=dict(tool, status=status) | result))
        if behavior == 'interrupt-after-writer':
            add_counter(18, 3)
            append([event('turn_aborted')])
            notify('turn/completed', {'threadId': thread, 'turn': {'id': turn, 'status': 'interrupted', 'items': []}})
            continue
        if behavior in ('failed-terminal', 'failed-terminal-with-counter'):
            error = {'message': 'Synthetic worker failure after the registered write'}
            terminal = event('task_complete', last_agent_message=None, error=error)
            if behavior == 'failed-terminal-with-counter':
                terminal['payload']['info'] = {'total_token_usage': counter(5, 4)}
            append([terminal])
            notify('turn/completed', {'threadId': thread, 'turn': {'id': turn, 'status': 'failed', 'items': [], 'error': error}})
            continue
        finish_answer(marker)
    elif method == 'thread/archive':
        if behavior != 'no-archive-move':
            archived.parent.mkdir(exist_ok=True)
            active.rename(archived)
        response(req, {})
    elif method == 'turn/interrupt':
        terminal = event('turn_aborted')
        if behavior == 'terminal-counter-abort':
            terminal['payload']['info'] = {'total_token_usage': counter(22, 5)}
        append([terminal])
        if behavior == 'postterminal-count-only':
            append([{'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {'total_token_usage': counter(18, 3)}}}])
        response(req, {})
        notify('turn/completed', {'threadId': thread, 'turn': {'id': turn, 'status': 'interrupted', 'items': []}})
    else:
        raise ValueError('Unexpected inert peer input')
"""
