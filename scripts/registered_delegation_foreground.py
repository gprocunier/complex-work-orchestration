"""Carry a Codex foreground decision to an original registered assignment."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import stat
import sys
from typing import TextIO
from uuid import uuid4

import everyday_delegation as everyday
import registered_delegation_approval as approval
import registered_delegation_entry as entry
from cwo_core import manual_delivery, workspace_capture
from cwo_core import native_live_availability
from cwo_core.model_identities import registered_worker_models, select_worker_effort
from cwo_core.supervision import approval_decline
from cwo_core.worker_findings import FINDINGS_REPORT
from cwo_core.worker_patch import WHOLE_FILE_OUTPUT
from registered_worker_selection import WORK_KIND_FIELD, WORKER_FIELDS, assignment_work_kind, configure_assignment_model_catalog


_TOOL = {
    'name': 'authorize_assignment',
    'description': 'Ask the user to approve the original prepared CWO assignment. Reuse its standing approval if already retained.',
    'inputSchema': {
        'type': 'object',
        'properties': {
            'task': {'type': 'string', 'description': 'Exact original lead assignment.'},
            'baseline': {'type': 'string', 'description': 'Original requirement baseline JSON.'},
            'amendments': {'type': 'array', 'items': {'type': 'string'}},
            'output_path': {'type': 'string', 'description': 'One project-relative output path.'},
            'output_text': {'type': 'string', 'description': 'Exact UTF-8 text the worker should deliver.'},
            'work_kind': WORK_KIND_FIELD,
            **WORKER_FIELDS,
        },
        'required': ['task', 'baseline', 'output_path', 'output_text'],
        'additionalProperties': False,
    },
}
_MAX_MESSAGE = 1_048_576
_VERSION = '2025-11-25'
_VERSIONS = {'2025-03-26', '2025-06-18', _VERSION}
_FOREGROUND_GUIDE = 'Run cwo-codex from the project in a local terminal to approve delegation.'
_RETAINED = ('Standing approval is retained. Run cwo delegate with the same task and requirement baseline. '
             'Dispatch still requires current routing and admission.')
_DECLINED = 'The foreground did not approve this assignment.'
_QUESTION = {'type': 'object', 'properties': {
    'approve': {'type': 'boolean', 'title': 'Approve this delegation', 'default': False},
    'decline_reason': {'type': 'string', 'title': 'Decline reason (optional)',
                       'description': 'Choose False for approval and submit this reason to the lead and host audit.',
                       'maxLength': approval_decline.REASON_LIMIT}},
    'required': ['approve']}


@dataclass(frozen=True)
class Proposal:
    task: str
    baseline: str
    amendments: tuple[str, ...]
    output_path: str
    output_text: str
    model: str | None
    work_kind: str | None
    effort: str | None
    escalation_reason: str | None


def _read(stream):
    line = stream.readline(_MAX_MESSAGE + 1)
    if not line:
        return None
    if len(line) > _MAX_MESSAGE or not line.endswith('\n'):
        raise ValueError('CWO foreground message exceeds its bound.')
    frame = entry._RECONCILIATION._decode(line.encode('utf-8'))
    if type(frame) is not dict or frame.get('jsonrpc') != '2.0':
        raise ValueError('Invalid CWO foreground message.')
    return frame


def _write(stream, **body):
    stream.write(json.dumps({'jsonrpc': '2.0', **body}) + '\n')
    stream.flush()


def _text(message, *, error=False):
    return {'content': [{'type': 'text', 'text': message}], 'isError': error}


def _arguments(params):
    if type(params) is not dict or params.get('name') != _TOOL['name']:
        raise ValueError('Unknown CWO approval tool.')
    args = params.get('arguments')
    properties = _TOOL['inputSchema']['properties']
    if type(args) is not dict or not args.keys() <= properties.keys():
        raise ValueError('Supply the original assignment and requirement baseline.')
    amendments = args.get('amendments', [])
    if type(amendments) is not list or not all(type(path) is str for path in amendments):
        raise ValueError('Supply the applied requirement amendments in order.')
    task, baseline, path, text = (args.get(key) for key in ('task', 'baseline', 'output_path', 'output_text'))
    if type(text) is not str or not all(type(value) is str and value.strip() for value in (task, baseline, path)):
        raise ValueError('Supply the assignment, requirement baseline and exact UTF-8 output.')
    if any(type(args.get(key, '')) is not str for key in (*WORKER_FIELDS, 'work_kind')):
        raise ValueError('Supply worker selection values as strings.')
    return Proposal(task, baseline, tuple(amendments), path, text,
                    args.get('model'), args.get('work_kind'), args.get('effort'), args.get('escalation_reason'))


def _require_output(policy, proposal):
    raw = proposal.output_text.encode('utf-8')
    outputs = [(item['path'], item['size'], item['sha256']) for item in policy['outputs']]
    if outputs != [(proposal.output_path, len(raw), sha256(raw).hexdigest())]:
        raise ValueError('The proposed output differs from the original registered assignment.')


def _pending_assignment(project, proposal):
    if project is None:
        raise ValueError('Open cwo-codex in the original project checkout.')
    _, _, chain = everyday._baseline(project / proposal.baseline, [project / path for path in proposal.amendments])
    database, run_bd = manual_delivery.project_beads(project)
    everyday._open_task(manual_delivery.Delivery(chain['bead_id'], project, chain, {}), run_bd)
    try:
        existing, replaces = entry.open_foreground_assignment(project, database, proposal.task, chain)
    except entry.StandingApprovalMissing:
        existing = replaces = None
    configure_assignment_model_catalog()
    if existing is not None:
        _require_output(existing.config.policy.report, proposal)
        if replaces is None:
            _require_retained_selection(existing.config.native_bundle[0]['registered_n1'], proposal)
            existing._production_selected()
            return None
    from registered_delegation_preparation import prepare
    pending = prepare(project=project, database=database, task=proposal.task, chain=chain,
                      output_path=proposal.output_path, output_text=proposal.output_text, model=proposal.model,
                      work_kind=proposal.work_kind, effort=proposal.effort, escalation_reason=proposal.escalation_reason)
    return replace(pending, _replaces=replaces)


def _require_retained_selection(spec: dict, proposal: Proposal) -> None:
    if proposal.effort is not None:
        role, _ = registered_worker_models().get(proposal.model or spec['model'], (None, None))
        if role is not None:
            select_worker_effort(role, proposal.effort, escalation_reason=proposal.escalation_reason or spec.get('escalation_reason'))
    if proposal.work_kind is not None and spec.get('work_kind') != assignment_work_kind(
        path=proposal.output_path, kind=proposal.work_kind,
    ):
        raise ValueError('The selected work kind differs from the original registered assignment.')
    for field, requested in (('model', proposal.model), ('effort', proposal.effort),
                             ('escalation_reason', proposal.escalation_reason)):
        if requested is not None and requested != spec.get(field):
            raise ValueError(f'The selected {field} differs from the original registered assignment.')


def _worker_line(model: str, effort: str, tier: str | None = None) -> str:
    role = registered_worker_models()[model][0].capitalize()
    tier_label = f', tier {tier}' if tier is not None else ''
    return f'Worker role {role}, model {model}, effort {effort}{tier_label} through OpenAI.'


def _prompt(pending, proposal):
    scope = pending.approval_scope
    node = json.loads(pending._receipt.selected_node_bytes)
    plan, native = json.loads(pending._plans)[0]
    spec = plan['registered_n1']
    _require_output(spec['validation_policy'], proposal)
    reservation = native['reservation']
    escalation = (f'Escalation reason {json.dumps(spec["escalation_reason"])}',) if 'escalation_reason' in spec else ()
    return '\n'.join((
        'Approve this CWO assignment for one registered Codex worker?',
        f'Project {json.dumps(scope.get("project", scope["target"]))}',
        f'Bead {json.dumps(scope["bead_id"])}',
        f'Task {json.dumps(node["prompt"])}',
        f'Output path {json.dumps(proposal.output_path)}',
        f'Exact output text {json.dumps(proposal.output_text)}',
        _worker_line(native['model'], spec['effort']),
        *escalation,
        f'Budget {reservation["tool_calls"]} tool calls, {reservation["runtime_seconds"]} seconds',
        'Delivery requires independent review.',
    ))


def _decision_frame(source, tool_call):
    while (frame := _read(source)) is not None:
        method = frame.get('method')
        if 'id' in frame or type(method) is not str or not method.startswith('notifications/'):
            return frame
        if method == 'notifications/cancelled' and _cancelled(frame.get('params'), tool_call):
            return None
    return None


def _cancelled(params, tool_call):
    return type(params) is dict and params.get('requestId') == tool_call


def _ask_decision(source: TextIO, sink: TextIO, message: str, tool_call: str | int, *, project: Path,
                  subject_sha256: str) -> str:
    request_id = 'cwo-standing-' + uuid4().hex
    params = {'message': message, 'requestedSchema': _QUESTION,
              '_meta': {'codex_requires_user_input': True}}
    _write(sink, id=request_id, method='elicitation/create', params=params)
    content = _submitted_decision(_decision_frame(source, tool_call), request_id)
    if content.get('approve') is True:
        return request_id
    reason = approval_decline.normalize_reason(content.get('decline_reason'))
    if reason is None:
        raise ValueError(_DECLINED)
    store = entry.protected_controller_store(project)
    store.record_audit_event({'event_type': approval_decline.EVENT_TYPE, 'request_id': request_id,
                              'subject_sha256': subject_sha256, 'decline_reason': reason})
    raise ValueError(f'{_DECLINED}\nReason: {reason}')


def _submitted_decision(response: dict | None, request_id: str) -> dict:
    if response is None or response.keys() != {'jsonrpc', 'id', 'result'} or response['id'] != request_id:
        return {}
    result = response['result']
    if type(result) is not dict or result.get('action') not in ('accept', 'decline'):
        return {}
    content = result.get('content')
    if type(content) is not dict or not content.keys() <= _QUESTION['properties'].keys():
        return {}
    reason = content.get('decline_reason', '')
    if type(reason) is not str:
        return {}
    if result['action'] == 'decline':
        return content if content.get('approve', False) is False else {}
    accepted = content.get('approve')
    if type(accepted) is not bool or (accepted and reason.strip()):
        return {}
    return content


def _retain(pending, request_id):
    verifier = pending._verifier
    directive = approval.authority.sign_controller_directive(verification_key=verifier._key,
        actor_id=verifier._actor, identity_source=verifier._identity,
        action_sha256=approval.workflow.digest(pending.approval_scope), directive_id=request_id,
        parent_receipt_sha256=verifier._directive_hash)
    entry.retain_approved_assignment(pending.create_workflow(directive), replaces=pending._replaces)


def _authorize(source, sink, project, message, elicitation):
    try:
        if not elicitation:
            raise ValueError('Open the assignment in the local cwo-codex foreground to approve it.')
        proposal = _arguments(message.get('params'))
        pending = _pending_assignment(project, proposal)
        if pending is not None:
            if type(pending) is not approval.PendingDelegationApproval:
                raise ValueError('The original protected preparation is required.')
            try:
                request_id = _ask_decision(source, sink, _prompt(pending, proposal), message['id'], project=project,
                                           subject_sha256=approval.workflow.digest(pending.approval_scope))
                _retain(pending, request_id)
            finally:
                if pending._preparation_root is not None:
                    from registered_delegation_preparation import discard_unretained
                    discard_unretained(pending)
        return _text(_RETAINED)
    except (OSError, ValueError, SystemExit) as failure:
        return _text(str(failure), error=True)


def _findings_approval_rows(child: dict) -> tuple[str, ...]:
    review = ("Foreground hand acceptance is required after the Sol lead checks the report against the command transcript."
              if child["review_mode"] == "hand"
              else "The Sol lead reviews the report against the command transcript. Hand acceptance is optional.")
    return (f"Deliver a findings report of up to {child['report_max_bytes']:,} UTF-8 bytes. No project files change.",
            f"Tool profile {child['tool_profile']}. Launch at most {child['command_count_cap']} read-only commands.",
            review)


def _tool_rows(child: dict) -> list[str]:
    handoff = child.get('tool_handoff')
    if handoff is None:
        return []
    if 'override_reason' in handoff:
        return [f"Lead override {json.dumps(handoff['override_reason'])}"]
    script = handoff.get('script_sha256', 'bind after independent build acceptance')
    check = handoff['self_check']
    return [f"Tool {json.dumps(handoff['purpose'])} at {json.dumps(handoff['path'])}. Script SHA-256 {script}.",
            f"Self-check arguments {json.dumps(check['argv'])}. Expected stdout {json.dumps(check['stdout'])}.",
            f"Run arguments {json.dumps(handoff['argv'])}. At most {handoff['command_count_cap']} commands.",
            'The host returns the result.' if handoff['result'] == 'host' else 'Luna high interprets the result in a findings report.']


def _tool_build_rows(child: dict, expiry: datetime) -> list[str]:
    paired = child['tool_run']
    rows = [f"After independent acceptance, run Bead {json.dumps(paired['bead_id'])}.",
            f"Run task {json.dumps(paired['task'])}"]
    if paired['selection']:
        rows.append(_worker_line(*paired['selection']))
    budget = paired['limits']
    rows.append(f"Run budget {budget['sessions']} sessions, {budget['tool_calls']} tool calls, "
                f"{budget['runtime_seconds']} seconds. Expires {expiry:%Y-%m-%d %H:%M:%S} UTC.")
    return rows + _tool_rows(child)


def _follow_up_rows(child: dict) -> list[str]:
    follow_up = child.get("findings_follow_up")
    if follow_up is None:
        return []
    rows = [f"Follow-up attempt {follow_up['attempt']} for original findings report from "
            f"Bead {json.dumps(follow_up['original_bead_id'])} in pool {follow_up['original_pool_id']}.",
            f"Original findings review SHA-256 {follow_up['original_review_sha256']}"]
    if follow_up["attempt"] == 2:
        rows.extend((f"Source review from Bead {json.dumps(follow_up['source_bead_id'])} in "
                     f"pool {follow_up['source_pool_id']}, SHA-256 {follow_up['source_review_sha256']}.",
                     f"Reason for a second follow-up {json.dumps(follow_up['second_reason'], ensure_ascii=False)}"))
    for item in follow_up["items"]:
        label = f"Unbacked finding {item['finding_number']}" if item["kind"] == "unbacked" else f"{item['kind'].capitalize()} gap"
        rows.append(f"{label} {json.dumps(item['item'], ensure_ascii=False)}")
    return rows


def _patch_approval_rows(child: dict, preimage: str) -> tuple[str, str]:
    path = json.dumps(child['write_path'])
    if sections := child.get('sections'):
        spans = ', '.join(f"{row['name']} (lines {row['start_line']} through {row['end_line']})" for row in sections)
        return (f"Edit {path} by replacing {spans}. Send those screened sections and bounded read-only context to OpenAI.",
                f"Signed full file preimage SHA-256 {preimage}")
    if source_range := child.get('source_range'):
        start, end = source_range['start_line'], source_range['end_line']
        return (f"Edit lines {start} through {end} of {path} with one unified diff and send only those screened lines to OpenAI.",
                f"Signed full file preimage SHA-256 {preimage}")
    mode = "whole-file output and a host-generated diff" if child.get("output_mode") == WHOLE_FILE_OUTPUT else "one unified diff"
    return (f"Edit {path} with {mode} and send its bounded, screened source to OpenAI.",
            f"Signed preimage SHA-256 {preimage}")


def _pool_prompt(pending):
    scope = json.loads(pending.manifest)
    limits = scope["productive_limits"]
    expiry = datetime.fromtimestamp(scope["expires_at"], timezone.utc)
    if scope.get('provider') == 'none':
        host = scope['children'][0]
        return '\n'.join(("Approve this read-only host tool run?", f"Project {json.dumps(scope['project'])}",
                         f"Bead {json.dumps(host['bead_id'])}", f"Task {json.dumps(host['task'])}",
                         *_tool_rows(host), f"Runtime budget {limits['runtime_seconds']} seconds.",
                         f"Expires {expiry:%Y-%m-%d %H:%M:%S} UTC."))
    model, effort, tier = scope["selection"]
    width = len(scope["children"])
    findings = scope["children"][0].get("output_mode") == FINDINGS_REPORT
    if width == 1:
        if findings:
            subject = "this registered single-worker findings assignment"
        elif scope["children"][0].get("findings_follow_up"):
            subject = "this build-the-tool follow-up"
        else:
            subject = "this registered single-worker patch"
    else:
        subject = f"this contained pool of {width} registered Codex workers"
    decision = " in one decision" if width > 1 else ""
    rows = [
        f"Approve {subject}{decision}?",
        f"Project {json.dumps(scope['project'])}\nEpic {json.dumps(scope['epic_id'])}",
        _worker_line(model, effort, tier) + " Disclosure is provider-only to OpenAI.",
        f"Worker run budget {width} {'session' if width == 1 else 'sessions'}, "
        f"{limits['tool_calls']} tool calls and {limits['runtime_seconds']} seconds.",
    ]
    if "escalation_reason" in scope:
        rows.insert(3, f"Escalation reason {json.dumps(scope['escalation_reason'])}")
    if seconds := scope["calibration_seconds"]:
        total = scope["limits"]
        rows.extend((f"Shared maximum for calibration and execution is {total['sessions']} sessions, "
                     f"{total['tool_calls']} tool calls and {total['runtime_seconds']} seconds.",
                     f"Callback calibration reserves up to {seconds} seconds."))
    rows.append(f"Expires {expiry:%Y-%m-%d %H:%M:%S} UTC.")
    for child in scope["children"]:
        rows.extend((f"Bead {json.dumps(child['bead_id'])}", f"Task {json.dumps(child['task'])}"))
        rows.extend(_follow_up_rows(child))
        if child.get('new_output') is True:
            rows.append(f"Build the absent file {json.dumps(child['write_path'])} as a whole-file output.")
            if 'tool_run' in child:
                rows.extend(_tool_build_rows(child, expiry))
            continue
        if findings:
            rows.extend(_findings_approval_rows(child))
        elif preimage := child.get("patch_preimage_sha256"):
            rows.extend(_patch_approval_rows(child, preimage))
        else:
            rows.extend((f"Fresh file {json.dumps(child['write_path'])}",
                         f"Exact contents {json.dumps(child['expected_utf8'])}"))
        rows.extend(_tool_rows(child))
    if not findings:
        rows.append("Check each output before integration. Independent review is required before acceptance.")
    return "\n".join(rows)


def _authorize_pool(source, sink, project, message, elicitation):
    try:
        if not elicitation or project is None:
            raise ValueError(_FOREGROUND_GUIDE)
        from registered_contained_pool_preparation import prepare_pool, retain_approved_pool

        with prepare_pool(project, message["params"].get("arguments")) as pending:
            request_id = _ask_decision(source, sink, _pool_prompt(pending), message['id'], project=project,
                                       subject_sha256=sha256(pending.manifest).hexdigest())
            path = retain_approved_pool(pending, request_id)
        scope = json.loads(pending.manifest)
        prefix = (sys.executable, str(Path(__file__).resolve().with_name('cwo.py')))
        if scope.get('provider') == 'none':
            command = shlex.join((*prefix, 'run-tool', '--approval', pending.root.name))
        else:
            command = shlex.join((*prefix, 'delegate-pool', '--pool-request', str(path)))
        follow = ('\nAfter accepting and closing the build, run ' + shlex.join((*prefix, 'run-tool', '--build', pending.root.name))
                  if 'tool_run' in scope['children'][0] else '')
        return _text(f"Pool approval retained. Run this command from the original project.\n{command}{follow}")
    except (OSError, RuntimeError, ValueError, SystemExit) as failure:
        return _text(str(failure), error=True)


def _initialize(params):
    version = params.get('protocolVersion')
    capabilities = params.get('capabilities', {})
    elicitation = capabilities.get('elicitation') if type(capabilities) is dict else None
    form = type(elicitation) is dict and (not elicitation or type(elicitation.get('form')) is dict)
    negotiated = version if type(version) is str and version in _VERSIONS else _VERSION
    return {'protocolVersion': negotiated, 'capabilities': {'tools': {}},
            'serverInfo': {'name': 'cwo-delegation', 'version': '1'}}, form


def _request(source, sink, project, message, elicitation):
    request_id, method = message['id'], message.get('method')
    if method == 'tools/list':
        tools = [_TOOL]
        if native_live_availability.REGISTERED_CONTAINED_POOL_LIVE_AVAILABLE is True:
            from registered_contained_pool_preparation import TOOL as POOL_TOOL

            tools.append(POOL_TOOL)
        _write(sink, id=request_id, result={'tools': tools})
    elif method == 'tools/call':
        params = message.get("params")
        authorize = _authorize_pool if type(params) is dict and params.get("name") == "authorize_pool" else _authorize
        _write(sink, id=request_id, result=authorize(source, sink, project, message, elicitation))
    elif method == 'ping':
        _write(sink, id=request_id, result={})
    else:
        _write(sink, id=request_id, error={'code': -32601, 'message': 'Unknown CWO foreground method.'})


def serve(source, sink, project):
    """Run on the private provider-independent MCP connection opened by Codex."""
    first = _read(source)
    if first is not None and first.get('method') == 'server/discover' and 'id' in first:
        _write(sink, id=first['id'], error={'code': -32601, 'message': 'Use the MCP initialize handshake.'})
        first = _read(source)
    if first is None or 'id' not in first or first.get('method') != 'initialize' or type(first.get('params')) is not dict:
        return
    result, elicitation = _initialize(first['params'])
    _write(sink, id=first['id'], result=result)
    initialized = _read(source)
    if initialized is None or initialized.get('method') != 'notifications/initialized':
        return
    while (message := _read(source)) is not None:
        if 'id' in message and 'method' in message:
            _request(source, sink, project, message, elicitation)


def _owns_pipes(parent):
    streams = [os.fstat(stream.fileno()) for stream in (sys.stdin, sys.stdout)]
    if not all(stat.S_ISFIFO(info.st_mode) for info in streams):
        return False
    expected = {f'pipe:[{info.st_ino}]' for info in streams}
    for descriptor in (parent / 'fd').iterdir():
        try:
            expected.discard(os.readlink(descriptor))
        except FileNotFoundError:
            continue
    return not expected


def _foreground_parent(argv):
    if len(argv) != 3 or argv[1] != str(os.getppid()):
        return False
    parent = Path('/proc') / argv[1]
    codex = Path(argv[2])
    registration = 'mcp_servers.cwo-delegation.args=' + json.dumps(['-B', '-E', '-s', *argv])
    try:
        if codex.name != 'codex' or not (parent / 'exe').samefile(codex):
            return False
        with (parent / 'cmdline').open('rb') as command:
            arguments = command.read(_MAX_MESSAGE).split(b'\x00')
        return b'--no-daemon' in arguments and registration.encode() in arguments and _owns_pipes(parent)
    except OSError:
        return False


def main():
    if not _foreground_parent(sys.argv):
        raise SystemExit(_FOREGROUND_GUIDE)
    try:
        checkout = workspace_capture.worktree_top_level(Path.cwd())
    except workspace_capture.WorkspaceDiscoveryError:
        checkout = None
    serve(sys.stdin, sys.stdout, None if checkout is None else Path(checkout))


if __name__ == '__main__':
    main()
