"""Exercise the original foreground approval over a disposable MCP connection."""
from __future__ import annotations

from contextlib import chdir, nullcontext
from copy import deepcopy
from hashlib import sha256
import json
import os
import shlex
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from threading import Thread
import unittest
from unittest.mock import patch

from tests import test_delegate_internal_work as native
from tests.test_registered_delegation_approval import fixture_preparation

from cwo_core.host_records import HostRecordStore
import registered_delegation_approval as approval
import registered_delegation_foreground as foreground
import registered_contained_pool_preparation as pool_preparation
import launch_architect

DECLINED = 'The foreground did not approve this assignment.'


class ForegroundTests(unittest.TestCase):
    def setUp(self):
        self.inputs = native.make_workflow(self, from_setup=True)
        self.pending = approval.prepare_assignment(**fixture_preparation(self.inputs))
        self.project = self.inputs.case.host.target
        self.enterContext(patch.object(foreground.entry, 'retain_approved_assignment'))
        audit_root = Path(self.enterContext(TemporaryDirectory())) / 'host-records'
        self.store = HostRecordStore.for_tests(audit_root)
        self.enterContext(patch.object(foreground.entry, 'protected_controller_store', return_value=self.store))

    def connect(self, *, elicitation=True):
        front, controller = socket.socketpair()
        front.settimeout(5)
        self.addCleanup(front.close)
        source = self.enterContext(front.makefile('r', encoding='utf-8'))
        self.resolve = self.enterContext(patch.object(foreground, '_pending_assignment', return_value=self.pending))

        def run():
            with (controller, controller.makefile('r', encoding='utf-8') as read,
                  controller.makefile('w', encoding='utf-8') as write):
                foreground.serve(read, write, self.project)

        self.worker = Thread(target=run, daemon=True)
        self.worker.start()
        self.addCleanup(self.close, front)
        self.send = lambda **message: front.sendall((json.dumps({'jsonrpc': '2.0', **message}) + '\n').encode())
        self.receive = lambda: json.loads(source.readline())
        capabilities = {'elicitation': {'form': {}}} if elicitation else {}
        self.send(id=0, method='server/discover')
        self.assertEqual(self.receive()['error']['code'], -32601)
        self.send(id=1, method='initialize', params={'protocolVersion': '2025-11-25',
                  'clientInfo': {'name': 'EXAMPLE Codex', 'version': '0.172.0'}, 'capabilities': capabilities})
        self.assertEqual(self.receive()['result']['serverInfo']['name'], 'cwo-delegation')
        self.send(method='notifications/initialized')

    def close(self, front):
        front.shutdown(socket.SHUT_RDWR)
        self.worker.join(5)
        self.assertFalse(self.worker.is_alive())

    def request(self, **extra):
        self.send(id=2, method='tools/call', params={'name': 'authorize_assignment', 'arguments': {
            'task': self.inputs.task, 'baseline': 'EXAMPLE-baseline.json',
            'output_path': 'result.txt', 'output_text': native.F.fixtures.host_fixtures.OUTPUT.decode(), **extra}})

    def assert_unstarted(self):
        self.assertFalse(self.inputs.workflow.config.store.read_state()['operations'])
        self.assertFalse(self.inputs.fixture.spawned)

    def test_foreground_acceptance_retains_the_exact_assignment(self):
        self.connect()
        self.request()
        question = self.receive()
        self.assertEqual(question['method'], 'elicitation/create')
        self.assertIn(self.inputs.task, question['params']['message'])
        self.assertIn(str(self.project), question['params']['message'])
        self.assertIn('result.txt', question['params']['message'])
        self.assertIn(json.dumps(native.F.fixtures.host_fixtures.OUTPUT.decode()), question['params']['message'])
        self.assertIn('Worker role Terra, model gpt-6.1-terra, effort medium', question['params']['message'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.send(method='notifications/roots/list_changed')
        self.send(id=question['id'], result={'action': 'accept', 'content': {'approve': True, 'decline_reason': ''}})
        result = self.receive()['result']
        self.assertFalse(result.get('isError', False))
        self.assertNotIn('Reason:', result['content'][0]['text'])
        self.assertEqual(self.store.audit_events(), [])
        retained = foreground.entry.retain_approved_assignment.call_args.args[0]
        scope, _directive = retained.config._standing_approval()
        self.assertEqual(scope, self.pending.approval_scope)
        self.assert_unstarted()

    def test_tool_arguments_cannot_provide_the_operator_decision(self):
        self.connect()
        self.request(action='accept')
        self.assertTrue(self.receive()['result']['isError'])
        self.resolve.assert_not_called()
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_replaced_output_bytes_are_refused_before_prompt(self):
        self.connect()
        self.request(output_text='EXAMPLE substituted text')
        self.assertTrue(self.receive()['result']['isError'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_declining_the_foreground_prompt_cannot_retain_assignment(self):
        self.connect()
        self.request()
        question = self.receive()
        self.send(id=question['id'], result={'action': 'decline'})
        response = self.receive()['result']
        self.assertTrue(response['isError'])
        self.assertEqual(response['content'][0]['text'], DECLINED)
        self.assertEqual(self.store.audit_events(), [])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_typed_decline_reaches_the_turn_and_protected_host_audit(self):
        self.connect()
        self.request()
        question = self.receive()
        reason = 'Narrow the output to one section.  Use the current baseline.'
        self.send(id=question['id'], result={'action': 'accept', 'content': {'approve': False, 'decline_reason': reason}})
        response = self.receive()['result']
        self.assertTrue(response['isError'])
        self.assertEqual(response['content'][0]['text'], f'{DECLINED}\nReason: {reason}')
        self.assertEqual(question['params']['requestedSchema']['properties']['decline_reason']['type'], 'string')
        event = self.store.require_audit_event('native_delegation_declined', request_id=question['id'],
                                               subject_sha256=approval.workflow.digest(self.pending.approval_scope))
        self.assertEqual(event['decline_reason'], reason)
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_decline_reason_is_bounded_plain_text_in_result_and_audit(self):
        self.connect()
        self.request()
        question = self.receive()
        self.assertEqual(question['params']['requestedSchema']['properties']['decline_reason']['maxLength'], 240)
        reason = 'One\nline\x1b\u202e' + 'é' * 300 + 'never echoed'
        expected = 'One line  ' + 'é' * 230
        self.send(id=question['id'], result={'action': 'accept', 'content': {'approve': False, 'decline_reason': reason}})
        response = self.receive()['result']
        self.assertTrue(response['isError'])
        self.assertEqual(response['content'][0]['text'], f'{DECLINED}\nReason: {expected}')
        event = self.store.require_audit_event('native_delegation_declined', request_id=question['id'])
        self.assertEqual(event['decline_reason'], expected)
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_decline_reasons_require_an_explicit_matching_form_submission(self):
        self.connect()
        for action, content, matching in (
            ('accept', {'approve': False}, True),
            ('accept', {'approve': False, 'decline_reason': '\n\x00'}, True),
            ('accept', {'approve': False, 'decline_reason': ['unexpected value']}, True),
            ('accept', {'decline_reason': 'No approval choice'}, True),
            ('accept', {'approve': False, 'decline_reason': 'Wrong request'}, False),
            ('accept', {'approve': True, 'decline_reason': 'Contradictory'}, True),
            ('accept', {'approve': True, 'other': ''}, True),
            ('cancel', {'approve': False, 'decline_reason': 'Cancelled'}, True),
            ('decline', {'approve': True, 'decline_reason': 'Contradictory'}, True),
            ('decline', {'decline_reason': 'Wrong request'}, False),
        ):
            with self.subTest(action=action, content=content, matching=matching):
                self.request()
                question = self.receive()
                self.send(id=question['id'] if matching else 'other-form', result={'action': action, 'content': content})
                response = self.receive()['result']
                self.assertTrue(response['isError'])
                self.assertEqual(response['content'][0]['text'], DECLINED)
        self.assertEqual(self.store.audit_events(), [])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_cancelled_tool_call_cannot_retain_assignment(self):
        self.connect()
        self.request()
        question = self.receive()
        self.send(method='notifications/cancelled', params={'requestId': 2})
        self.send(id=question['id'], result={'action': 'accept', 'content': {'approve': True}})
        self.assertTrue(self.receive()['result']['isError'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_response_for_another_request_cannot_retain_assignment(self):
        self.connect()
        self.request()
        self.receive()
        self.send(id='EXAMPLE-wrong-request', result={'action': 'accept', 'content': {'approve': True}})
        self.assertTrue(self.receive()['result']['isError'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_empty_automatic_approval_does_not_replace_the_foreground_choice(self):
        self.connect()
        self.request()
        question = self.receive()
        self.assertEqual(question['params']['requestedSchema']['required'], ['approve'])
        self.assertIs(question['params']['_meta']['codex_requires_user_input'], True)
        self.send(id=question['id'], result={'action': 'accept', 'content': {}})
        self.assertTrue(self.receive()['result']['isError'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_retained_approval_does_not_prompt_again(self):
        self.connect()
        self.resolve.return_value = None
        self.request()
        response = self.receive()
        self.assertEqual(response['id'], 2)
        self.assertFalse(response['result']['isError'])
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def test_client_without_foreground_prompt_support_cannot_retain_assignment(self):
        self.connect(elicitation=False)
        self.request()
        self.assertTrue(self.receive()['result']['isError'])
        self.resolve.assert_not_called()
        foreground.entry.retain_approved_assignment.assert_not_called()
        self.assert_unstarted()

    def pool_offer(self):
        digest = "a" * 64
        scope = {
            "project": str(self.project), "epic_id": "example-epic", "selection": ["gpt-6.1-terra", "high", "default"],
            "escalation_reason": "The previous effort did not settle the assignment.",
            "productive_limits": {"tool_calls": 10, "runtime_seconds": 300},
            "limits": {"sessions": 4, "tool_calls": 11, "runtime_seconds": 480}, "calibration_seconds": 180,
            "expires_at": 1795914000,
            "children": [
                {"bead_id": "example-epic.1", "task": "Revise the existing module.",
                 "write_path": "src/first.py", "patch_preimage_sha256": digest},
                {"bead_id": "example-epic.2", "task": "Create a new helper.",
                 "write_path": "helper.py", "expected_utf8": "result = 1\n"},
            ],
        }
        assignment = {"epic_id": "example-epic", "assignments": [
            {"task": "Revise the existing module.", "baseline": "first.json",
             "output_path": "src/first.py", "output_mode": "unified-diff"},
            {"task": "Create a new helper.", "baseline": "helpers.json",
             "output_path": "helper.py", "output_text": "result = 1\n"},
        ]}
        pending = pool_preparation.PendingOrdinaryPool(self.project, json.dumps(scope).encode())
        return assignment, pending

    def test_guided_pool_approval_binds_scope_and_returns_installed_command(self):
        self.connect()
        assignment, pending = self.pool_offer()
        request_path = self.project / "pool's private request.json"
        with (patch.object(pool_preparation, "prepare_pool", return_value=nullcontext(pending)) as prepare,
              patch.object(pool_preparation, "retain_approved_pool", return_value=request_path) as retain):
            self.send(id=2, method="tools/call", params={"name": "authorize_pool", "arguments": assignment})
            question = self.receive()
            self.assertEqual(question["method"], "elicitation/create")
            self.assertIs(question["params"]["_meta"]["codex_requires_user_input"], True)
            schema = question["params"]["requestedSchema"]
            self.assertEqual(schema["required"], ["approve"])
            self.assertIs(schema["properties"]["approve"]["default"], False)
            prepare.assert_called_once_with(self.project, assignment)
            retain.assert_not_called()
            self.send(id=question["id"], result={"action": "accept", "content": {"approve": True}})
            result = self.receive()["result"]
            retain.assert_called_once_with(pending, question["id"])
        self.assertFalse(result["isError"])
        directions, command = result["content"][0]["text"].split("\n", 1)
        self.assertEqual(directions, "Pool approval retained. Run this command from the original project.")
        installed = Path(foreground.__file__).resolve().with_name("cwo.py")
        self.assertTrue(installed.is_file())
        self.assertEqual(shlex.split(command), [sys.executable, str(installed), "delegate-pool",
                                               "--pool-request", str(request_path)])
        prompt = question["params"]["message"]
        for text in ('Epic "example-epic"', "Worker role Terra, model gpt-6.1-terra, effort high", "OpenAI", "provider-only",
                     'Escalation reason "The previous effort did not settle the assignment."',
                     "Independent review is required before acceptance.",
                     "Expires 2026-11-29 01:00:00 UTC",
                     "10 tool calls", "300 seconds", "4 sessions", "11 tool calls", "480 seconds", "180 seconds",
                     'Edit "src/first.py"', 'a' * 64, 'Fresh file "helper.py"', json.dumps("result = 1\n")):
            self.assertIn(text, prompt)
        self.assertLess(prompt.index('Bead "example-epic.1"'), prompt.index('Bead "example-epic.2"'))
        self.assert_unstarted()

    def test_policy_decline_allows_a_corrected_pool_request_to_be_approved(self):
        self.connect()
        assignment, pending = self.pool_offer()
        corrected = deepcopy(assignment)
        corrected['assignments'][0]['task'] = 'Revise only the documentation section.'
        scope = json.loads(pending.manifest)
        scope['children'][0]['task'] = corrected['assignments'][0]['task']
        revised = pool_preparation.PendingOrdinaryPool(self.project, json.dumps(scope).encode())
        path = self.project / 'request.json'
        with (patch.object(pool_preparation, 'prepare_pool', side_effect=[nullcontext(pending), nullcontext(revised)]) as prepare,
              patch.object(pool_preparation, 'retain_approved_pool', return_value=path) as retain):
            self.send(id=2, method='tools/call', params={'name': 'authorize_pool', 'arguments': assignment})
            question = self.receive()
            reason = 'This cohort may only revise the documentation section.'
            self.send(id=question['id'], result={'action': 'decline', 'content': {'decline_reason': reason}})
            response = self.receive()['result']
            self.assertTrue(response['isError'])
            self.assertEqual(response['content'][0]['text'], f'{DECLINED}\nReason: {reason}')
            retain.assert_not_called()
            event = self.store.require_audit_event('native_delegation_declined', request_id=question['id'],
                                                   subject_sha256=sha256(pending.manifest).hexdigest())
            self.assertEqual(event['decline_reason'], reason)

            self.send(id=3, method='tools/call', params={'name': 'authorize_pool', 'arguments': corrected})
            second = self.receive()
            self.assertNotEqual(question['id'], second['id'])
            self.assertIn(corrected['assignments'][0]['task'], second['params']['message'])
            self.send(id=second['id'], result={'action': 'accept', 'content': {'approve': True}})
            result = self.receive()['result']
            self.assertFalse(result['isError'])
            self.assertIn('Pool approval retained.', result['content'][0]['text'])
            retain.assert_called_once_with(revised, second['id'])
            self.assertEqual([call.args for call in prepare.call_args_list], [(self.project, assignment), (self.project, corrected)])
        self.assertEqual(self.store.audit_events(), [event])
        self.assert_unstarted()


class LauncherTests(unittest.TestCase):
    def launch(self, *arguments, terminal=True):
        with (patch.object(sys, 'argv', ['cwo-codex', *arguments]),
              patch.object(sys.stdin, 'isatty', return_value=terminal),
              patch.object(sys.stdout, 'isatty', return_value=terminal),
              patch.object(launch_architect, 'configure_cli_model_catalog'),
              patch.object(launch_architect.shutil, 'which', return_value='/tmp/EXAMPLE-bin/codex'),
              patch.object(launch_architect.os, 'execvp') as execvp):
            launch_architect.main()
        return execvp.call_args.args[1]

    def test_local_foreground_uses_installed_controller_in_selected_checkout(self):
        project = Path('/tmp/EXAMPLE project')
        command = self.launch('-C', str(project))
        settings = dict(item.split('=', 1) for item in command if item.startswith('mcp_servers.'))
        prefix = 'mcp_servers.cwo-delegation.'
        self.assertEqual(json.loads(settings[prefix + 'cwd']), str(project))
        self.assertEqual(json.loads(settings[prefix + 'command']), sys.executable)
        arguments = json.loads(settings[prefix + 'args'])
        self.assertEqual(Path(arguments[-3]), Path(foreground.__file__).resolve())
        self.assertEqual(arguments[-2:], [str(os.getpid()), '/tmp/EXAMPLE-bin/codex'])
        self.assertIn('--no-daemon', command)
        self.assertEqual(command[-2:], ['-C', str(project)])

    def test_agents_project_directory_uses_local_foreground_controller(self):
        with TemporaryDirectory() as directory, chdir(directory):
            project = Path(directory).resolve() / 'agents'
            project.mkdir()
            for arguments in (('-C', 'agents'), ('--cd', 'agents'), ('-Cagents',), ('--cd=agents',)):
                with self.subTest(arguments=arguments):
                    command = self.launch(*arguments)
                    self.assertIn(f'mcp_servers.cwo-delegation.cwd={json.dumps(str(project))}', command)
                    self.assertIn('--no-daemon', command)
                    self.assertEqual(command[-len(arguments):], list(arguments))

    def test_excluded_and_noninteractive_launches_have_no_foreground_authority_tool(self):
        for arguments in (('agents',), ('-C', 'agents', 'agents'), ('--', '-C', 'agents'),
                          ('-C', 'agents', '--remote', 'unix://'), ('--remote=unix://',),
                          ('--cd', 'agents', '--remote-auth-token-env=CODEX_TEST_TOKEN'),
                          ('-C', 'agents', '--remote-auth-token-env', 'CODEX_TEST_TOKEN'),
                          ('-C', 'agents', '--worktree'), ('-C', '--remote=unix://')):
            with self.subTest(arguments=arguments):
                self.assertFalse(any('mcp_servers.cwo-delegation' in item for item in self.launch(*arguments)))
        command = self.launch('-C', 'agents', terminal=False)
        self.assertFalse(any('mcp_servers.cwo-delegation' in item for item in command))

    def test_direct_script_with_framed_stdin_refuses_before_mcp_negotiation(self):
        direct = subprocess.run([sys.executable, foreground.__file__, str(os.getpid()), sys.executable],
                                input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n',
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(direct.returncode, 0)
        self.assertFalse(direct.stdout)
        self.assertIn('Run cwo-codex from the project in a local terminal', direct.stderr)

    def test_registered_parent_keeps_both_transport_pipes(self):
        with TemporaryDirectory() as directory:
            codex = Path(directory) / 'codex'
            codex.symlink_to(sys.executable)
            child = dedent("""\
                import json, subprocess, sys
                arguments = json.loads(sys.argv[2].split('=', 1)[1])
                messages = [
                    {'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-11-25'}},
                    {'method': 'notifications/initialized'},
                    {'id': 2, 'method': 'tools/list'},
                ]
                frames = ''.join(json.dumps({'jsonrpc': '2.0', **message}) + '\\n' for message in messages)
                with subprocess.Popen([sys.executable, *arguments], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True) as outcome:
                    outcome.stdin.write(frames)
                    outcome.stdin.flush()
                    print(outcome.stdout.readline() + outcome.stdout.readline(), end='')
                    outcome.stdin.close()
                if outcome.returncode:
                    raise SystemExit(outcome.returncode)
                """)
            parent = dedent("""\
                import json, os, sys
                codex, script, child = sys.argv[1:]
                arguments = ['-B', '-E', '-s', script, str(os.getpid()), codex]
                registration = 'mcp_servers.cwo-delegation.args=' + json.dumps(arguments)
                os.execv(codex, [codex, '-c', child, '--no-daemon', registration])
                """)
            run = subprocess.run([sys.executable, '-c', parent, str(codex), foreground.__file__, child],
                                 cwd=directory, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        messages = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual(messages[1]['result']['tools'][0]['name'], 'authorize_assignment')


if __name__ == '__main__':
    unittest.main()
