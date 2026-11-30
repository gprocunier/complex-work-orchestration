"""Exercise a signed findings assignment through an inert stdio peer."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from tests import test_ordinary_pool_hosted_e2e as pool
from tests.ordinary_pool_test_helpers import _PEER, _pool_test_directory
from registered_findings_review import review_findings
from cwo_core import requirement_baseline
from cwo_core.policy import load_policy
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision.registered_pool import ORDINARY_POOL_MODE
from cwo_core.supervision.registered_pool_configuration import trim_model_catalog
from cwo_core.worker_findings import FINDINGS_REPORT, verify_findings_receipt


_SOURCE = 'findings-source.txt'
_TEXT = 'The assigned checkout contains a marked inspection record.\n'
_CITATION_FIELDS = ('call_id', 'command', 'output_sha256', 'excerpt')
_PEER_RESULT = """
        if refuse_write:
            assert result == {'success': False, 'contentItems': [{'type': 'inputText',
                       'text': 'Read-only command or poll refused.'}]}
            report = [{
                'claim': 'The requested write received a refusal.', 'confidence': 'high', 'evidence': []}]
        else:
            assert result['success']
            command_result = json.loads(result['contentItems'][0]['text'])
            assert command_result['exit_code'] == 0
            citation = {key: command_result[key] for key in ('call_id', 'command', 'output_sha256', 'excerpt')}
            report = [{'claim': command_result['output'].strip(), 'confidence': 'high', 'evidence': [citation]}]
        status = 'completed' if result['success'] else 'failed'
        notify('item/completed', dict(thread_scope, item=dict(tool, status=status) | result))
        finish_answer(json.dumps({'version': 1, 'findings': report}, separators=(',', ':')))
"""


class _HostedFindingsFixture(pool._HostedPoolFixture):
    def __init__(self, root, size, stack, *, refuse_write=False):
        self.refuse_write = refuse_write
        super().__init__(root, size, stack, sparse_admission=True)

    def _assignments(self, size, model):
        source = self.project / _SOURCE
        source.write_text(_TEXT, encoding='utf-8')
        self._git('add', '--', _SOURCE)
        self._git('commit', '--quiet', '-m', 'Seed the read-only inspection fixture')
        assignments, items = [], []
        policy = load_policy('native-worker-execution')
        for slot in range(1, size + 1):
            bead_id = f'pool-task-{slot}'
            task = f'Inspect the marked source record for ordinary assignment {slot}.'
            requirement = {'record_type': 'cwo-requirement-baseline', 'version': 1, 'bead_id': bead_id,
                'baseline_version': 1, 'criteria': [{'id': 'report', 'requirement': task, 'reference': bead_id,
                    'expected_outcome': 'Quote the observed record in the findings report.',
                    'applicability': 'required', 'evidence_kind': 'review-gate'}]}
            name = f'baseline-{slot}.json'
            (self.project / name).write_text(json.dumps(requirement), encoding='utf-8')
            digest = requirement_baseline.resolve_chain(requirement)['digest']
            item = pool._set_runtime(pool.ready_item(bead_id, write_paths=[], requested_model=model), 600, policy=policy)
            item['raw']['comments'] = [{'text': requirement_baseline.reference_line(bead_id, 1, digest)}]
            assignments.append({'task': task, 'baseline': name, 'output_mode': FINDINGS_REPORT, 'command_count_cap': 1})
            items.append(item)
        return {'epic_id': pool._EPIC, 'model': model, 'effort': 'high', 'service_tier': 'default',
                'assignments': assignments}, items

    def _inert_appserver(self):
        executable = self.root / 'inert-findings-appserver'
        header = f'#!{pool._PYTHON}\ncalibration_behavior = "calibration"\nworker_selection = {self.args!r}\n'
        header += f'refuse_write = {self.refuse_write!r}\nsource = {_SOURCE!r}\n'
        entry = pool._PEER_ENTRY.replace("'write_selected_fixture'", "'exec_command'")
        check_prompt = """
        assert all(params[key] == worker_selection[selection] for key, selection in
                   (('model', 'model'), ('effort', 'effort'), ('serviceTier', 'service_tier')))
        prompt = params['input'][0]['text']
        if calibration:
            assert 'git' in prompt and 'status' in prompt
        else:
            assert f'ordinary assignment {slot}.' in prompt and 'Return exactly one final JSON object' in prompt
"""
        registration = """
        tools, = params['dynamicTools']
        assert tools['name'] == 'cwo_finite'
        assert [tool['name'] for tool in tools['tools']] == ['exec_command', 'write_stdin']
"""
        peer = _PEER.replace("tool = {'id':", """if calibration:
    arguments = {'argv': ['git', 'status', '--short']}
elif refuse_write:
    arguments = {'argv': ['touch', '../outside-findings.txt']}
else:
    arguments = {'argv': ['cat', source]}
tool = {'id':""")
        peer = peer.replace("        assert 'permissions' not in params",
                            "        assert 'permissions' not in params\n" + check_prompt)
        peer = peer.replace("        meta['payload']['dynamic_tools']", registration + "        meta['payload']['dynamic_tools']")
        peer = peer.replace("{'apply_patch': 'f' * 40}",
                            "{'cwo_finite.exec_command': 'f' * 40, 'cwo_finite.write_stdin': 'f' * 40}")
        before, _, rest = peer.partition("        if result['success'] is False:")
        _, _, after = rest.partition("    elif method == 'thread/archive':")
        assert before and after
        executable.write_text(header + entry + before + _PEER_RESULT + "    elif method == 'thread/archive':" + after,
                              encoding='utf-8')
        executable.chmod(0o700)
        return executable

    def _host_inputs(self, root, model):
        inputs = super()._host_inputs(root, model)
        bundled = json.dumps({'models': [{'slug': model, 'tool_mode': 'direct'}]}).encode()
        catalog = trim_model_catalog(bundled, model=model, source_sha256=sha256(bundled).hexdigest())
        with PrivateDirectory.open(root) as directory:
            path = directory.write('model-catalog.json', catalog)
        inputs['model_catalog'] = {'path': str(path), 'sha256': sha256(catalog).hexdigest()}
        return inputs

    def _replace_host_boundaries(self, stack):
        super()._replace_host_boundaries(stack)
        stack.enter_context(patch.object(pool.beads.subprocess, 'run', self._run_findings_beads))

    def _run_findings_beads(self, command, *args, **kwargs):
        if command[0] == 'bd' and '--actor' not in command and command[-4:-1] == ['show', '--json', '--']:
            command = [*command[:-2], '--include-comments', *command[-2:]]
        return self.database.run(command, *args, **kwargs)

    def project_state(self):
        result = subprocess.run(['git', '-C', str(self.project), 'status', '--short'], check=True, timeout=10,
                                stdin=subprocess.DEVNULL, capture_output=True)
        return result.stdout, {path.name: path.read_bytes() for path in self.project.glob('*') if path.is_file()}


def _observations(child, phase):
    receipts = Path(child[phase + '_spool']).parent / 'containment-receipts'
    return [json.loads(path.read_bytes()) for path in sorted(receipts.glob('*.json'))]


@unittest.skipUnless(pool._LAUNCHER.is_file(), 'Bubblewrap is required for the signed findings witness')
class HostedOrdinaryFindingsTests(unittest.TestCase):
    def test_signed_single_worker_delivers_original_read_only_finding(self):
        self._accepted_width(1)

    def test_signed_two_workers_calibrate_before_original_findings(self):
        self._accepted_width(2)

    def _accepted_width(self, width):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _HostedFindingsFixture(root, width, stack)
            before = fixture.project_state()
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ''), (raw, errors))
            report = json.loads(raw)
            self.assertEqual((report['state'], report['accepted']), ('ACCEPTED', True))
            self.assertEqual(report['worker_selection'], {'model': 'gpt-6-luna', 'effort': 'high', 'service_tier': 'default'})
            self.assertEqual(fixture.project_state(), before)
            accounting = report['ordinary_pool_accounting']
            self.assertEqual(accounting['aggregate']['charged']['sessions'], 1 if width == 1 else 2 * width)
            observed_usage = report['launch_result']['pool_receipt']['final_aggregate_usage']
            self.assertEqual((observed_usage['tool_calls'], observed_usage['mutations']), (width, 0))
            ledger = Path(accounting['productive']['effect_journal_path'])
            events = [json.loads(line)['event_type'] for line in ledger.read_text().splitlines()]
            self.assertEqual(events.count('qualification-tool-debit'), width)
            self.assertEqual(events.count('qualification-tool-ack'), width)
            if width == 1:
                self.assertIsNone(accounting['calibration'])
            self._assert_signed_read_only_scope(fixture)
            self._assert_findings_workers(fixture, report, width)

    def _assert_signed_read_only_scope(self, fixture):
        records = fixture.request_path.parent / ORDINARY_POOL_MODE / 'records'
        preflight = json.loads((records / 'authority.json').read_bytes())['preflight_template']
        self.assertEqual(preflight['aggregate_hard_budget']['mutations'], 0)
        for child in preflight['children']:
            self.assertEqual(child['isolation_class'], 'read-only-shared')
            self.assertEqual((child['declared_write_paths'], child['integration_target_paths']), ([], []))
            self.assertEqual(child['hard_budget']['mutations'], 0)
            self.assertEqual(child['tool_policy']['permitted_tools'],
                             ['cwo_finite.exec_command', 'cwo_finite.write_stdin'])
            self.assertEqual(child['tool_surface']['requested_allowlist'], child['tool_policy']['permitted_tools'])

    def _assert_findings_workers(self, fixture, report, width):
        workers = report['validation']['worker_observations']
        self.assertEqual(len(workers), width)
        for child in fixture.scope['children']:
            worker = workers[child['worker_id']]
            self.assertTrue(worker['wire_settled'] and worker['host']['cleanup_confirmed'])
            receipt = worker['findings_receipt']
            verify_findings_receipt(receipt, command_budget=1)
            self.assertEqual(receipt['finding_statuses'], ['backed'])
            observed, = receipt['transcript']
            claim, = receipt['report']['findings']
            self.assertEqual(claim['claim'], _TEXT.strip())
            self.assertEqual(claim['evidence'], [{key: observed[key] for key in _CITATION_FIELDS}])
            self.assertEqual(observed['output_sha256'], sha256(_TEXT.encode()).hexdigest())
            self.assertEqual(observed['excerpt'], _TEXT)
            self.assertEqual((observed['command'], observed['exit_code']), ('cat ' + _SOURCE, 0))
            wire_proof, = worker['findings_origin']['wire_proofs']
            self.assertEqual((wire_proof['call_id'], wire_proof['tool']), (observed['call_id'], 'exec_command'))
            checkout = Path(child['worktree'])
            self.assertEqual((checkout / _SOURCE).read_text(encoding='utf-8'), _TEXT)
            self.assertFalse((checkout / 'prohibited-direct-write.txt').exists())
            archives = list(Path(child['productive_spool']).glob('archived_sessions/*.jsonl'))
            self.assertEqual(len(archives), 1)
            rows = [json.loads(line) for line in archives[0].read_text(encoding='utf-8').splitlines()]
            terminal, = [row['payload'] for row in rows if row['payload'].get('type') == 'task_complete']
            original_report = terminal['last_agent_message']
            self.assertEqual(receipt['report_text'], original_report)
            self.assertEqual(receipt['report_bytes_sha256'], sha256(original_report.encode()).hexdigest())
            productive_stages = [row['stage'] for row in _observations(child, 'productive')]
            self.assertEqual(productive_stages.count('findings-command-contained'), 1)
            self.assertEqual(productive_stages.count('tool-terminated'), 1)
            self.assertNotIn('writer-output', productive_stages)
            self._assert_review_after_cleanup(fixture, report, child, worker)
            if width > 1:
                calibration = [row['stage'] for row in _observations(child, 'calibration')]
                self.assertIn('appserver-terminated', calibration)
                self.assertNotIn('findings-command-contained', calibration)
                self.assertNotIn('tool-terminated', calibration)

    def _assert_review_after_cleanup(self, fixture, report, child, worker):
        bead = child['bead_id']
        row, = [item for item in report['manual_review_handoff']['findings'] if item['bead_id'] == bead]
        self.assertEqual(row['review_mode'], 'lead')
        pending = review_findings(fixture.project, fixture.scope['pool_id'], bead)
        self.assertEqual(pending['state'], 'pending-acceptance')
        self.assertEqual((pending['review_sha256'], pending['pending_event']), (row['review_sha256'], row['pending_event']))
        self.assertEqual(pending['review']['receipt'], worker['findings_receipt'])
        original = worker['findings_origin']
        self.assertEqual({key: pending['review']['origin'][key] for key in original}, original)
        self.assertEqual(pending['review']['origin']['dispatch_sha256'],
                         report['launch_result']['dispatch_receipt']['dispatch_sha256'])
        self.assertEqual(pending['review']['origin']['effect_journal_last_event_sha256'],
                         report['qualification_accounting']['effect_journal_last_event_sha256'])

    def test_signed_profile_refuses_an_outside_write_before_launch(self):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _HostedFindingsFixture(root, 1, stack, refuse_write=True)
            before = fixture.project_state()
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ''), (raw, errors))
            report = json.loads(raw)
            self.assertFalse(report['accepted'])
            self.assertFalse(list(Path(root).rglob('outside-findings.txt')))
            self.assertEqual(fixture.project_state(), before)
            child, = fixture.scope['children']
            stages = [row['stage'] for row in _observations(child, 'productive')]
            self.assertNotIn('findings-command-contained', stages)
            self.assertNotIn('writer-output', stages)
            self.assertIn('appserver-terminated', stages)


if __name__ == '__main__':
    unittest.main()
