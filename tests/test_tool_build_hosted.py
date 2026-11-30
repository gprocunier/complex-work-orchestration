"""Witness an original fresh tool build and ordinary independent acceptance."""
from argparse import Namespace
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from types import MethodType, SimpleNamespace
import unittest
from unittest.mock import patch

from tests.test_ordinary_pool_hosted_e2e import _HostedPoolFixture, _LAUNCHER, _pool_test_directory
from tests import test_ordinary_findings_hosted_e2e as findings_fixture
from tests.test_ordinary_pool_hosted_e2e import _EPIC

import registered_contained_pool_preparation as preparation
import registered_host_tool
from cwo_core import accepted_tool_library as library, candidate_identity, manual_delivery, requirement_baseline
from cwo_core.supervision.registered_pool_containment import PoolWorkerContainment
from registered_pool_configuration import trim_model_catalog


_SOURCE = ("import sys\n# café\nvalues = [2]\nready = True\nselected = None\nrelease_pin = False\n"
           "if ready and selected is None and not release_pin:\n    selected = values[0]\n"
           "print(2 if '--sample' in sys.argv else 3)\n")
_TOOL = {'purpose': 'count rows', 'path': 'ordinary-1.py', 'self_check': {'argv': ['--sample'], 'stdout': '2\n'},
         'argv': [], 'result': 'host', 'command_count_cap': 2}


class _ToolBuildFixture(_HostedPoolFixture):
    def __init__(self, root, stack, *, result='host', source=_SOURCE):
        self.tool = {**_TOOL, 'result': result}
        self.source = source
        super().__init__(root, 1, stack, model='gpt-6.1-terra')

    def _assignments(self, _size, model):
        args, items = super()._assignments(2, model)
        build, run = args['assignments']
        build.pop('output_text')
        build.update(output_path=self.tool['path'], output_mode='whole-file', tool_handoff=self.tool,
                     tool_run={'task': run['task'].replace('assignment 2.', 'assignment 1.'), 'baseline': run['baseline']})
        args['assignments'] = [build]
        for item in items:
            item['raw']['metadata'] = {}
            item['raw']['parent'] = _EPIC
        items[1]['raw']['dependencies'] = [{'id': items[0]['id'], 'status': 'open', 'dependency_type': 'blocks'}]
        return args, items

    def _inert_appserver(self):
        path = super()._inert_appserver()
        program = path.read_text()
        anchor = '        else:\n            assert not boundary\n'
        assert program.count(anchor) == 1
        writer = program.replace(anchor, f'{anchor}            arguments["content"] = {self.source!r}\n')
        with patch.object(findings_fixture, '_TOOL_PATH', self.tool['path']):
            reader = findings_fixture._HostedFindingsFixture._inert_appserver(SimpleNamespace(root=self.root,
                args={'model': 'gpt-6-luna', 'effort': 'high', 'service_tier': 'default'},
                refuse_write=False, scripted=True, bad_check=False))
        shebang = writer.splitlines()[0]
        path.write_text(f"{shebang}\nimport os, pathlib, tomllib\n"
                        "config = tomllib.loads((pathlib.Path(os.environ['CODEX_HOME']) / 'config.toml').read_text())\n"
                        f"exec({reader.read_text()!r} if config['model'] == 'gpt-6-luna' else {writer!r})\n")
        return path

    def _replace_host_boundaries(self, stack):
        super()._replace_host_boundaries(stack)
        stack.enter_context(patch.object(findings_fixture.pool.beads.subprocess, 'run',
            MethodType(findings_fixture._HostedFindingsFixture._run_findings_beads, self)))
        stack.enter_context(patch.object(preparation, '_bundled_catalog', self._catalog))

    def _catalog(self, host, model):
        assert host['executable'] == str(self.executable)
        raw = json.dumps({'models': [{'slug': model, 'tool_mode': 'direct'}]}).encode()
        return trim_model_catalog(raw, model=model, source_sha256=sha256(raw).hexdigest())


@unittest.skipUnless(_LAUNCHER.is_file(), 'Bubblewrap is required for the signed fresh tool witness')
class HostedToolBuildTests(unittest.TestCase):
    def test_fresh_approval_refuses_a_conflicting_target_before_write(self):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _ToolBuildFixture(root, stack)
            target = Path(fixture.scope['children'][0]['worktree']) / _TOOL['path']
            target.write_text('existing competing contents\n')
            status, raw, errors = fixture.submit()
            self.assertEqual(status, 2, raw)
            self.assertIn('already present', errors)
            self.assertEqual(target.read_text(), 'existing competing contents\n')
            self.assertIsNone(library.lookup_tool(fixture.project, _TOOL['purpose']))

    def test_fresh_writer_still_refuses_a_credential_assignment(self):
        marked = 'unsent-literal-one'
        source = _SOURCE + f'password = {marked!r}\n'
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _ToolBuildFixture(root, stack, source=source)
            child, = fixture.scope['children']
            path = Path(child['worktree']) / _TOOL['path']
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ''), raw)
            self.assertNotIn(marked, raw)
            report = json.loads(raw)
            self.assertEqual((report['state'], report['accepted']), ('CONTAINED', False))
            host = report['validation']['worker_observations'][child['worker_id']]['host']
            self.assertTrue(host['cleanup_confirmed'])
            observations = {row['stage']: row['observation'] for row in host['observations']}
            self.assertNotIn('tool-contained', observations)
            self.assertNotIn('writer-output', observations)
            refusal = observations['transport-failed'].copy()
            self.assertTrue(refusal.pop('observed_at'))
            self.assertEqual(refusal, {
                'source': 'writer-callback', 'error_type': 'PoolPatchRefused', 'reason': 'output-screening',
            })
            self.assertFalse(path.exists())
            self.assertIsNone(library.lookup_tool(fixture.project, _TOOL['purpose']))

    def test_fresh_writer_and_independent_acceptance_pin_the_exact_tool(self):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _ToolBuildFixture(root, stack)
            child = fixture.scope['children'][0]
            path = Path(child['worktree']) / _TOOL['path']
            self.assertFalse(path.exists())
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ''), raw)
            self.assertEqual(path.read_text(), _SOURCE)
            self.assertFalse((fixture.project / path.name).exists())
            self.assertIsNone(library.lookup_tool(fixture.project, _TOOL['purpose']))
            bound, digest = self._accept(fixture, child, path)
            self.assertEqual(bound['script_sha256'], digest)
            database = fixture.scope['database']['sha256']
            self.assertEqual(library.load(fixture.project, database, bound), _SOURCE.encode())
            with patch.object(manual_delivery, 'require_closed_prerequisites'):
                result = registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            self.assertEqual([row['output'] for row in result['observations']], ['2\n', '3\n'])
            with patch.object(registered_host_tool, 'run_host_tool', side_effect=AssertionError('replayed host command')):
                self.assertEqual(registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id']), result)
            other = fixture.root / 'other-project'
            other.mkdir()
            with self.assertRaisesRegex(ValueError, 'No accepted tool'):
                library.load(other, database, bound)
            record = fixture.store.state_root / 'accepted-tools' / (bound['tool_record_sha256'] + '.json')
            original = record.read_bytes()
            record.write_bytes(original.replace(b'print(2', b'print(4'))
            with self.assertRaisesRegex(ValueError, 'original tool record changed'):
                library.load(fixture.project, database, bound)
            record.write_bytes(original)
            (fixture.project / path.name).write_text('print(4)\n')
            with self.assertRaisesRegex(ValueError, 'changed after acceptance'):
                library.load(fixture.project, fixture.scope['database']['sha256'], bound)
            with patch.object(manual_delivery, 'reviewer_session', return_value=('uid:1000', ('reviewer',))):
                library.retire(fixture.project, _TOOL['purpose'])
            self.assertIsNone(library.lookup_tool(fixture.project, _TOOL['purpose']))

    def test_original_pair_builds_then_derives_exact_luna_run(self):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _ToolBuildFixture(root, stack, result='findings')
            child = fixture.scope['children'][0]
            self.assertEqual(child['tool_run']['selection'], ['gpt-6-luna', 'high', 'default'])
            run = fixture.database.commands.issues[child['tool_run']['bead_id']]
            for change in ({'parent': 'other-epic'}, {'dependencies': []}):
                with patch.dict(run, change), self.assertRaisesRegex(ValueError, 'must belong to its original epic'):
                    with preparation.prepare_pool(fixture.project, fixture.args):
                        self.fail('accepted an invalid build dependency')
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ''), raw)
            self._accept(fixture, child, Path(child['worktree']) / fixture.tool['path'])
            self._refuse_drift(fixture, child)
            result = registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            self.assertTrue(result['accepted'], result.get('manual_review_handoff'))
            self.assertEqual(result['worker_selection']['effort'], 'high')
            handoff = result['manual_review_handoff']['findings'][0]
            self.assertEqual(handoff['bead_id'], child['tool_run']['bead_id'])
            original = fixture.approval.read_bytes()
            retained = json.loads((fixture.approval.parent / 'tool-run-intent.json').read_bytes())['pool_id']
            derived = registered_host_tool.pool.open_approved_pool(fixture.project, retained)._approved
            try:
                fixture.approval.write_bytes(original + b'\n')
                with self.assertRaisesRegex(ValueError, 'original paired approval changed'):
                    derived.require_current()
            finally:
                fixture.approval.write_bytes(original)

    def _refuse_drift(self, fixture, child):
        run = fixture.database.commands.issues[child['tool_run']['bead_id']]
        changes = {'parent': 'other-epic', 'dependencies': [], 'acceptance_criteria': 'changed',
                   'metadata': {'cwo_ready_set_admission': {'declared_write_paths': ['changed.txt']}}, 'status': 'in_progress'}
        with patch.object(preparation, '_bundled_catalog', side_effect=AssertionError('a probe ran before checking authority')):
            for key, value in changes.items():
                with self.subTest(key=key), patch.dict(run, {key: value}), self.assertRaisesRegex(ValueError, 'paired run Bead'):
                    registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            original = fixture.executable.read_bytes()
            try:
                fixture.executable.write_bytes(original + b'\n# changed original executable\n')
                with self.assertRaisesRegex(ValueError, 'paired run runtime changed'):
                    registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            finally:
                fixture.executable.write_bytes(original)
            clone = preparation._clone

            def altered_checkout(source, target):
                clone(source, target)
                subprocess.run(['git', '-C', str(target), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                                'commit', '--quiet', '--allow-empty', '-m', 'Change the commit with the same tree'], check=True)

            with patch.object(preparation, '_clone', altered_checkout), self.assertRaisesRegex(ValueError, 'checkout commit or tree changed'):
                registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])

    def test_pair_refuses_a_run_bead_change_after_claim_and_before_tool_release(self):
        with _pool_test_directory() as root, ExitStack() as stack:
            fixture = _ToolBuildFixture(root, stack, result='findings')
            child = fixture.scope['children'][0]
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ''), raw)
            self._accept(fixture, child, Path(child['worktree']) / fixture.tool['path'])
            issue = fixture.database.commands.issues[child['tool_run']['bead_id']]
            run = PoolWorkerContainment.run_findings_command
            refusals = []

            def changed(worker, pending):
                with patch.dict(issue, acceptance_criteria='changed after claim'):
                    try:
                        return run(worker, pending)
                    except ValueError as failure:
                        refusals.append((str(failure), str(failure.__cause__)))
                        raise

            with patch.object(PoolWorkerContainment, 'run_findings_command', changed):
                result = registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            self.assertFalse(result['accepted'])
            self.assertEqual(refusals, [('The approved tool gate was refused.',
                                         'The original paired run Bead changed before command release.')])
            worker = result['validation']['worker_observations']['worker-1']
            self.assertNotIn('tool_run_receipt', worker)

    def _accept(self, fixture, child, path):
        project = fixture.project
        (project / path.name).write_bytes(path.read_bytes())
        baseline_path = project / 'baseline-1.json'
        chain = requirement_baseline.resolve_chain(json.loads(baseline_path.read_text()))
        head = subprocess.check_output(['git', '-C', str(project), 'rev-parse', 'HEAD'], text=True).strip()
        candidate = candidate_identity.capture_candidate(project, chain=chain, base_commit=head, scope_paths=[path.name],
                                                         excluded_paths=['.beads', 'baseline-1.json', 'baseline-2.json'])
        candidate_path = fixture.root / 'tool-candidate.json'
        candidate_path.write_text(json.dumps(candidate))
        candidate_sha = candidate_identity.candidate_digest(candidate)
        issue = fixture.database.commands.issues[child['bead_id']]
        issue['comments'].append({'text': candidate_identity.candidate_reference_line(child['bead_id'], candidate_sha)})

        def read_beads(args):
            if args[0] == 'show':
                return json.dumps([issue])
            if args[0] == 'dep':
                return '[]'
            if args[0] == 'comment':
                issue['comments'].append({'text': args[-1]})
            elif args[0] == 'close':
                issue.update(status='closed', close_reason=args[args.index('--reason') + 1])
                fixture.database.commands.issues[child['tool_run']['bead_id']]['dependencies'][0]['status'] = 'closed'
            else:
                self.fail(f'unexpected Beads operation {args}')
            return ''

        database = fixture.scope['database']['sha256']
        args = Namespace(bead=child['bead_id'], repo=str(project), baseline=str(baseline_path),
                         candidate=str(candidate_path), amendment=[], reviewed_candidate=candidate_sha, note='Confirmed sample output.')
        with (patch.object(manual_delivery, 'project_beads', return_value=(database, read_beads)),
              patch.object(manual_delivery, 'delivery_session', return_value='delivery'),
              patch.object(manual_delivery, 'reviewer_session', return_value=('uid:1000', ('reviewer',)))):
            manual_delivery.post_delivery(manual_delivery.Delivery.from_args(args), 'Ready for review.')
            result = manual_delivery.accept_delivery(args)
        self.assertTrue(result['closed'])
        self.assertEqual(fixture.store.audit_events()[-1]['event_type'], library.ACCEPTED)
        return library.pin(project, database, fixture.tool), sha256(_SOURCE.encode()).hexdigest()
