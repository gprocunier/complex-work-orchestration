"""Exercise evaluator acceptance of a signed tool build and its paired run."""
from contextlib import ExitStack
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tests import test_tool_build_hosted as hosted

import registered_host_tool
from cwo_core import accepted_tool_library, evaluator_delivery, manual_delivery
from cwo_core.private_artifact import PrivateDirectory


@unittest.skipUnless(hosted._LAUNCHER.is_file(), 'Bubblewrap is required for the signed tool build fixture')
class EvaluatorToolDeliveryTests(unittest.TestCase):
    def accept_with_evaluator(self, fixture, args):
        database = fixture.scope['database']['sha256']
        project = fixture.project.resolve()
        delivery = manual_delivery.Delivery.from_args(args)
        policy = {'schema_version': 1, 'projects': [{
            'project': str(project), 'database_sha256': database, 'delivering_family': 'openai',
            'evaluators': [{'model': 'claude-opus-5-5', 'family': 'anthropic'}],
        }]}
        decision = {
            'bead_id': delivery.bead_id, 'project': str(project), 'database_sha256': database,
            'delivery_event': next(event['event_hash'] for event in reversed(fixture.store.audit_events())
                                   if event['event_type'] == manual_delivery.RECORDED),
            'candidate_sha256': args.reviewed_candidate,
            'baseline_sha256': delivery.chain['digest'], 'decision': 'accept',
            'review_note': 'Confirmed the original screened tool and its sample.',
            'reviewer_model': 'claude-opus-5-5', 'reviewer_family': 'anthropic',
            'reviewed_at': '2026-12-01T15:01:00+00:00',
        }
        state = fixture.store.state_root
        with (
            PrivateDirectory.open(state) as directory,
            PrivateDirectory.open(state / 'evaluation-decisions', create=True) as decisions,
        ):
            directory.write('evaluation-acceptance.json', json.dumps(policy).encode())
            args.evaluator_decision = str(decisions.write('tool-review.json', json.dumps(decision).encode()))
        return manual_delivery.accept_evaluator_delivery(args)

    def test_evaluator_closed_tool_is_pinned_and_available_to_the_paired_run(self):
        with hosted._pool_test_directory() as root, ExitStack() as stack:
            fixture = hosted._ToolBuildFixture(root, stack)
            child, = fixture.scope['children']
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ''), raw)
            path = Path(child['worktree']) / fixture.tool['path']
            with (
                patch.object(evaluator_delivery, 'observe_delivery_family', return_value='openai'),
                patch.object(manual_delivery, 'accept_delivery',
                             side_effect=lambda args: self.accept_with_evaluator(fixture, args)),
            ):
                bound, digest = hosted.HostedToolBuildTests._accept(self, fixture, child, path)
            self.assertEqual(bound['script_sha256'], digest)
            closure, registration = fixture.store.audit_events()[-2:]
            self.assertEqual(closure['event_type'], 'evaluator_delivery_closed')
            self.assertEqual(registration['event_type'], accepted_tool_library.ACCEPTED)
            self.assertEqual(registration['observation_sha256'], closure['event_hash'])
            self.assertEqual(registration['evaluator_acceptance_event'], closure['evaluator_acceptance_event'])
            database = fixture.scope['database']['sha256']
            self.assertEqual(accepted_tool_library.load(fixture.project, database, bound), path.read_bytes())
            with patch.object(manual_delivery, 'require_closed_prerequisites'):
                result = registered_host_tool.execute_pair(fixture.project, fixture.scope['pool_id'])
            self.assertEqual([row['output'] for row in result['observations']], ['2\n', '3\n'])
