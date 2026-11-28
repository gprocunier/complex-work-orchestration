"""The original Beads subprocess boundary; all effects are EXAMPLE."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import test_qualified_closure as fixtures
from tests import test_mixed_delivery_closure as mixed_cases
from tests import test_artifact_acceptance_preparation as artifact_cases
from tests import test_retirement_delivery_closure as retirement_cases
from tests.real_beads_fixture import initialize_real_beads, run_fixture_subprocess
from tests.host_acceptance_fixtures import provision_acceptance
from cwo_core import host_records
from tests.real_beads_fixture import configure_git_fixture
import fcntl

closure, original, qualified = fixtures.closure, fixtures.original, fixtures.qualified


@contextlib.contextmanager
def conflicting_example_database(parent, bead_id, env):
    """The real consumer must ignore both ambient database selectors."""
    root = parent / 'EXAMPLE-conflicting-workspace'
    root.mkdir(mode=0o700)
    foreign_env = {**env, 'BEADS_DIR': str(root / '.beads')}
    run_fixture_subprocess(['git', 'init', '-q'], cwd=root, env=foreign_env, check=True, capture_output=True)
    configure_git_fixture(root, env=foreign_env)
    initialize_real_beads(['bd', 'init', '--non-interactive', '--skip-agents', '--skip-hooks', '-p', 'EXAMPLE'],
        cwd=root, env=foreign_env, check=True, capture_output=True)
    def foreign(*args):
        return run_fixture_subprocess(['bd', '--db', str(root / '.beads'), *args],
            cwd=root, env=foreign_env, check=True, capture_output=True, text=True).stdout
    foreign('create', 'EXAMPLE foreign task', '--id', bead_id, '--silent')
    before = foreign('show', '--json', '--include-comments', '--', bead_id)
    with patch.dict(os.environ, foreign_env, clear=True), contextlib.chdir(root):
        yield
    if foreign('show', '--json', '--include-comments', '--', bead_id) != before:
        raise AssertionError('EXAMPLE ambient database was changed by verified closure')


class ExampleProcess:
    """Only fake the bd process and executable lookup; validators run normally."""

    def __init__(self, bead, database):
        self.bead = copy.deepcopy(bead)
        self.database = str(database)
        self.calls = []
        self.effects = []
        self.returncode = 0
        self.before = lambda command: None
        self.after = lambda command: None
        self.show_projection = lambda: [self.bead]
        self.blockers = []
        self.children = []
        self.run = subprocess.run
        self.which = shutil.which

    def lookup(self, name, *args, **kwargs):
        return "/EXAMPLE/bd" if name == "bd" else self.which(name, *args, **kwargs)

    def __call__(self, command, *args, **kwargs):
        if command[0] != "bd":
            return self.run(command, *args, **kwargs)
        if command[1:5] != ["--db", self.database, "--actor", "EXAMPLE-supervisor"]:
            raise AssertionError("EXAMPLE explicit supervisor database/actor lost")
        action = command[5:]
        self.calls.append(tuple(action))
        self.before(action)
        if action == ["show", "--json", "--include-comments", "--", self.bead["id"]]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.show_projection()), "")
        for kind, direction, rows in (('blocks', 'down', self.blockers), ('parent-child', 'up', self.children)):
            if action == ['dep', 'list', '--json', '--type', kind, '--direction', direction, '--', self.bead['id']]:
                return subprocess.CompletedProcess(command, 0, json.dumps(rows), '')
        if len(action) == 4 and action[:3] == ["comment", "--", self.bead["id"]]:
            self.effects.append(tuple(action))
            self.bead["comments"].append({"text": action[3], "author": "EXAMPLE-supervisor",
                                          "id": 3, "issue_id": self.bead["id"], "created_at": "EXAMPLE-time"})
            self.bead["updated_at"] = "EXAMPLE-after-comment"
            self.bead["comment_count"] += 1
            self.bead["revision"] = "EXAMPLE-after-comment-revision"
        elif action == ["close", "--reason", "Bound delivery accepted", "--", self.bead["id"]]:
            self.effects.append(tuple(action))
            self.bead.update(status="closed", updated_at="EXAMPLE-after-close", closed_at="EXAMPLE-time",
                             close_reason="Bound delivery accepted", revision="EXAMPLE-after-close-revision")
        else:
            raise AssertionError("EXAMPLE unexpected Beads command")
        self.after(action)
        return subprocess.CompletedProcess(command, self.returncode, "", "EXAMPLE Beads error" if self.returncode else "")


class ProductionClosureTests(unittest.TestCase):
    def setUp(self):
        self.builders = fixtures.QualifiedClosureTests(methodName="runTest")
        self.addCleanup(self.builders.doCleanups)

    def original_observation(self, case, contract):
        arguments = {name: contract[name] for name in ('root', 'candidate', 'bead', 'commands', 'amendments')}
        arguments['initial'] = contract['initial']
        if hasattr(case, 'host'):
            return original.observe_native_mixed(**arguments, host=case.host, policy=case.policy,
                report=case.report, expected_target=case.expected_target)
        mixed = any(row['evidence_kind'] == 'artifact' and row['applicability'] == 'required'
                    for row in case.chain['baseline']['criteria'])
        return (original.observe_mixed if mixed else original.observe)(**arguments)

    @contextlib.contextmanager
    def provisioned(self, case, *, directory_database=False, **acceptance_options):
        with tempfile.TemporaryDirectory(prefix="EXAMPLE-production-supervisor-") as temporary:
            parent = Path(temporary)
            custody, storage = parent / "custody", parent / "database"
            custody.mkdir(mode=0o700)
            storage.mkdir(mode=0o700)
            db = storage / "EXAMPLE.db"
            if directory_database:
                db.mkdir(mode=0o700)
            else:
                db.touch(mode=0o600)
            self.builders.provision(case, custody)
            contract = json.loads((custody / "contract.json").read_bytes())
            contract["record_type"] = "cwo-production-closure-custody"
            del contract["scope"]
            contract["bead"]["updated_at"] = "EXAMPLE-before"
            contract["bead"]["comment_count"] = len(contract["bead"]["comments"])
            contract["bead"]["revision"] = "EXAMPLE-before-revision"
            self.builders.write(custody, "contract.json", original._freeze(contract))
            process = ExampleProcess(contract["bead"], db)
            case.review_observation = self.original_observation(case, contract)
            observed = case.review_observation.combined
            reviewed = original.observation_digest(case.review_observation) if observed['combined_observations_complete'] else None
            store = host_records.HostRecordStore.for_tests(
                parent / "host-state", worker_writable_roots=(Path(contract["root"]), custody))
            identity = store.setup_database_identity(db)
            process.store = store
            process.authority = provision_acceptance(
                store, bead_id=contract["bead"]["id"], database_identity=identity,
                delivery_context=qualified._delivery_context(contract), observation_sha256=reviewed,
                **acceptance_options)
            with host_records.using_test_store(store), \
                    patch.object(subprocess, "run", side_effect=process), \
                    patch.object(shutil, "which", side_effect=process.lookup):
                yield process, custody, db

    @contextlib.contextmanager
    def registered(self, case, *, directory_database=False):
        with self.provisioned(case, directory_database=directory_database) as (process, custody, db), \
                patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", True), \
                qualified.production_custody(str(custody), database=str(db), actor="EXAMPLE-supervisor",
                                             **process.authority) as host:
            yield host, process, custody

    def reviewed(self, case, host, custody, *, native=False):
        observed = qualified.observe(host, observation=case.review_observation)
        qualified.bind(host)
        return observed

    def test_accepted_failure_report_cannot_complete_failed_delivery(self):
        case = self.builders.compact(variant="failed")
        sample = (fixtures.ROOT / "examples/sample-contractor-return.md").read_text(encoding="utf-8")
        text = re.sub(r"(?m)^Validation result:.*$", "Validation result: failed", sample)
        with self.provisioned(case, return_text=text) as (process, custody, database), \
                qualified.production_custody(str(custody), database=str(database),
                    actor="EXAMPLE-supervisor", **process.authority) as host:
            with self.assertRaises(original.ClosureError):
                qualified.observe(host)
            with self.assertRaises(original.ClosureError):
                closure.execute_qualified_completed(host)
            report = host.report
            self.assertEqual(report["evidence_disposition"], "accept-findings")
            self.assertEqual(report["delivery_readiness"]["state"], "blocked")
            self.assertEqual(report["delivery_readiness"]["checks"][0]["status"], "failed")
            self.assertFalse(report["completed"])
            self.assertEqual(process.effects, [])

    def test_candidate_acceptance_without_final_observation_review_cannot_complete(self):
        case = self.builders.compact()
        with self.provisioned(case) as (process, custody, database):
            process.authority = provision_acceptance(process.store, bead_id=case.bead['id'],
                database_identity=process.store.require_database_identity(database),
                delivery_context=qualified._delivery_context(json.loads((custody / 'contract.json').read_bytes())))
            before = {path: path.read_bytes() for path in process.store.state_root.rglob('*') if path.is_file()}
            with patch.object(qualified, 'PRODUCTION_CLOSURE_AVAILABLE', True), \
                    qualified.production_custody(str(custody), database=str(database),
                        actor='EXAMPLE-supervisor', **process.authority) as host:
                qualified.observe(host, observation=case.review_observation)
                with self.assertRaisesRegex(original.ClosureError, 'final.*observation|observation.*review'):
                    qualified.bind(host)
                    closure.execute_qualified_completed(host)
            self.assertEqual(process.effects, [])
            self.assertEqual(before, {path: path.read_bytes() for path in process.store.state_root.rglob('*')
                                      if path.is_file()})

    def test_rerunning_passing_validators_cannot_replace_the_reviewed_receipts(self):
        case = mixed_cases.MixedDeliveryClosureTests('runTest')
        self.addCleanup(case.doCleanups)
        case.begin(source="import sys, time\nprint('EXAMPLE reliability checked bytes')\n"
                          "print('EXAMPLE observed ' + str(time.monotonic_ns()), file=sys.stderr)\n")
        with self.registered(case) as (host, process, custody):
            observed = qualified.observe(host)
            self.assertTrue(observed.combined['combined_observations_complete'])
            reported_digest = host.report["delivery_readiness"]["observation_sha256"]
            self.assertEqual(reported_digest, original.observation_digest(observed))
            self.assertNotEqual(reported_digest, original.observation_digest(case.review_observation))
            self.assertEqual(host.report["delivery_readiness"]["state"], "blocked")
            with self.assertRaisesRegex(original.ClosureError, 'exact complete observations'):
                qualified.bind(host)
            self.assertEqual(host.report["delivery_readiness"]["state"], "blocked")
            self.assertEqual(process.effects, [])

    def rename_case(self, *, incomplete=False, missing_named=False):
        case = artifact_cases.ArtifactPreparationTests('runTest')
        case.setUp()
        self.addCleanup(case.doCleanups)
        named = artifact_cases.criterion('EXAMPLE-named-requirement', {
            'op': 'regular-file-sha256', 'path': 'src/EXAMPLE-named.txt', 'sha256': artifact_cases.SHA})
        def deliver_named():
            if not missing_named:
                (case.repo / 'src/EXAMPLE-named.txt').write_bytes(artifact_cases.NEW)
        case.begin(artifact_cases.baseline(named), incomplete=incomplete, change=deliver_named)
        case.bead = {**case.projection, 'status': 'open'}
        case.commands = {}
        return case

    def test_incomplete_rename_and_missing_named_requirement_refuse_the_same_consumer(self):
        for fault in ('none', 'incomplete-rename', 'missing-named'):
            with self.subTest(fault=fault):
                case = self.rename_case(incomplete=fault == 'incomplete-rename', missing_named=fault == 'missing-named')
                with self.registered(case) as (host, process, custody):
                    if fault != 'none':
                        with self.assertRaises(original.ClosureError):
                            self.reviewed(case, host, custody)
                        with self.assertRaises(original.ClosureError):
                            closure.execute_qualified_completed(host)
                        self.assertEqual(process.effects, [])
                        continue
                    observed = self.reviewed(case, host, custody)
                    self.assertEqual(observed.combined['snapshot']['criterion_inventory'], case.initial['criteria'])
                    self.assertTrue(closure.execute_qualified_completed(host)['completed'])
                    self.assertEqual([row[0] for row in process.effects], ['comment', 'close'])

    def test_active_recreating_service_and_retired_outcome_reach_the_same_consumer(self):
        for service in ('active', 'disabled', 'removed'):
            with self.subTest(service=service):
                case = retirement_cases.RetirementDeliveryClosureTests('runTest')
                self.addCleanup(case.doCleanups)
                case.begin(service=service)
                case.amendments = []
                with self.registered(case) as (host, process, custody):
                    if service == 'active':
                        with self.assertRaises(original.ClosureError):
                            self.reviewed(case, host, custody)
                        self.assertEqual(process.effects, [])
                        continue
                    self.reviewed(case, host, custody)
                    self.assertTrue(closure.execute_qualified_completed(host)['completed'])
                    self.assertEqual([row[0] for row in process.effects], ['comment', 'close'])

    def test_adopted_native_observation_holds_prerequisites_through_both_effects(self):
        case = self.builders.native()
        checked = []
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody, native=True)
            basis = json.loads(original.final_review_basis(case.review_observation))
            self.assertEqual(json.loads(basis['native_validation']['report']), case.report)
            self.assertEqual(json.loads(basis['native_validation']['policy']), case.policy.report)
            self.assertEqual(basis['bead_projection'], case.review_observation.context['bead'])
            def inspect(command):
                for name in ('target', 'state'):
                    descriptor = os.open(getattr(case.host, name), os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        checked.append((name, command[0]))
                    finally:
                        os.close(descriptor)
            process.before = inspect
            self.assertTrue(closure.execute_qualified_completed(host)['completed'])
            for name in ('target', 'state'):
                self.assertTrue({(name, action) for action in ('show', 'comment', 'close')} <= set(checked))
        for name in ('target', 'state'):
            descriptor = os.open(getattr(case.host, name), os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(descriptor)

    def test_missing_or_same_adjudicator_refuses_registration_with_zero_calls_or_writes(self):
        from cwo_core import host_acceptance
        same = dict(provider='openai', model_family='gpt', model_id='gpt-6.1-sol',
            reasoning_effort='low', dispatch_id='EXAMPLE_OTHER_DISPATCH', session_id='EXAMPLE_OTHER_SESSION')
        for identity in (None, same):
            with self.subTest(identity=identity):
                case = self.builders.compact()
                # Recreate an older host acceptance, including its genuine audit receipt.
                bypass = patch.object(host_acceptance, '_adjudication_separation')
                bypass.start()
                self.addCleanup(bypass.stop)
                with self.provisioned(case, adjudication_identity=identity) as (process, custody, db), \
                        patch.object(qualified, 'PRODUCTION_CLOSURE_AVAILABLE', True):
                    bypass.stop()
                    before = process.store.audit_events()
                    with self.assertRaises(original.ClosureError):
                        with qualified.production_custody(str(custody), database=str(db),
                                actor='EXAMPLE-supervisor', **process.authority):
                            self.fail('invalid adjudicator registered')
                    self.assertEqual(process.calls, [])
                    self.assertEqual(process.effects, [])
                    self.assertEqual(process.store.audit_events(), before)

    def test_open_blocker_or_child_refuses_before_writes_then_same_bead_closes(self):
        for relation, kind in (('blockers', 'blocks'), ('children', 'parent-child')):
            for status in ('open', 'in_progress', 'blocked', 'deferred', 'hooked'):
                with self.subTest(relation=relation, status=status):
                    case = self.builders.compact()
                    with self.provisioned(case) as (process, custody, db), \
                            patch.object(qualified, 'PRODUCTION_CLOSURE_AVAILABLE', True):
                        rows = getattr(process, relation)
                        rows.append(dict(id='EXAMPLE-prerequisite', status=status, dependency_type=kind))
                        before = process.store.audit_events()
                        with self.assertRaisesRegex(original.ClosureError, 'nonclosed blocker or child'):
                            with qualified.production_custody(str(custody), database=str(db),
                                    actor='EXAMPLE-supervisor', **process.authority):
                                self.fail('open graph registered')
                        self.assertEqual(process.effects, [])
                        self.assertEqual(process.store.audit_events(), before)
                        rows[0]['status'] = 'closed'
                        with qualified.production_custody(str(custody), database=str(db),
                                actor='EXAMPLE-supervisor', **process.authority) as host:
                            self.reviewed(case, host, custody)
                            self.assertTrue(closure.execute_qualified_completed(host)['completed'])

    def test_graph_drift_after_bind_or_comment_refuses_next_write(self):
        for relation, kind in (('blockers', 'blocks'), ('children', 'parent-child')):
            for phase in ('bind', 'comment'):
                with self.subTest(relation=relation, phase=phase):
                    case = self.builders.compact()
                    with self.registered(case) as (host, process, custody):
                        self.reviewed(case, host, custody)
                        row = dict(id='EXAMPLE-late', status='open', dependency_type=kind)
                        if phase == 'bind':
                            getattr(process, relation).append(row)
                        else:
                            def drift(action):
                                if action[0] == 'comment':
                                    getattr(process, relation).append(row)
                            process.after = drift
                        with self.assertRaisesRegex(original.ClosureError, 'nonclosed blocker or child'):
                            closure.execute_qualified_completed(host)
                        self.assertEqual([x[0] for x in process.effects], [] if phase == 'bind' else ['comment'])
                        self.assertEqual(process.bead['status'], 'open')

    def test_policy_source_drift_after_bind_or_comment_refuses_next_write(self):
        from tests.test_policy_current_effects import current_policy
        from cwo_core import policy
        for phase in ('bind', 'comment'):
            for refresh in (False, True):
                with self.subTest(phase=phase, refresh=refresh), current_policy():
                    case = self.builders.compact()
                    with self.registered(case) as (host, process, custody):
                        self.reviewed(case, host, custody)
                        def drift():
                            path = policy.POLICY_DIR / 'acceptance-policy.yaml'
                            value = json.loads(path.read_bytes())
                            value['score']['thresholds']['accept'] = 99
                            path.write_text(json.dumps(value))
                            if refresh:
                                policy.clear_policy_cache()
                        if phase == 'bind':
                            drift()
                        else:
                            def after(action):
                                if action[0] == 'comment':
                                    drift()
                            process.after = after
                        with self.assertRaisesRegex(original.ClosureError, 'policy'):
                            closure.execute_qualified_completed(host)
                        self.assertEqual([x[0] for x in process.effects], [] if phase == 'bind' else ['comment'])
                        self.assertEqual(process.bead['status'], 'open')

    def test_peer_review_policy_drift_after_bind_or_comment_refuses_next_write(self):
        from tests.test_policy_current_effects import current_policy
        from cwo_core import policy
        for phase in ('bind', 'comment'):
            for refresh in (False, True):
                with self.subTest(phase=phase, refresh=refresh), current_policy():
                    case = self.builders.compact()
                    with self.registered(case) as (host, process, custody):
                        self.reviewed(case, host, custody)
                        self.assertIs(policy.load_policy('peer-review-policy')[
                            'required_for_routes']['internal-worker'], False)
                        def drift():
                            path = policy.POLICY_DIR / 'peer-review-policy.yaml'
                            value = json.loads(path.read_bytes())
                            value['required_for_routes']['internal-worker'] = True
                            path.write_text(json.dumps(value))
                            if refresh:
                                policy.clear_policy_cache()
                        if phase == 'bind':
                            drift()
                        else:
                            def after(action):
                                if action[0] == 'comment':
                                    drift()
                            process.after = after
                        with self.assertRaisesRegex(original.ClosureError, 'policy'):
                            closure.execute_qualified_completed(host)
                        self.assertEqual([x[0] for x in process.effects], [] if phase == 'bind' else ['comment'])
                        self.assertEqual(process.bead['status'], 'open')

    def test_reopened_bead_cannot_register_consumed_acceptance_with_zero_calls_or_writes(self):
        case = self.builders.compact()
        with self.provisioned(case) as (process, custody, database), \
                patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", True):
            with qualified.production_custody(str(custody), database=str(database),
                    actor="EXAMPLE-supervisor", **process.authority) as host:
                self.reviewed(case, host, custody)
                self.assertTrue(closure.execute_qualified_completed(host)["completed"])
            # The operator reopens the same delivery, retaining its earlier summary.
            process.bead.update(status="open", updated_at="EXAMPLE-reopened",
                                revision="EXAMPLE-reopened-revision")
            for field in ("closed_at", "close_reason"):
                process.bead.pop(field, None)
            contract = json.loads((custody / "contract.json").read_bytes())
            contract["bead"] = copy.deepcopy(process.bead)
            self.builders.write(custody, "contract.json", original._freeze(contract))
            process.calls.clear()
            process.effects.clear()
            before = {p.relative_to(custody.parent): p.read_bytes()
                      for p in custody.parent.rglob("*") if p.is_file()}
            with self.assertRaisesRegex(original.ClosureError, "already been consumed"):
                with qualified.production_custody(str(custody), database=str(database),
                        actor="EXAMPLE-supervisor", **process.authority) as replay:
                    self.reviewed(case, replay, custody)
                    closure.execute_qualified_completed(replay)
            self.assertEqual(process.calls, [])
            self.assertEqual(process.effects, [])
            self.assertEqual(before, {p.relative_to(custody.parent): p.read_bytes()
                                     for p in custody.parent.rglob("*") if p.is_file()})

    def test_consumption_after_bind_refuses_before_any_beads_call_or_write(self):
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            process.store.record_audit_event({"event_type": "production_closure_consumed",
                "acceptance_record_sha256": process.authority["acceptance_record"]})
            before_calls = list(process.calls)
            before_audit = process.store.audit_events()
            with self.assertRaisesRegex(original.ClosureError, "already been consumed"):
                closure.execute_qualified_completed(host)
            self.assertEqual(process.calls, before_calls)
            self.assertEqual(process.effects, [])
            self.assertEqual(process.store.audit_events(), before_audit)

    def test_consumption_intent_precedes_writes_and_survives_close_failures(self):
        for failure in (None, "comment", "close", "readback", "post-close-guard"):
            with self.subTest(failure=failure):
                case = self.builders.compact()
                with self.provisioned(case) as (process, custody, database), \
                        patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", True):
                    with qualified.production_custody(str(custody), database=str(database),
                            actor="EXAMPLE-supervisor", **process.authority) as host:
                        self.reviewed(case, host, custody)
                        checked = []
                        def before(action):
                            if action[0] in ("comment", "close"):
                                consumed = [e for e in process.store.audit_events()
                                            if e.get("event_type") == "production_closure_consumed"]
                                self.assertEqual(len(consumed), 1)
                                self.assertEqual(consumed[0]["acceptance_record_sha256"],
                                                 process.authority["acceptance_record"])
                                checked.append(action[0])
                                if action[0] == failure:
                                    raise subprocess.TimeoutExpired(["bd"], 1)
                            if action[0] == "show" and process.bead["status"] == "closed" \
                                    and failure == "readback":
                                raise subprocess.TimeoutExpired(["bd"], 1)
                        def after(action):
                            if action[0] == "close" and failure == "post-close-guard":
                                path = custody / "contract.json"
                                path.write_bytes(path.read_bytes() + b" ")
                        process.before, process.after = before, after
                        if failure is None:
                            self.assertTrue(closure.execute_qualified_completed(host)["completed"])
                        else:
                            error = original.ClosureError if failure == "post-close-guard" else SystemExit
                            with self.assertRaises(error):
                                closure.execute_qualified_completed(host)
                        self.assertEqual(checked, ["comment"] if failure == "comment" else ["comment", "close"])
                        self.assertEqual(len([e for e in process.store.audit_events()
                            if e.get("event_type") == "production_closure_consumed"]), 1)
                    before_calls = list(process.calls)
                    before_effects = list(process.effects)
                    with self.assertRaisesRegex(original.ClosureError, "already been consumed"):
                        with qualified.production_custody(str(custody), database=process.database,
                                actor="EXAMPLE-supervisor", **process.authority):
                            self.fail("consumed acceptance registered again")
                    self.assertEqual(process.calls, before_calls)
                    self.assertEqual(process.effects, before_effects)

    def test_failed_consumption_audit_refuses_before_any_beads_write(self):
        from cwo_core import host_record_quarantine
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            with patch.object(host_record_quarantine, "_append_private_audit", side_effect=OSError("EXAMPLE audit failure")):
                with self.assertRaises(original.ClosureError):
                    closure.execute_qualified_completed(host)
            self.assertEqual(process.effects, [])

    def test_host_acceptance_refusals_have_zero_calls_and_writes_with_positive_controls(self):
        """S4 exact authority: each refusal is paired with fake-bd completed control."""
        faults = ("missing", "bead", "return", "evaluation", "tamper", "chain",
                  "outside", "database", "gate")
        for fault in faults:
            with self.subTest(check=fault):
                case = self.builders.compact()
                with self.provisioned(case) as (process, custody, database):
                    selected = dict(process.authority)
                    gate = True
                    if fault == "missing":
                        selected["acceptance_record"] = "0" * 64
                    elif fault == "bead":
                        selected = provision_acceptance(
                            process.store, bead_id="EXAMPLE-another-bead",
                            database_identity=process.store.require_database_identity(database))
                    elif fault in ("return", "evaluation"):
                        selected[fault + "_sha256"] = "0" * 64
                    elif fault == "tamper":
                        record = process.store.root / (selected["acceptance_record"] + ".json")
                        record.write_bytes(record.read_bytes() + b" ")
                    elif fault == "chain":
                        audit_file = process.store.audit_file
                        events = audit_file.read_text().splitlines()
                        event = json.loads(events[0])
                        event["event_hash"] = "0" * 64
                        events[0] = json.dumps(event)
                        audit_file.write_text("\n".join(events) + "\n")
                    elif fault == "outside":
                        record = custody / "caller-acceptance.json"
                        record.write_bytes((process.store.root / (selected["acceptance_record"] + ".json")).read_bytes())
                        selected["acceptance_record"] = str(record)
                    elif fault == "database":
                        other = database.with_name("EXAMPLE-other.db")
                        other.touch(mode=0o600)
                        process.store.setup_database_identity(other)
                        database = other
                    else:
                        gate = False
                    parent = custody.parent
                    before = {str(p.relative_to(parent)): p.read_bytes()
                              for p in parent.rglob("*") if p.is_file()}
                    with patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", gate):
                        with self.assertRaises(original.ClosureError):
                            with qualified.production_custody(
                                    str(custody), database=str(database), actor="EXAMPLE-supervisor",
                                    **selected):
                                self.fail("invalid acceptance registered")
                    self.assertEqual(process.calls, [], fault)
                    self.assertEqual(process.effects, [], fault)
                    self.assertEqual({str(p.relative_to(parent)): p.read_bytes()
                                      for p in parent.rglob("*") if p.is_file()}, before)
                # A fresh genuine chain demonstrates that each refusal check guards
                # the same reachable production effect boundary.
                with self.registered(case) as (host, process, custody):
                    self.reviewed(case, host, custody)
                    result = closure.execute_qualified_completed(host)
                    self.assertTrue(result["completed"])
                    self.assertEqual([e[0] for e in process.effects], ["comment", "close"])
                    self.assertEqual(result["database_identity"],
                                     process.store.require_database_identity(Path(process.database)))
                    events = [json.loads(line) for line in process.store.audit_file.read_text().splitlines()]
                    closed = [e for e in events if e.get("event_type") == "production_closure_consumed"]
                    self.assertEqual(len(closed), 1)
                    self.assertEqual(closed[0]["database_identity"], result["database_identity"])

    def test_gate_first_registration_and_consumption_before_validation_or_io(self):
        """S4 gate-first: malformed inputs and a live issued host cannot touch I/O."""
        with patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", False), \
                patch.object(qualified, "_directory", side_effect=AssertionError("I/O")) as io:
            with self.assertRaisesRegex(original.ClosureError, "unavailable"):
                with qualified.production_custody(None, database=None, actor=None):
                    self.fail("gate-off registration")
            io.assert_not_called()
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            before_calls = list(process.calls)
            with patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", False), \
                    patch.object(qualified, "_guard", side_effect=AssertionError("I/O")) as io:
                with self.assertRaisesRegex(original.ClosureError, "unavailable"):
                    qualified.consume(host, dry_run="EXAMPLE invalid bool")
                io.assert_not_called()
            self.assertEqual(process.calls, before_calls)
            self.assertEqual(process.effects, [])

    def test_host_record_store_cannot_overlap_database_storage(self):
        """Host authority stays outside database custody as well as worker/custody roots."""
        case = self.builders.compact()
        with self.provisioned(case, directory_database=True) as (process, custody, database), \
                patch.object(qualified, 'PRODUCTION_CLOSURE_AVAILABLE', True):
            relocated = database / 'host-state'
            process.store.state_root.rename(relocated)
            store = host_records.HostRecordStore.for_tests(relocated)
            before = {p.relative_to(custody.parent): p.read_bytes()
                      for p in custody.parent.rglob('*') if p.is_file()}
            with host_records.using_test_store(store), \
                    self.assertRaisesRegex(original.ClosureError, 'overlap'):
                with qualified.production_custody(str(custody), database=str(database),
                        actor='EXAMPLE-supervisor', **process.authority):
                    self.fail('overlapping database and host authority registered')
            self.assertEqual(process.calls, [])
            self.assertEqual(process.effects, [])
            self.assertEqual(before, {p.relative_to(custody.parent): p.read_bytes()
                                     for p in custody.parent.rglob('*') if p.is_file()})
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            self.assertTrue(closure.execute_qualified_completed(host)['completed'])
            self.assertEqual([e[0] for e in process.effects], ['comment', 'close'])

    def test_database_identity_is_rechecked_before_each_effect(self):
        """S4 effect recheck: a changed identity after comment prevents close."""
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            def drift(action):
                if action[0] == "comment":
                    database = Path(process.database)
                    database.rename(database.with_suffix(".original"))
                    database.touch(mode=0o600)
            process.after = drift
            with self.assertRaises(original.ClosureError):
                closure.execute_qualified_completed(host)
            self.assertEqual([e[0] for e in process.effects], ["comment"])
            self.assertTrue(host.report["partial_persistence"])
            self.assertTrue(host.report["completion_unconfirmed"])

    def test_bound_acceptance_cannot_be_replaced_before_consumption(self):
        """S4 binding identity: an issued observation alone cannot authorize effects."""
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            qualified._state(host).bound = object()
            before_calls = list(process.calls)
            with self.assertRaisesRegex(original.ClosureError, "host acceptance binding"):
                closure.execute_qualified_completed(host)
            self.assertEqual(process.calls, before_calls)
            self.assertEqual(process.effects, [])

    @unittest.skipUnless(shutil.which("bd"), "bd CLI not available")
    def test_r5_installed_beads_persists_original_adapter_summary_and_close(self):
        """Patch the gate for disposable Beads, preserving the original effect callable."""
        with tempfile.TemporaryDirectory(prefix="EXAMPLE-native-closure-") as temporary:
            parent = Path(temporary)
            storage, custody = parent / "database", parent / "custody"
            storage.mkdir(mode=0o700)
            custody.mkdir(mode=0o700)
            database = storage / ".beads"
            actor = "EXAMPLE-supervisor"
            env = {**os.environ, "BEADS_DIR": str(database), "BEADS_ACTOR": actor,
                   "CWO_BEADS_TIMEOUT_SECONDS": "20"}
            with patch.dict(os.environ, env, clear=True):
                run_fixture_subprocess(["git", "init", "-q"], cwd=storage,
                                       env=env, check=True, capture_output=True)
                configure_git_fixture(storage, env=env)
                initialize_real_beads(
                    ["bd", "--actor", actor, "init", "--non-interactive", "--skip-agents",
                     "--skip-hooks", "-p", "EXAMPLE"],
                    cwd=storage, env=env, check=True, capture_output=True, text=True)

                def bd(*args):
                    return run_fixture_subprocess(
                        ["bd", "--db", str(database), "--actor", actor, *args],
                        cwd=storage, env=env, check=True, capture_output=True, text=True).stdout

                case = self.builders.compact(additive=True)
                bd("create", case.bead["title"], "--id", case.bead["id"], "--silent")
                for comment in case.bead["comments"]:
                    bd("comment", "--", case.bead["id"], comment["text"])
                for name in ('blocker', 'child', 'dependent'):
                    bd('create', 'EXAMPLE ' + name, '--id', 'EXAMPLE-' + name, '--silent')
                bd('dep', 'add', case.bead['id'], 'EXAMPLE-blocker')
                bd('dep', 'add', 'EXAMPLE-child', case.bead['id'], '--type', 'parent-child')
                bd('dep', 'add', 'EXAMPLE-dependent', case.bead['id'])
                before = json.loads(bd("show", "--json", "--include-comments", "--", case.bead["id"]))[0]
                case.bead = before
                self.builders.provision(case, custody)
                contract = json.loads((custody / "contract.json").read_bytes())
                contract["record_type"] = "cwo-production-closure-custody"
                del contract["scope"]
                self.builders.write(custody, "contract.json", original._freeze(contract))
                store = host_records.HostRecordStore.for_tests(
                    parent / "host-state", worker_writable_roots=(Path(contract["root"]), custody))
                case.review_observation = self.original_observation(case, contract)
                authority = provision_acceptance(
                    store, bead_id=case.bead["id"],
                    database_identity=store.setup_database_identity(database),
                    delivery_context=qualified._delivery_context(contract),
                    observation_sha256=original.observation_digest(case.review_observation))
                with host_records.using_test_store(store), \
                        patch.object(qualified, 'PRODUCTION_CLOSURE_AVAILABLE', True):
                    for prerequisite in ('EXAMPLE-blocker', 'EXAMPLE-child'):
                        before_graph = json.loads(bd('show', '--json', '--include-comments', '--', case.bead['id']))[0]
                        contract['bead'] = before_graph
                        self.builders.write(custody, 'contract.json', original._freeze(contract))
                        with self.assertRaisesRegex(original.ClosureError, 'nonclosed blocker or child'):
                            with qualified.production_custody(str(custody), database=str(database), actor=actor,
                                    **authority):
                                self.fail('real open prerequisite registered')
                        self.assertEqual(json.loads(bd('show', '--json', '--include-comments', '--', case.bead['id']))[0],
                                         before_graph)
                        bd('close', '--reason', 'EXAMPLE fixture prerequisite complete', '--', prerequisite)
                before = json.loads(bd('show', '--json', '--include-comments', '--', case.bead['id']))[0]
                contract['bead'] = before
                self.builders.write(custody, 'contract.json', original._freeze(contract))
                # Closing prerequisites changes the task projection reviewed for closure.
                case.review_observation = self.original_observation(case, contract)
                authority = provision_acceptance(
                    store, bead_id=case.bead["id"],
                    database_identity=store.require_database_identity(database),
                    delivery_context=qualified._delivery_context(contract),
                    observation_sha256=original.observation_digest(case.review_observation))
                with host_records.using_test_store(store), \
                        conflicting_example_database(parent, case.bead['id'], env), \
                        patch.object(qualified, "PRODUCTION_CLOSURE_AVAILABLE", True), \
                        qualified.production_custody(str(custody), database=str(database), actor=actor,
                                                     **authority) as host:
                    self.reviewed(case, host, custody)
                    self.assertEqual(closure.execute_qualified_completed(host, dry_run=True)["state"], "VALIDATED")
                    self.assertEqual(json.loads(bd("show", "--json", "--include-comments", "--", case.bead["id"]))[0], before)
                    result = closure.execute_qualified_completed(host)
                    after = json.loads(bd("show", "--json", "--include-comments", "--", case.bead["id"]))[0]
                    self.assertEqual(result["state"], "COMPLETED")
                    self.assertTrue(result["completed"])
                    self.assertTrue(result["persistence_known"])
                    self.assertFalse(result["fake_completed"])
                    self.assertFalse(result["completion_unconfirmed"])
                    self.assertEqual(after["status"], "closed")
                    self.assertEqual(after["close_reason"], "Bound delivery accepted")
                    self.assertEqual(after["comments"][:-1], before["comments"])
                    self.assertEqual(after["comments"][-1]["text"], result["summary"])
                    self.assertEqual(after["comments"][-1]["author"], actor)
                    self.assertEqual(after["comments"][-1]["issue_id"], case.bead["id"])
                    self.assertTrue(all(result[name] is False for name in original.AUTHORITY_FIELDS))
                    with self.assertRaises(original.ClosureError):
                        closure.execute_qualified_completed(host)
                    self.assertEqual(json.loads(bd("show", "--json", "--include-comments", "--", case.bead["id"]))[0], after)
                    executable = Path(shutil.which("bd"))
                    print(json.dumps({"native_beads": bd("--version").strip(),
                                      "executable": str(executable),
                                      "executable_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                                      "before_sha256": hashlib.sha256(original._freeze(before)).hexdigest(),
                                      "after_sha256": hashlib.sha256(original._freeze(after)).hexdigest(),
                                      "state": result["state"], "new_comments": 1, "status": after["status"]}))

    def test_actual_adapter_positive_compact_amendment_native_and_zero_write_dry_run(self):
        for mode in ("compact", "amendment", "native", "directory", "in-progress"):
            with self.subTest(mode=mode):
                case = self.builders.native() if mode == "native" else self.builders.compact(additive=mode == "amendment")
                if mode == "in-progress":
                    case.bead["status"] = "in_progress"
                with self.registered(case, directory_database=mode == "directory") as (host, process, custody):
                    self.reviewed(case, host, custody, native=mode == "native")
                    before = sorted(p.name for p in custody.iterdir())
                    audit_before = {path: path.read_bytes() for path in process.store.state_root.rglob('*') if path.is_file()}
                    self.assertEqual(closure.execute_qualified_completed(host, dry_run=True)["state"], "VALIDATED")
                    self.assertEqual(process.effects, [])
                    self.assertEqual(sorted(p.name for p in custody.iterdir()), before)
                    self.assertEqual(audit_before, {path: path.read_bytes() for path in process.store.state_root.rglob('*')
                                                   if path.is_file()})
                    result = closure.execute_qualified_completed(host)
                    self.assertEqual(result["state"], "COMPLETED")
                    self.assertTrue(result["completed"])
                    self.assertFalse(result["fake_completed"])
                    self.assertFalse(result["completion_unconfirmed"])
                    self.assertEqual([e[0] for e in process.effects], ["comment", "close"])
                    self.assertIn("- Disposition: closing", result["summary"])
                    self.assertEqual(process.effects[0][2], case.bead["id"])
                    self.assertEqual(process.effects[1][-1], case.bead["id"])
                    with self.assertRaises(original.ClosureError):
                        closure.execute_qualified_completed(host)
                    self.assertTrue(host.report["completed"])
                    self.assertEqual(len(process.effects), 2)
                    self.assertFalse(qualified.PUBLIC_ACTIVATION)
                    self.assertTrue(all(result[name] is False for name in original.AUTHORITY_FIELDS))

    def test_artifact_only_contract_completes_without_inventing_validator_obligations(self):
        for content in (mixed_cases.fixtures.AFTER, b"EXAMPLE wrong artifact bytes\n"):
            with self.subTest(valid=content == mixed_cases.fixtures.AFTER):
                case = mixed_cases.MixedDeliveryClosureTests(methodName="runTest")
                self.addCleanup(case.doCleanups)
                case.begin(count=0, content=content)
                self.assertEqual(case.commands, {})
                with self.registered(case) as (host, process, custody):
                    if content != mixed_cases.fixtures.AFTER:
                        with self.assertRaises(original.ClosureError):
                            self.reviewed(case, host, custody)
                        self.assertEqual(process.effects, [])
                        continue
                    observed = self.reviewed(case, host, custody)
                    self.assertEqual(observed.production["checked_command_calls"], 0)
                    self.assertEqual(observed.production["required_criterion_ids"], ["EXAMPLE-artifact"])
                    self.assertEqual(closure.execute_qualified_completed(host, dry_run=True)["state"], "VALIDATED")
                    self.assertEqual(process.effects, [])
                    self.assertTrue(closure.execute_qualified_completed(host)["completed"])
                    self.assertEqual([effect[0] for effect in process.effects], ["comment", "close"])

    def test_production_drift_refuses_before_effect_and_remains_sticky(self):
        for target in ("task", "contract", "candidate", "acceptance", "database"):
            with self.subTest(target=target):
                case = self.builders.compact()
                with self.registered(case) as (host, process, custody):
                    self.reviewed(case, host, custody)
                    if target == "task":
                        process.bead["title"] = "EXAMPLE changed task"
                    elif target == "candidate":
                        (case.repo / "src/item.txt").write_text("EXAMPLE changed candidate\n")
                    elif target == "database":
                        db = Path(process.database)
                        db.rename(db.with_suffix(".original"))
                        db.touch(mode=0o600)
                    elif target == "acceptance":
                        path = process.store.root / (process.authority["acceptance_record"] + ".json")
                        path.write_bytes(path.read_bytes() + b" ")
                    else:
                        path = custody / "contract.json"
                        path.write_bytes(path.read_bytes() + b" ")
                    with self.assertRaises(original.ClosureError) as first:
                        closure.execute_qualified_completed(host)
                    with self.assertRaises(original.ClosureError) as second:
                        closure.execute_qualified_completed(host)
                    self.assertIs(first.exception, second.exception)
                    self.assertEqual(process.effects, [])

    def test_drift_after_summary_prevents_close_with_truthful_partial_state(self):
        for target in ("task", "candidate", "contract"):
            with self.subTest(target=target):
                case = self.builders.compact()
                with self.registered(case) as (host, process, custody):
                    self.reviewed(case, host, custody)
                    def drift(action):
                        if action[0] == "comment":
                            if target == "task":
                                process.bead["title"] = "EXAMPLE task drift"
                            elif target == "candidate":
                                (case.repo / "src/item.txt").write_text("EXAMPLE drift\n")
                            else:
                                path = custody / "contract.json"
                                path.write_bytes(path.read_bytes() + b" ")
                    process.after = drift
                    with self.assertRaises(original.ClosureError):
                        closure.execute_qualified_completed(host)
                    self.assertEqual([e[0] for e in process.effects], ["comment"])
                    self.assertTrue(host.report["comment_posted"])
                    self.assertTrue(host.report["partial_persistence"])
                    self.assertTrue(host.report["completion_unconfirmed"])

    def test_real_adapter_timeout_failure_and_interrupt_keep_original_exception_and_no_retry(self):
        for action_name, failure in (("comment", KeyboardInterrupt("EXAMPLE interruption")),
                                     ("comment", subprocess.TimeoutExpired(["bd"], 1)),
                                     ("close", subprocess.TimeoutExpired(["bd"], 1)),
                                     ("close", SystemExit("EXAMPLE close error")), ("close", None)):
            with self.subTest(action=action_name, failure=type(failure).__name__):
                case = self.builders.compact()
                with self.assertRaises(BaseException) as outside:
                    with self.registered(case) as (host, process, custody):
                        self.reviewed(case, host, custody)
                        def fail(action):
                            if action[0] == action_name:
                                if failure is None:
                                    process.returncode = 7
                                else:
                                    raise failure
                        process.after = fail
                        with self.assertRaises(BaseException) as first:
                            closure.execute_qualified_completed(host)
                        with self.assertRaises(BaseException) as second:
                            closure.execute_qualified_completed(host)
                        self.assertIs(first.exception, second.exception)
                        if isinstance(failure, subprocess.TimeoutExpired):
                            self.assertIs(first.exception.__cause__, failure)
                        elif failure is not None:
                            self.assertIs(first.exception, failure)
                        else:
                            self.assertIsInstance(first.exception, SystemExit)
                            self.assertEqual(str(first.exception), "EXAMPLE Beads error")
                        self.assertFalse(host.report["persistence_known"])
                        self.assertEqual(host.report["comment_posted"], action_name == "close")
                        self.assertEqual(len(process.effects), 2 if action_name == "close" else 1)
                        raise first.exception
                self.assertIs(outside.exception, first.exception)
                self.assertFalse(host.report["registration_active"])
                self.assertTrue(host.report["completion_unconfirmed"])

    def test_failed_close_leaves_open_bead_with_closing_intent_not_completion_summary(self):
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            def fail(action):
                if action[0] == 'close':
                    raise subprocess.TimeoutExpired(['bd'], 1)
            process.before = fail
            with self.assertRaises(SystemExit):
                closure.execute_qualified_completed(host)
            self.assertEqual(process.bead['status'], 'open')
            self.assertEqual([x[0] for x in process.effects], ['comment'])
            self.assertTrue(host.report['partial_persistence'])
            self.assertTrue(host.report['completion_unconfirmed'])
            self.assertFalse(host.report['completed'])
            summary = process.bead['comments'][-1]['text']
            self.assertNotIn('Disposition: completed', summary)
            self.assertIn('Disposition: closing', summary)
            self.assertIn('close not yet confirmed', summary)

    def test_summary_author_and_task_metadata_are_required(self):
        for field in ("author", "issue_id"):
            with self.subTest(field=field):
                case = self.builders.compact()
                with self.registered(case) as (host, process, custody):
                    self.reviewed(case, host, custody)
                    def corrupt(action):
                        if action[0] == "comment":
                            added = process.bead["comments"][-1]
                            if field == "author":
                                added.pop("author")
                            else:
                                added["issue_id"] = "EXAMPLE-other-task"
                    process.after = corrupt
                    with self.assertRaises(original.ClosureError):
                        closure.execute_qualified_completed(host)
                    self.assertEqual([a[0] for a in process.effects], ["comment"])

    def test_post_close_drift_retains_confirmed_persistence_and_original_failure(self):
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            def drift(action):
                if action[0] == "close":
                    path = custody / "contract.json"
                    path.write_bytes(path.read_bytes() + b" ")
            process.after = drift
            with self.assertRaises(original.ClosureError) as first:
                closure.execute_qualified_completed(host)
            self.assertTrue(host.report["closed"])
            self.assertTrue(host.report["persistence_known"])
            self.assertFalse(host.report["completed"])
            self.assertTrue(host.report["completion_unconfirmed"])
            with self.assertRaises(original.ClosureError) as second:
                closure.execute_qualified_completed(host)
            self.assertIs(first.exception, second.exception)
            self.assertEqual([a[0] for a in process.effects], ["comment", "close"])
        self.assertTrue(host.report["closed"])
        self.assertTrue(host.report["persistence_known"])
        self.assertFalse(host.report["registration_active"])

    def test_database_and_candidate_cooperative_ownership_exclude_reuse(self):
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            checked = []
            def check(action):
                if action[0] not in ("comment", "close"):
                    return
                for path in (case.repo, Path(process.database).parent):
                    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(fd)
                checked.append(action[0])
            process.before = check
            self.assertTrue(closure.execute_qualified_completed(host)["completed"])
            self.assertEqual(checked, ["comment", "close"])


    def test_captured_original_callable_ignores_worker_global_adapter_replacement(self):
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            self.reviewed(case, host, custody)
            with patch.object(closure, "run_bd", side_effect=AssertionError("EXAMPLE worker callback")) as worker:
                self.assertTrue(closure.execute_qualified_completed(host)["completed"])
                worker.assert_not_called()
            self.assertEqual(len(process.effects), 2)

    def test_caller_written_production_approval_files_are_retired(self):
        """S4 approval retirement: production never reads the former sources."""
        case = self.builders.compact()
        with self.registered(case) as (host, process, custody):
            for name in ("review.json", "expectation.json"):
                (custody / name).write_bytes(b"EXAMPLE invalid caller approval")
            self.reviewed(case, host, custody)
            self.assertTrue(closure.execute_qualified_completed(host)["completed"])
            self.assertEqual([e[0] for e in process.effects], ["comment", "close"])


if __name__ == "__main__":
    unittest.main()
