"""Original registered pipes with inert peers and exact disposable outputs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from threading import Barrier, Condition, Event, Lock
from time import monotonic, sleep
from traceback import walk_tb
from types import MethodType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.append(str(SCRIPTS))

import registered_pool_configuration as config  # noqa: E402
import registered_pool_containment as host  # noqa: E402
import registered_pool_qualification as adapter  # noqa: E402
from registered_pool_qualification_capability import (  # noqa: E402
    CallbackCalibrationError,
    ConnectedPoolCallbackCapability,
)
from cwo_core import native_pool_qualification_stage as stage  # noqa: E402
from cwo_core import native_pool_workspace as pool_workspace, workspace_capture  # noqa: E402
from cwo_core.host_records import HostRecordStore  # noqa: E402
from cwo_core.native_pool import NativePoolCoordinator  # noqa: E402
from cwo_core.native_pool_contracts import MAX_CERTIFIED_CHECK_MS, canonical_sha256, zero_token_usage  # noqa: E402
from cwo_core.native_pool_qualification_errors import OrdinaryWithdrawalUnavailable  # noqa: E402
from cwo_core.native_pool_qualification_stage import PoolQualificationRunLimits  # noqa: E402
from cwo_core.native_pool_withdrawal_receipt import open_withdrawal_receipts, publish_withdrawal  # noqa: E402
from cwo_core.native_pool_scheduler import AggregateUsageLedger  # noqa: E402
from cwo_core.native_pool_transaction import NativePoolTransactionError, TransactionJournal, TransactionRuntime, seal_transaction_plan  # noqa: E402
from cwo_core.supervision import registered_pool_rollout as rollout_accounting  # noqa: E402
from cwo_core.supervision.registered_provider_network import ProviderBroker  # noqa: E402
from tests.ordinary_pool_test_helpers import _PEER, _pool_test_directory  # noqa: E402
from tests.test_native_pool_transaction import bead, transaction_plan  # noqa: E402


class _Limits:
    _provisional_withdrawal = None

    def __init__(self, size):
        self.deadline = monotonic() + 5
        self.barrier = Barrier(size)
        self.lock = Lock()
        self.rows, self.proofs, self.debits = [], {}, set()

    def remaining(self):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("inert witness exceeded its deadline")
        return remaining

    def before_session(self, child):
        self.rows.append((child, "before-session"))

    def ack_session(self, child, thread):
        self.rows.append((child, "ack-session"))

    def before_turn(self, child, thread):
        self.rows.append((child, "before-turn"))

    def ack_turn(self, child, thread, turn):
        self.rows.append((child, "ack-turn"))

    def record_provisional_turn_proof(self, proof):
        child = proof.startup.child_id
        self.proofs[child] = proof
        self.rows.append((child, "original-proof"))

    def charge_tool(self, child, thread, turn, request):
        proof = self.proofs[child]
        assert (thread, turn, request) == (proof.startup.session_id, proof.turn_id, proof.request_id)
        with self.lock:
            self.debits.add(child)
            self.rows.append((child, "tool-debit"))
        self.barrier.wait(self.remaining())
        return True

    def authorize_writer(self, child, thread, turn, request, request_sha256, release):
        with self.lock:
            proof = self.proofs[child]
            assert len(self.debits) == self.barrier.parties and proof.request_sha256 == request_sha256
            self.rows.append((child, "writer-gate"))
            release()

    def ack_tool(self, child, thread, turn, request):
        self.rows.append((child, "tool-ack"))


POOL_SELECTION = ("gpt-6-luna", "high", "default")
REASONING_ROW = b'{"type":"event_msg","payload":{"type":"agent_reasoning"}}\n'


class _InertContainment:
    def __init__(self, *, worker_id, worktree, spool, write_path, expected_utf8, require_effect, **_settings):
        self.worker_id, self.worktree, self.home = worker_id, worktree, spool
        self.write_path, self.expected_utf8 = write_path, expected_utf8
        self.require_effect = require_effect
        self._appserver = SimpleNamespace(_ending=False, process=None)
        self.spec = {"executable": str(Path(sys.executable).resolve())}
        self.process = None
        self.observations = []

    @property
    def owner_identity_sha256(self):
        return sha256(self.worker_id.encode()).hexdigest()

    def launch_appserver(self):
        self.require_effect()
        inputs = {"home": str(self.home), "login": str(config.LOGIN_MOUNT), "worktree": str(self.worktree),
                  "worker": self.worker_id, "marker": self.marker, "existing": self.existing, "behavior": self.behavior,
                  "namespace": config.FINITE_TOOL_NAMESPACE, "tool": config.WRITER_TOOL,
                  "effort": POOL_SELECTION[1]}
        self.process = subprocess.Popen([self.spec["executable"], "-I", "-S", "-u", "-c", _PEER, json.dumps(inputs)],
                                        cwd=self.home, env={}, umask=0o077, text=True, encoding="utf-8",
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self._appserver.process = self.process
        self._observe("appserver-contained", readonly=True, network="registered-provider-tunnel", login=True)
        return self.process

    def _observe(self, stage, *, readonly, network, login):
        self.observations.append({"stage": stage, "observation": {"filesystem_ready": True,
            "worktree_readonly": readonly, "network": network, "managed_login_projection": login}})

    def receipt(self):
        return {"observations": self.observations}

    def record(self, stage, observation):
        self.observations.append({"stage": stage, "observation": observation})

    def thread_start_selectors(self):
        return config.thread_start_selectors(self.worktree, POOL_SELECTION)

    def require_thread_start(self, params):
        assert params == self.thread_start_selectors()

    def require_thread_readback(self, response):
        config.require_thread_readback(self.worktree, response, POOL_SELECTION)

    def require_turn_selectors(self, params, *, thread_id):
        config.require_turn_selectors(params, thread_id=thread_id, selection=POOL_SELECTION)

    def rollout_path(self, path, *, thread_id):
        relative = Path(path).relative_to(config.LOGIN_MOUNT)
        assert relative.name.endswith(thread_id + ".jsonl")
        return self.home / relative

    def run_writer(self, call_id, *, authorize, deadline):
        self._observe("tool-contained", readonly=False, network="isolated", login=False)
        if self.behavior == "replace-rollout":
            original, = (self.home / "sessions").glob("*.jsonl")
            alternate = original.with_suffix(".copy")
            alternate.write_bytes(original.read_bytes())
            alternate.replace(original)

        def release():
            assert call_id == self.worker_id + "-call" and monotonic() < deadline
            (self.worktree / self.write_path).write_text(self.expected_utf8, encoding="utf-8")

        authorize(release)
        return b"fixed fixture file written"

    def close(self):
        self._appserver._ending = True
        if self.process is not None:
            self.process.stdin.close()
            self.process.wait(timeout=2)
            self.process.stdout.close()
            self.process.stderr.close()
        return {"cleanup_confirmed": self.process is not None and self.process.poll() is not None}


@contextmanager
def _fixture_root():
    with _pool_test_directory() as temporary:
        parent = Path(temporary)
        root = parent / "case"
        root.mkdir(mode=0o700)
        # Git capture checks pairs of change times along the scratch ancestry.
        # Keep the private parent stable even when the case and /tmp change.
        scratch = parent / "capture-scratch"
        scratch.mkdir(mode=0o700)
        with patch.object(tempfile, "tempdir", str(scratch)):
            yield root


_BASELINE_REASON_PREFIXES = frozenset({
    "capture budget exhausted",
    "capture failed",
    "capture identity changed during capture",
    "no private scratch repository",
    "scratch cleanup failed",
    "scratch cleanup stopped at its deadline",
    "the scratch directory lies deeper than any pinned parent",
    "the scratch directory was relocated from its pinned location",
    "the scratch directory was relocated into the workspace or its repository",
    "the scratch directory was replaced",
    "the scratch directory was replaced or changed",
    "the scratch directory was replaced or changed while Git ran",
    "the scratch directory's location cannot be confirmed",
    "the scratch directory's name in its parent names something else",
})
_REPOSITORY_REASON_PREFIXES = {
    "repository-config-syntax": ("unsupported repository configuration syntax in ",),
    "repository-config-policy": ("unsupported repository configuration (", "core.worktree is not supported "),
    "repository-format": (
        "unsupported repository format version ", "unsupported repository extension: ",
        "unsupported object format ", "object format ", "unknown reference storage ", "reference storage ",
        "core.repositoryformatversion is not a number ",
    ),
    "repository-path-resolution": ("cannot resolve ", "workspace path cannot be resolved: "),
    "repository-directory-mismatch": ("git reported a repository directory other than the one checked",),
    "repository-metadata-missing": ("repository file is missing: ", "workspace root has no .git entry"),
    "repository-metadata-unreadable": ("repository directory unreadable: ",),
    "repository-metadata-type": (
        "repository file is not a regular file: ", "repository entry is not a regular file",
        "the .git entry is neither ", "the gitdir is not a directory", "the common git directory is not a directory",
    ),
    "repository-layout": (
        "the .git file ", "the commondir file ", "split indexes ", "HEAD names an invalid reference",
        "chained symbolic references ", "a bare repository ", "alternate object stores ",
    ),
    "repository-io": ("[Errno ",),
    "repository-malformed-data": ("malformed data (",),
}
_PREFLIGHT_IO_PHASES = {
    "_preflight": "check-repository-layout",
    "_resolve_dirs": "resolve-git-directories",
    "_direct_entries": "list-git-directory",
    "_regular_or_absent": "read-metadata",
    "_read_pinned": "read-pinned-metadata",
    "_check_tree": "scan-metadata-tree",
}


def _fixture_repository_reason(reason):
    # Capture can wrap a reason that contains paths, OS errors or config values.
    detail = reason.removeprefix("repository not safe to inspect: ")
    for subtype, prefixes in _REPOSITORY_REASON_PREFIXES.items():
        if detail.startswith(prefixes):
            return subtype
    return "repository-unrecognized"


def _fixture_baseline_note(baseline, scratch_parent):
    kind = baseline.get("error_kind") or "none"
    reasons = []
    for reason in baseline.get("incomplete_reasons", [])[:4]:
        # Capture reasons can embed paths, OS errors or Git stderr.
        prefix = reason.partition(";")[0].partition(":")[0]
        if prefix in _BASELINE_REASON_PREFIXES:
            reasons.append(prefix)
        elif kind == "repository-unqualified":
            reasons.append(_fixture_repository_reason(reason))
        else:
            reasons.append("<omitted>")
    fingerprint_errors = sum(bool(row.get("error")) for row in baseline.get("content_fingerprints", {}).values())
    return (f"Fixture workspace baseline error_kind={kind} incomplete_reasons={reasons!r} "
            f"scratch_parent={scratch_parent} tracked_paths_complete={baseline.get('tracked_paths_complete')} "
            f"fingerprint_errors={fingerprint_errors}")


def _fixture_preflight_io_note(error):
    phase = "unknown"
    for frame, _ in walk_tb(error.__traceback__):
        if frame.f_globals is vars(workspace_capture):
            phase = _PREFLIGHT_IO_PHASES.get(frame.f_code.co_name, phase)
    symbol = errno.errorcode.get(error.errno, "unknown")
    return f"Fixture repository preflight io_errno={symbol} io_phase={phase}"


def _fixture_workspace_snapshot(path, allowed_paths, private_scratch):
    baseline = {}
    scratch_path = None
    preflight_io_note = None
    capture_baseline = pool_workspace.capture_workspace_baseline
    setup_snapshot = workspace_capture._Snapshot.setup
    preflight = workspace_capture.WorktreeCapture._preflight

    def observe_baseline(*args, **kwargs):
        nonlocal baseline
        baseline = capture_baseline(*args, **kwargs)
        return baseline

    def observe_scratch(snapshot, check_time=None):
        nonlocal scratch_path
        scratch_path = snapshot.root
        return setup_snapshot(snapshot, check_time)

    def observe_preflight(capture):
        nonlocal preflight_io_note
        try:
            return preflight(capture)
        except OSError as error:
            preflight_io_note = _fixture_preflight_io_note(error)
            raise

    try:
        with (patch.object(pool_workspace, "capture_workspace_baseline", observe_baseline),
              patch.object(workspace_capture._Snapshot, "setup", observe_scratch),
              patch.object(workspace_capture.WorktreeCapture, "_preflight", observe_preflight)):
            return pool_workspace.capture_workspace_snapshot(path, allowed_paths=allowed_paths)
    except pool_workspace.PoolWorkspaceError as error:
        if error.args == ("workspace-baseline-incomplete",):
            scratch_parent = "not-observed"
            if scratch_path is not None:
                scratch_parent = "fixture-private" if Path(scratch_path).parent == private_scratch else "other-or-fallback"
            error.add_note(_fixture_baseline_note(baseline, scratch_parent))
            if preflight_io_note is not None and baseline.get("error_kind") == "repository-unqualified":
                error.add_note(preflight_io_note)
        raise


def _fixture(root, size):
    fixture = root / "workspaces"
    fixture.mkdir()
    private_scratch = (root.parent / "capture-scratch").resolve()
    tasks = [{"worker_slot": f"worker-{index}", "write_path": f"output-{index}.txt",
              "expected_utf8": f"Inert result for worker {index}.\n", "completion_marker": f"EXAMPLE-DONE-{index}",
              "prompt": f"Write the selected exact output for worker {index}."}
             for index in range(1, size + 1)]
    issues = [bead(f"test-{index}", task["write_path"]) for index, task in enumerate(tasks, 1)]
    plan = transaction_plan(root / "plan", issues, cumulative_before=0)
    plan["selected_model"] = POOL_SELECTION[0]
    source = Path(adapter.__file__).resolve()
    plan["runtime_adapter_path"] = str(source)
    plan["runtime_adapter_sha256"] = sha256(source.read_bytes()).hexdigest()
    for child, task in zip(plan["children"], tasks):
        path = fixture / task["worker_slot"]
        path.mkdir()
        subprocess.run(["git", "init", "--quiet", "--template=", "--initial-branch=main", str(path)],
                       check=True, timeout=5, stdin=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(path), "-c", "user.name=CWO Tests", "-c", "user.email=cwo@example.invalid",
                        "commit", "--allow-empty", "--quiet", "-m", "Inert workspace"],
                       check=True, timeout=5, stdin=subprocess.DEVNULL)
        snapshot = _fixture_workspace_snapshot(path, child["write_paths"], private_scratch)
        child["worktree_identity_sha256"] = canonical_sha256(snapshot["identity"])
        child["requested_model"] = POOL_SELECTION[0]
    return seal_transaction_plan(plan), tasks, fixture


class RegisteredPoolQualificationTests(unittest.TestCase):
    def test_fixture_reports_repository_preflight_refusal_without_disclosing_details(self):
        preflight = workspace_capture.WorktreeCapture._preflight

        def preflight_with_malformed_config(capture):
            config_path = capture.root / ".git" / "config"
            config_path.write_text('[core]\n\tfixture = "unterminated\n', encoding="utf-8")
            return preflight(capture)

        with (_fixture_root() as root,
              patch.object(workspace_capture.WorktreeCapture, "_preflight", preflight_with_malformed_config),
              self.assertRaises(pool_workspace.PoolWorkspaceError) as refused):
            _fixture(root, 1)

        self.assertEqual(refused.exception.args, ("workspace-baseline-incomplete",))
        self.assertEqual(refused.exception.__notes__, [
            "Fixture workspace baseline error_kind=repository-unqualified "
            "incomplete_reasons=['repository-config-syntax'] scratch_parent=not-observed "
            "tracked_paths_complete=False fingerprint_errors=0"
        ])

    def test_fixture_reports_repository_preflight_io_without_disclosing_details(self):
        original_open = os.open

        def open_with_metadata_failure(path, flags, *args, **kwargs):
            if path == "HEAD" and flags & os.O_PATH and kwargs.get("dir_fd") is not None:
                raise OSError(errno.EIO, "private fixture message", "/fixture/private/metadata")
            return original_open(path, flags, *args, **kwargs)

        with (_fixture_root() as root,
              patch.object(os, "open", open_with_metadata_failure),
              self.assertRaises(pool_workspace.PoolWorkspaceError) as refused):
            _fixture(root, 1)

        self.assertEqual(refused.exception.args, ("workspace-baseline-incomplete",))
        self.assertEqual(refused.exception.__notes__, [
            "Fixture workspace baseline error_kind=repository-unqualified "
            "incomplete_reasons=['repository-io'] scratch_parent=not-observed "
            "tracked_paths_complete=False fingerprint_errors=0",
            "Fixture repository preflight io_errno=EIO io_phase=read-pinned-metadata",
        ])

    def test_fixture_baseline_note_bounds_repository_reasons_and_keeps_scratch_diagnostics(self):
        baseline = {
            "error_kind": "repository-unqualified",
            "incomplete_reasons": [
                "repository not safe to inspect: repository file is missing: /fixture/metadata",
                "repository not safe to inspect: unknown error\nfixture stderr",
                "scratch cleanup failed: /fixture/scratch",
                "repository not safe to inspect: [Errno 13] Permission denied: '/fixture/metadata'",
                "repository not safe to inspect: malformed data (ValueError: fifth reason)",
            ],
            "tracked_paths_complete": False,
            "content_fingerprints": {"/fixture/output": {"error": "fixture fingerprint error"}},
        }
        self.assertEqual(
            _fixture_baseline_note(baseline, "fixture-private"),
            "Fixture workspace baseline error_kind=repository-unqualified "
            "incomplete_reasons=['repository-metadata-missing', 'repository-unrecognized', "
            "'scratch cleanup failed', 'repository-io'] scratch_parent=fixture-private "
            "tracked_paths_complete=False fingerprint_errors=1",
        )

    def test_production_login_is_read_only_and_refuses_replaced_or_unselected_home(self):
        with _pool_test_directory() as scratch:
            home = Path(scratch) / "login"
            home.mkdir(mode=0o700)
            details = home.stat()
            selected = SimpleNamespace(login_home=home, login_identity=(details.st_dev, details.st_ino))
            parent = SimpleNamespace(_ordinary=SimpleNamespace(children={}))
            worker = adapter._PoolWorker(parent, {"child_id": "worker-1"}, {}, None, None, 1)
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-production-login-required"):
                _ = worker.production_login_home
            parent._ordinary.children[worker.child_id] = selected
            self.assertEqual(worker.production_login_home, home)
            with self.assertRaises(AttributeError):
                worker.production_login_home = home
            home.rename(home.with_name("previous-login"))
            home.mkdir(mode=0o700)
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-production-login-custody-drift"):
                _ = worker.production_login_home

    def _prepare_workers(self, size, behaviors=(), *, calibrating=False, start_failures=()):
        root = self.enterContext(_fixture_root())
        plan, tasks, fixture = _fixture(root, size)
        parent = object.__new__(adapter._PoolParent)
        parent.plan, parent.limits, parent.workers, parent._started = plan, _Limits(size), {}, 0
        parent.fixture_root = fixture
        parent._ordinary = SimpleNamespace(selection=POOL_SELECTION, children={
            child["child_id"]: SimpleNamespace(worktree=fixture / task["worker_slot"])
            for child, task in zip(plan["children"], tasks)
        })
        parent.tasks = {child["child_id"]: task for child, task in zip(plan["children"], tasks)}
        parent.authority = {"mode": "callback-calibration" if calibrating else adapter._ORDINARY_MODE}
        parent.protected_roots, parent.host_inputs = (), {}
        parent.journal = TransactionJournal(root / "original.jsonl", plan["transaction_id"])
        parent.journal.append(event_type="static-readiness-accepted", state="PREPARED",
                              details={"plan_sha256": plan["plan_sha256"]}, now=datetime.now(timezone.utc))
        for event, state in (("complete-transaction-budget-reserved", "RESERVED"),
                             ("release-dependencies-accepted", "EVIDENCE_READY"), ("allocating-workers", "ALLOCATING")):
            parent.journal.append(event_type=event, state=state, details={}, now=datetime.now(timezone.utc))
        peer_types = {}
        for index, (child, task) in enumerate(zip(plan["children"], tasks)):
            child_id = child["child_id"]
            peer_types[child_id] = (task["completion_marker"], bool(index % 2),
                                    behaviors[index] if index < len(behaviors) else "")
        self.enterContext(patch.object(adapter._PoolParent, "require_effect", lambda selected: selected.limits.remaining()))
        self.enterContext(patch.object(host, "PoolWorkerContainment", _InertContainment))
        original = _InertContainment.__init__

        def initialize(owned, **kwargs):
            original(owned, **kwargs)
            owned.marker, owned.existing, owned.behavior = peer_types[owned.worker_id]

        self.enterContext(patch.object(_InertContainment, "__init__", initialize))
        self.addCleanup(self._cleanup_fixture, parent)
        for index, (child, task) in enumerate(zip(plan["children"], tasks)):
            if index in start_failures:
                with self.assertRaises(adapter.AppServerError):
                    self._start_worker(parent, fixture, root, child, task, index)
            else:
                self._start_worker(parent, fixture, root, child, task, index)
        return parent

    @staticmethod
    def _start_worker(parent, fixture, root, child, task, index):
        child_id = child["child_id"]
        scope = {"allocation_class": "worker", "child_id": child_id, "ordinal": index}
        identity = canonical_sha256({"transaction_id": parent.plan["transaction_id"], **scope})
        parent.journal.append(event_type="allocation-intent", state="ALLOCATING", now=datetime.now(timezone.utc),
                              details=dict(scope, allocation_id=identity, requested_model=POOL_SELECTION[0]))
        spool = root / f"spool-{index}"
        spool.mkdir()
        worker = adapter._PoolWorker(parent, child, task, fixture / task["worker_slot"], spool, index + 1)
        parent.workers[child_id] = worker
        worker.start()

    @staticmethod
    def _cleanup_fixture(parent):
        parent.limits.barrier.abort()
        parent.cleanup(monotonic() + 2)

    @staticmethod
    def _wait(predicate):
        cutoff = monotonic() + 3
        while not predicate():
            if monotonic() >= cutoff:
                raise TimeoutError("inert original pipe produced no expected result")
            sleep(.01)

    def test_startup_accepts_fixture_with_token_like_temp_name(self):
        def directory_with_token_like_name(*, dir, prefix, suffix):
            return tempfile.TemporaryDirectory(dir=dir, prefix=prefix + "ghp_", suffix=suffix)

        with patch("tests.ordinary_pool_test_helpers.TemporaryDirectory", side_effect=directory_with_token_like_name):
            parent = self._prepare_workers(1)

        worker, = parent.workers.values()
        self.assertIsNotNone(worker._startup)

    def test_two_original_pipes_join_distinct_workers_and_both_startup_shapes(self):
        parent = self._prepare_workers(2)
        first, second = parent.workers.values()
        self.assertIsNone(first._startup.startup_rollout_sha256)
        self.assertEqual(second._startup.startup_rollout_sha256, second._startup_prefix["boundary_sha256"])
        for worker in (first, second):
            self.assertEqual(parent._settlement(worker)["thread_profile"],
                             {"id": config.PROFILE, "owner_identity_sha256": worker.containment.owner_identity_sha256,
                              "widening_refused": True})
        for worker in (first, second):
            worker.start_turn()
        self._wait(lambda: all(worker.poll() for worker in parent.workers.values()))
        self.assertEqual({proof.request_id for proof in parent.limits.proofs.values()}, {71})
        self.assertEqual(len({proof.startup.connection_epoch_sha256 for proof in parent.limits.proofs.values()}), 2)
        for worker in (first, second):
            self.assertEqual((worker.worktree / worker.task["write_path"]).read_text(), worker.task["expected_utf8"])
            self.assertEqual(worker._result["tools"]["unexpected"], ("apply_patch",))
            self.assertEqual(worker._result["tools"]["registered_tools"], ("cwo_finite.write_selected_fixture",))
            call, = worker.wire.qualified_tool_evidence.calls.values()
            self.assertEqual((call.tool, call.arguments), ("write_selected_fixture", b"{}"))
            self.assertEqual(adapter._WorkerControl(worker, {}).check(), {"decision": "complete"})
            worker.archive()
            self.assertIsNotNone(worker._archived)
        self.assertTrue(parent.cleanup(monotonic() + 2))
        status = [kind for _, kind in parent.limits.rows]
        self.assertLess(max(index for index, kind in enumerate(status) if kind == "tool-debit"), status.index("writer-gate"))

    def test_terminal_token_telemetry_remains_in_the_archived_boundary(self):
        parent = self._prepare_workers(2, ("terminal-token-counters", "terminal-token-counters"))
        first, second = parent.workers.values()
        ledger = AggregateUsageLedger(list(parent.workers))

        def observe(control, sequence):
            evidence = control.evidence("inert-state")
            return ledger.observe(child_id=control.worker.child_id, child_state_sha256=evidence["state_sha256"],
                                  decision_sequence=sequence, cumulative_usage=evidence["usage"])

        controls = [adapter._WorkerControl(worker, {"state_file": "inert-state"}) for worker in (first, second)]
        first.start_turn()
        self.assertEqual(controls[0].check(), {"decision": "continue"})
        self.assertEqual(observe(controls[0], 1).aggregate["tokens"], zero_token_usage())
        second.start_turn()
        self._wait(lambda: all(worker.poll() for worker in (first, second)))

        for control, cached, reasoning in zip(controls, (0, 4), (0, 1), strict=True):
            worker = control.worker
            with self.subTest(child=worker.child_id):
                self.assertEqual(control.check(), {"decision": "complete"})
                terminal = worker._result["boundary"]
                expected = {"input": 9, "cached_input": cached, "output": 3, "reasoning": reasoning, "total": 12}
                self.assertEqual(terminal["token_snapshot"], expected)
                self.assertEqual(observe(control, 2).delta["tokens"], zero_token_usage())
                worker.archive()
                original = adapter.locate_unique_session(worker.spool, worker.thread_id)
                self.assertEqual(original.store, "archived_sessions")
                archived, _ = adapter._capture_rollout(original.path, worker.thread_id, baseline=terminal)
                self.assertEqual(archived["token_snapshot"], expected)
        usage = ledger.aggregate
        self.assertEqual((usage["tool_calls"], usage["mutations"]), (2, 2))
        self.assertGreater(usage["runtime_seconds"], 0)
        self.assertEqual(usage["tokens"], zero_token_usage())

    def test_original_writer_reobserves_a_split_rollout_append(self):
        parent = self._prepare_workers(2, ("split-rollout-append", "complete-rollout-append"))
        split, complete = parent.workers.values()
        capture = adapter.capture_boundary
        split_baselines, split_prefixes = [], []
        complete_baselines, complete_prefixes = [], []
        pieces = (REASONING_ROW[:5], b"", REASONING_ROW[5:18], REASONING_ROW[18:])

        def finish_after_partial(path, thread_id, *, baseline=None):
            if path == complete._rollout:
                complete_baselines.append(baseline)
                if len(complete_baselines) == 2:
                    self._append_complete_rollout_row(path)
            else:
                split_baselines.append(baseline)
            try:
                boundary, records = capture(path, thread_id, baseline=baseline)
            except adapter.NativeSessionPartialRecordError as failure:
                self.assertEqual((path, thread_id), (split._rollout, split.thread_id))
                self.assertNotIn(split.child_id, parent.limits.proofs)
                self.assertNotIn(split.child_id, parent.limits.debits)
                self.assertFalse((split.worktree / split.task["write_path"]).exists())
                self.assertEqual(adapter._WorkerControl(split, {}).check(), {"decision": "continue"})
                split_prefixes.append(failure.prefix)
                if len(split_prefixes) == 1:
                    self._finish_split_append(split)
                if piece := pieces[len(split_prefixes) - 1]:
                    with path.open("ab") as stream:
                        stream.write(piece)
                raise
            if path == complete._rollout and len(complete_baselines) <= 3:
                self.assertNotIn(complete.child_id, parent.limits.proofs)
                self.assertNotIn(complete.child_id, parent.limits.debits)
                self.assertFalse((complete.worktree / complete.task["write_path"]).exists())
                complete_prefixes.append({key: boundary[key] for key in ("byte_offset", "boundary_sha256")})
                if len(complete_baselines) != 2:
                    self._append_complete_rollout_row(path)
            return boundary, records

        with patch.object(adapter._runtime, "capture_boundary", finish_after_partial):
            split.start_turn()
            complete.start_turn()
            self._wait(lambda: any(worker.wire.transport_failure is not None for worker in (split, complete))
                       or all(worker.wire.terminal is not None for worker in (split, complete)))
        self.assertEqual(len(split_prefixes), 4)
        self.assertEqual(split_prefixes[1], split_prefixes[2])
        self.assertEqual(split_baselines, [split._startup_prefix, *split_prefixes])
        self.assertIsNone(split.wire.transport_failure)
        self.assertIsNone(complete.wire.transport_failure)
        self.assertEqual(complete_baselines, [complete._startup_prefix, *complete_prefixes])
        self.assertEqual(parent.limits.proofs.keys(), parent.workers.keys())
        self.assertEqual(parent.limits.debits, parent.workers.keys())
        for worker in (split, complete):
            self.assertIsNotNone(worker.poll())
            self.assertEqual((worker.worktree / worker.task["write_path"]).read_text(), worker.task["expected_utf8"])
            worker.archive()
        self.assertTrue(parent.cleanup(monotonic() + 2))

    def _finish_split_append(self, worker):
        (worker.spool / "finish-append").touch()
        self._wait(lambda: (worker.spool / "append-finished").exists())

    @staticmethod
    def _append_complete_rollout_row(path):
        with path.open("ab") as stream:
            stream.write(REASONING_ROW)

    def _assert_rollout_refusal(self, behavior, reason, captures, *, finish_split=False, edit=None,
                                first_capture=None, after_capture=None):
        parent = self._prepare_workers(2, (behavior,))
        worker = next(iter(parent.workers.values()))
        capture = adapter.capture_boundary
        observed = []

        def observe(path, thread_id, *, baseline=None):
            if not observed and first_capture is not None:
                first_capture(path)
            observed.append(path)
            try:
                result = capture(path, thread_id, baseline=baseline)
            except adapter.NativeSessionBoundaryError:
                if finish_split and len(observed) == 1:
                    self._finish_split_append(worker)
                    if edit is not None:
                        edit(path)
                raise
            if after_capture is not None:
                after_capture(path, worker, len(observed))
            return result

        with patch.object(adapter._runtime, "capture_boundary", observe):
            try:
                worker.start_turn()
            except adapter.AppServerError:
                self.assertIsNotNone(worker.wire.transport_failure)
            self._wait(lambda: worker.wire.transport_failure is not None)
        self.assertRegex(str(worker.wire.transport_failure), reason)
        self.assertEqual(observed, [worker._rollout] * captures)
        self.assertFalse(parent.limits.proofs)
        self.assertFalse(parent.limits.debits)
        self.assertFalse((worker.worktree / worker.task["write_path"]).exists())
        self._cleanup_fixture(parent)

    def test_writer_rechecks_a_persistent_rollout_tail_until_its_deadline(self):
        self._assert_rollout_observes_deadline("persistent-rollout-tail")

    def test_original_writer_rechecks_continuous_growth_until_its_deadline(self):
        self._assert_rollout_observes_deadline("complete-rollout-append")

    def _assert_rollout_observes_deadline(self, behavior):
        parent = self._prepare_workers(2, (behavior,))
        worker = next(iter(parent.workers.values()))
        capture = adapter.capture_boundary
        observations = []

        def append(path, thread_id, *, baseline=None):
            try:
                result = capture(path, thread_id, baseline=baseline)
                self._append_complete_rollout_row(path)
                return result
            finally:
                observations.append(path)
                if len(observations) == 3:
                    parent.limits.deadline = monotonic()

        with patch.object(adapter._runtime, "capture_boundary", append):
            worker.start_turn()
            self._wait(lambda: worker.wire.transport_failure is not None)
        self.assertRegex(str(worker.wire.transport_failure), "inert witness exceeded its deadline$")
        self.assertEqual(observations, [worker._rollout] * 3)
        self.assertFalse(parent.limits.proofs)
        self.assertFalse(parent.limits.debits)
        self.assertNotIn((worker.child_id, "writer-gate"), parent.limits.rows)
        self.assertFalse((worker.worktree / worker.task["write_path"]).exists())

    def test_writer_refuses_a_malformed_complete_record_without_a_recheck(self):
        self._assert_rollout_refusal("malformed-rollout-row", r"session record [0-9]+ is invalid$", 1)

    def _rewrite_rollout_prefix(self, path):
        with path.open("r+b") as stream:
            data = stream.read()
            self.assertIn(b"f" * 40, data)
            stream.seek(data.index(b"f" * 40))
            stream.write(b"e" * 40)

    def test_writer_refuses_a_changed_prefix_during_a_split_append(self):
        self._assert_rollout_refusal("split-rollout-append", "prefix was rewritten", 2,
                                     finish_split=True, edit=self._rewrite_rollout_prefix)

    @staticmethod
    def _replace_rollout_source(path):
        previous = path.rename(path.with_suffix(".previous"))
        path.touch(mode=0o600)
        path.write_bytes(previous.read_bytes())

    def test_writer_refuses_a_replaced_source_during_a_split_append(self):
        def append_again(path, _worker, _observation):
            self._append_complete_rollout_row(path)

        for after_capture in (None, append_again):
            with self.subTest(grows=after_capture is not None):
                self._assert_rollout_refusal("split-rollout-append", "callback-rollout-replaced$", 2,
                                             finish_split=True, edit=self._replace_rollout_source,
                                             after_capture=after_capture)

    def test_writer_refuses_rewrite_of_a_complete_append_read_in_the_same_observation(self):
        def rewrite_append(path, _worker, observation):
            if observation == 1:
                with path.open("r+b") as stream:
                    stream.seek(-len(REASONING_ROW), os.SEEK_END)
                    stream.write(REASONING_ROW.replace(b"agent_reasoning", b"other_reasoning"))

        self._assert_rollout_refusal("complete-rollout-append", "prefix was rewritten", 2,
                                     first_capture=self._append_complete_rollout_row, after_capture=rewrite_append)

    def test_writer_refuses_a_callback_revoked_during_a_growth_recheck(self):
        def revoke(path, worker, observation):
            if observation == 1:
                self._append_complete_rollout_row(path)
            else:
                worker.wire.requests.cancel_turn(worker.thread_id, worker.turn_id)

        self._assert_rollout_refusal("complete-rollout-append", "callback-no-longer-pending$", 2,
                                     after_capture=revoke)

    def test_writer_refuses_source_drift_at_the_first_partial_capture(self):
        self._assert_rollout_refusal("split-rollout-append", "active-rollout-source-drift$", 1,
                                     finish_split=True, first_capture=self._replace_rollout_source)

    def test_writer_refuses_a_durable_terminal_completed_by_the_split_append(self):
        self._assert_rollout_refusal("split-rollout-terminal", "callback-after-durable-terminal$", 2,
                                     finish_split=True)

    def test_writer_refuses_unstable_or_untrusted_complete_growth(self):
        def append(path, _worker):
            self._append_complete_rollout_row(path)

        def rewrite(path, _worker):
            stamp = path.stat()
            self._rewrite_rollout_prefix(path)
            os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000_000))

        def rewrite_and_grow(path, worker):
            rewrite(path, worker)
            append(path, worker)

        def replace_and_grow(path, worker):
            self._replace_rollout_source(path)
            append(path, worker)

        def malformed(path, _worker):
            with path.open("ab") as stream:
                stream.write(b'{invalid fixture record}\n')

        def terminal(path, worker):
            row = {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": worker.turn_id}}
            with path.open("ab") as stream:
                stream.write((json.dumps(row) + "\n").encode())

        cases = (
            ("equal-size rewrite", rewrite, "rollout-drift$", 1),
            ("rewrite plus growth", rewrite_and_grow, "prefix was rewritten", 2),
            ("replacement plus growth", replace_and_grow, "rollout-drift$", 1),
            ("malformed suffix", malformed, r"session record [0-9]+ is invalid$", 2),
            ("terminal suffix", terminal, "callback-after-durable-terminal$", 2),
        )
        for name, change, reason, captures in cases:
            with self.subTest(name=name):
                def mutate(path, worker, observation):
                    if observation == 1:
                        change(path, worker)

                self._assert_rollout_refusal("complete-rollout-append", reason, captures, after_capture=mutate)

    def test_bad_callback_never_reaches_the_barrier_or_writer(self):
        parent, worker = self._refused_writer("wrong-command")
        self.assertIn("writer-policy", str(worker.wire.transport_failure))
        self.assertEqual(parent.limits.debits, set())
        self.assertFalse((worker.worktree / worker.task["write_path"]).exists())

    def test_check_reports_active_while_original_writer_gate_is_locked(self):
        parent = self._prepare_workers(2)
        first, second = parent.workers.values()
        control = adapter._WorkerControl(first, {})
        gate_entered, allow_release = Event(), Event()
        authorize = parent.limits.authorize_writer

        def hold_gate(child, thread, turn, request, request_sha256, release):
            def held_release():
                if child == first.child_id:
                    gate_entered.set()
                    if not allow_release.wait(parent.limits.remaining()):
                        raise TimeoutError("writer gate did not resume")
                release()

            authorize(child, thread, turn, request, request_sha256, held_release)

        with patch.object(parent.limits, "authorize_writer", hold_gate), ThreadPoolExecutor(1) as pool:
            for worker in (first, second):
                worker.start_turn()
            self.assertTrue(gate_entered.wait(parent.limits.remaining()))
            try:
                self.assertTrue(first.wire.requests.lock.locked())
                check = pool.submit(control.check)
                self.assertEqual(check.result(timeout=MAX_CERTIFIED_CHECK_MS / 1000), {"decision": "continue"})
                self.assertFalse((first.worktree / first.task["write_path"]).exists())
                self.assertIsNone(first._result)
            finally:
                allow_release.set()
            self._wait(lambda: all(worker.poll() for worker in parent.workers.values()))
            self.assertTrue(first._writer_done)
            self.assertEqual(control.check(), {"decision": "complete"})

    def test_legacy_command_refuses_before_pending_or_debit(self):
        parent, worker = self._refused_writer("legacy-command")
        self.assertIn("Dynamic tool identity or fields differ", str(worker.wire.transport_failure))
        self.assertIsNone(worker.wire._pending)
        self.assertFalse(worker.wire.qualified_tool_evidence.calls)
        self.assertFalse(parent.limits.debits)
        self.assertFalse((worker.worktree / worker.task["write_path"]).exists())

    def _refused_writer(self, behavior):
        parent = self._prepare_workers(2, (behavior,))
        worker = next(iter(parent.workers.values()))
        try:
            worker.start_turn()
        except adapter.AppServerError:
            # An original callback refusal can race the waiting start caller.
            self.assertIsNotNone(worker.wire.transport_failure)
        self._wait(lambda: worker.wire.transport_failure is not None)
        return parent, worker

    def test_three_workers_park_original_callbacks_before_any_writes(self):
        parent = self._prepare_workers(3)
        for worker in parent.workers.values():
            worker.start_turn()
        self._wait(lambda: all(worker.poll() for worker in parent.workers.values()))
        rows = parent.limits.rows
        first_gate = next(index for index, (_, kind) in enumerate(rows) if kind == "writer-gate")
        self.assertEqual({child for child, kind in rows[:first_gate] if kind == "tool-debit"}, parent.workers.keys())
        for worker in parent.workers.values():
            worker.archive()
        self.assertTrue(parent.cleanup(monotonic() + 2))

    def _hard_stop_witness(self):
        parent = object.__new__(adapter._PoolParent)
        parent.authority = {"mode": "ordinary"}
        parent.limits, parent.workers = Mock(deadline=monotonic() + 5, _deadline_observed=False, _refusal=None), {}
        parent.limits._last_hash = None
        brokers = []
        peers = []
        for child_id in ("worker-1", "worker-2"):
            downstream, downstream_peer = socket.socketpair()
            upstream, upstream_peer = socket.socketpair()
            for stream in (downstream, downstream_peer, upstream, upstream_peer):
                self.addCleanup(stream.close)
            downstream_peer.settimeout(1)
            upstream_peer.settimeout(1)
            broker = ProviderBroker(Mock())
            self.addCleanup(broker.close)
            brokers.append(broker)
            self.assertTrue(broker._connections.start(downstream, lambda client: client.recv(1)))
            self.assertTrue(broker._connections.retain_upstream(downstream, upstream))
            peers.extend((downstream_peer, upstream_peer))
            containment = object.__new__(host.PoolWorkerContainment)
            containment.server = None
            lifetime = host._PoolLifetime(containment, "appserver", ())
            lifetime.provider_network = broker
            containment._appserver = lifetime
            worker = Mock(child_id=child_id, containment=containment, wire=None, _resources_closed=False,
                          _ordinary_stop=None, _active_ordinary_stop=None)
            worker._request_census.return_value = None
            parent.workers[child_id] = worker
        first, second = parent.workers.values()
        before_cleanup = []

        def observe_first_close(_cutoff):
            before_cleanup.append(tuple(peer.recv(1) for peer in peers))
            first._resources_closed = True
            return True

        def observe_second_close(_cutoff):
            second._resources_closed = True
            return True

        first.close.side_effect = observe_first_close
        second.close.side_effect = observe_second_close
        return parent, brokers, before_cleanup

    def test_hard_containment_revokes_every_broker_before_worker_cleanup(self):
        parent, _, before_cleanup = self._hard_stop_witness()

        self.assertEqual(parent.contain([], "run-deadline-expired", {}), {"all_contained": True})
        self.assertEqual(before_cleanup, [(b"",) * 4])

    def test_hard_deadline_revokes_every_broker_before_waiting_for_effect_lock(self):
        parent, brokers, before_cleanup = self._hard_stop_witness()
        limits = parent.limits = object.__new__(PoolQualificationRunLimits)
        limits._deadline, limits._condition, limits._refusal = monotonic() + 5, Condition(), None
        limits._deadline_observed = limits._closed = False
        for worker in parent.workers.values():
            worker._hard_stop_reason = None
        close_entered = Event()
        close_state = []
        close = limits._close

        def record_close_order():
            close_state.append((limits._closed, tuple(broker._connections.stopped.is_set() for broker in brokers)))
            close_entered.set()
            close()

        with patch.object(limits, "_close", side_effect=record_close_order), ThreadPoolExecutor(max_workers=1) as pool:
            with limits._condition:
                containment = pool.submit(parent.contain, [], "pool-qualification-run-deadline-expired", {})
                self.assertTrue(close_entered.wait(1))
                self.assertEqual(close_state, [(True, (True, True))])
                self.assertEqual(before_cleanup, [])
            self.assertEqual(containment.result(timeout=1), {"all_contained": True})
        self.assertEqual(before_cleanup, [(b"",) * 4])
        self.assertEqual({worker._hard_stop_reason for worker in parent.workers.values()}, {"hard-deadline"})

    def test_hard_containment_keeps_revoking_and_cleaning_up_when_one_revoke_fails(self):
        for settlement_failure in (None, RuntimeError("inert settlement failure")):
            with self.subTest(settlement_failure=settlement_failure):
                self._assert_hard_stop_retains_failures(settlement_failure)

    def _assert_hard_stop_retains_failures(self, settlement_failure):
        parent, brokers, before_cleanup = self._hard_stop_witness()
        failed_broker = brokers[0]._connections
        wake = failed_broker._on_revoke
        revoke_failure = OSError("inert broker wake failure")
        parent.workers["worker-2"].persist_accounting.side_effect = settlement_failure

        def failed_wake():
            wake()
            raise revoke_failure

        with patch.object(failed_broker, "_on_revoke", failed_wake), self.assertRaises(ExceptionGroup) as raised:
            parent.contain([], "run-deadline-expired", {})
        expected = (revoke_failure,) if settlement_failure is None else (revoke_failure, settlement_failure)
        self.assertEqual(raised.exception.exceptions, expected)
        self.assertIn("worker-1", revoke_failure.__notes__[0])
        self.assertEqual(before_cleanup, [(b"",) * 4])
        for worker in parent.workers.values():
            worker.close.assert_called_once()
            worker.persist_accounting.assert_called_once()

    def test_quarantined_productive_receipt_revokes_unsettled_workers_before_cleanup(self):
        parent, _, before_cleanup = self._hard_stop_witness()
        launched = {"pool_receipt": {"accepting": False, "pool_disposition": "quarantined"}}
        with patch.object(parent, "_settlement", return_value={}):
            validation = parent.validate(launched, {})
        self.assertFalse(validation["accepted"])
        self.assertEqual(before_cleanup, [(b"",) * 4])

    def test_hard_stop_attempts_every_revocation_when_usage_recording_fails(self):
        for protected in (False, True):
            with self.subTest(protected=protected):
                parent, brokers, before_cleanup = self._hard_stop_witness()
                failure = RuntimeError("inert usage recording failure")
                with (patch.object(parent, "_record_hard_stop_usage", side_effect=failure),
                      self.assertRaises(ExceptionGroup) as raised):
                    if protected:
                        revocations = tuple((worker, broker, broker.revoke)
                                            for worker, broker in zip(parent.workers.values(), brokers, strict=True))
                        parent._stop_protected_cohort(revocations)
                    else:
                        parent.contain([], "inert containment", {})
                self.assertEqual(raised.exception.exceptions, (failure,))
                if protected:
                    self.assertTrue(parent.cleanup(monotonic() + 2))
                self.assertEqual(before_cleanup, [(b"",) * 4])

    def test_active_failure_fallback_revokes_every_broker_after_unconfirmed_cleanup(self):
        parent, _, before_cleanup = self._hard_stop_witness()
        active = stage._ActiveRun(parent.limits, parent.cleanup, cleanup_confirmed=False)
        failure = RuntimeError("inert active run failure")

        stage._close_after_active_failure(active, Mock(), failure)

        self.assertTrue(active.cleanup_confirmed)
        self.assertEqual(before_cleanup, [(b"",) * 4])
        self.assertFalse(hasattr(failure, "__notes__"))

    def test_hard_stop_reports_original_signed_deadline_without_sampling_the_ledger_again(self):
        cases = (("transaction", "hard-deadline"), ("protected-clock", "hard-deadline"),
                 ("protected-refusal", "hard-deadline"), ("monotonic", "hard-deadline"),
                 ("unrelated", "hard-stop"), ("first-stop", "hard-stop"),
                 ("close-crosses-deadline", "hard-stop"))
        for source, reason in cases:
            with self.subTest(source=source):
                parent = object.__new__(adapter._PoolParent)
                limits = parent.limits = object.__new__(PoolQualificationRunLimits)
                clock = Mock(return_value=100.0)
                limits._allowance = SimpleNamespace(accounting=SimpleNamespace(
                    expires_at=100.0, ledger=SimpleNamespace(current_time=clock),
                ))
                deadline = monotonic() + 5
                limits._deadline, limits._condition, limits._refusal = deadline, Condition(), None
                limits._deadline_observed = False
                worker = adapter._PoolWorker(parent, {"child_id": "worker"}, {}, None, None, 1)
                peer = adapter._PoolWorker(parent, {"child_id": "peer"}, {}, None, None, 2)
                parent.workers = {member.child_id: member for member in (worker, peer)}
                worker.containment, worker.wire = Mock(), SimpleNamespace(terminal=None)
                worker.thread_id, worker.turn_id = "thread", "turn"
                tokens = {"input": 18, "cached_input": 0, "output": 3, "reasoning": 0, "total": 21}
                worker._wire_tokens = None if source == "monotonic" else tokens
                peer.wire = SimpleNamespace(terminal="completed")
                peer.thread_id, peer.turn_id, peer._wire_tokens = "peer-thread", "peer-turn", tokens
                peer._capture_usage()
                revoke = worker.containment.revoke_provider_network

                def settle(_cutoff):
                    self.assertTrue(revoke.called)
                    worker._capture_usage()
                    worker._resources_closed = True
                    return True

                def settle_peer(_cutoff):
                    peer._resources_closed = True
                    return True

                now = deadline if source == "monotonic" else deadline - 1

                def close_authority():
                    nonlocal now
                    if source == "close-crosses-deadline":
                        now = deadline
                    PoolQualificationRunLimits._close(limits)

                with (patch.object(stage, "monotonic", lambda: now),
                      patch.object(adapter._runtime, "monotonic", lambda: now),
                      patch.object(limits, "_close", side_effect=close_authority),
                      patch.object(worker, "close", side_effect=settle),
                      patch.object(peer, "close", side_effect=settle_peer)):
                    if source == "protected-clock":
                        with self.assertRaisesRegex(NativePoolTransactionError, "^pool-qualification-run-deadline-expired$"):
                            limits._time_left()
                        self.assertIsNone(limits._refusal)
                    if source == "protected-refusal":
                        with limits._condition, self.assertRaises(NativePoolTransactionError):
                            limits._refuse_effect("run-deadline-expired")
                    if source.startswith("protected") or source == "first-stop":
                        parent._stop_protected_cohort(((worker, worker.containment, revoke),))
                    cause = str(stage._qualification_error("run-deadline-expired"))
                    if source in {"monotonic", "unrelated", "close-crosses-deadline"}:
                        cause += ":unrelated"
                    if source == "protected-clock":
                        self.assertEqual(worker.accounting_observation()["usage"]["reason"], "hard-deadline")
                    self.assertEqual(parent.contain([], cause, {}), {"all_contained": True})
                    self.assertTrue(parent.cleanup(deadline, hard=True))
                self.assertEqual(clock.call_count, int(source == "protected-clock"))
                self.assertEqual(worker.accounting_observation()["usage"], {
                    "state": "incomplete", "tokens": worker._wire_tokens, "reason": reason,
                })
                self.assertEqual(peer.accounting_observation()["usage"], {
                    "state": "incomplete", "tokens": tokens, "reason": "terminal-counter-unobserved",
                })

    def test_cleanup_archives_unpolled_completions_and_attaches_every_worker_usage(self):
        parent = self._prepare_workers(3, ('terminal-token-counters', 'terminal-token-counters', 'mid-request-abort'))
        parent.limits.barrier = Barrier(2)
        first, second, aborted = parent.workers.values()
        for worker in (first, second, aborted):
            worker.start_turn()
        self._wait(lambda: first.wire.terminal == second.wire.terminal == 'completed')
        aborted.interrupt()
        self._wait(lambda: aborted.wire.terminal == 'interrupted')
        identities = {worker.child_id: adapter.locate_unique_session(worker.spool, worker.thread_id).source_identity_sha256
                      for worker in (first, second, aborted)}

        self.assertTrue(parent.cleanup(monotonic() + 2))
        for worker in (first, second, aborted):
            with self.subTest(child=worker.child_id):
                source = adapter.locate_unique_session(worker.spool, worker.thread_id)
                self.assertEqual((source.store, source.source_identity_sha256), ('archived_sessions', identities[worker.child_id]))
                usage = parent._settlement(worker)['usage']
                self.assertEqual(usage['state'], 'incomplete' if worker is aborted else 'complete')
                self.assertEqual(usage['tokens']['total'], 21 if worker is aborted else 12)
                self.assertEqual(usage['reason'], 'terminal-counter-unobserved' if worker is aborted else None)
        reports = {key: parent._settlement(worker) for key, worker in parent.workers.items()}
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertEqual({key: parent._settlement(worker) for key, worker in parent.workers.items()}, reports)

    def test_interrupted_worker_with_terminal_counter_keeps_exact_usage(self):
        parent = self._prepare_workers(1, ('terminal-counter-abort',))
        worker, = parent.workers.values()
        worker.start_turn()
        worker.interrupt()
        self._wait(lambda: worker.wire.terminal == 'interrupted')
        self.assertTrue(parent.cleanup(monotonic() + 2))
        usage = parent._settlement(worker)['usage']
        self.assertEqual((usage['state'], usage['tokens']['total'], usage['reason']), ('complete', 27, None))

    def test_drained_worker_usage_counts_towards_exact_pool_total(self):
        exact = {'usage': {'state': 'complete', 'tokens': {'total': 12}, 'reason': None}}
        drained = {'usage': {'state': 'drained', 'tokens': {'total': 33}, 'reason': None}}
        partial = {'usage': {'state': 'incomplete', 'tokens': {'total': 21}, 'reason': 'grace-expired'}}
        self.assertEqual(rollout_accounting.worker_token_summary([exact, drained]), {
            'state': 'complete', 'known_total_tokens': 45, 'workers': [exact, drained],
        })
        self.assertEqual(rollout_accounting.worker_token_summary([exact, drained, partial]), {
            'state': 'incomplete', 'known_total_tokens': 66, 'workers': [exact, drained, partial],
        })

    def test_interrupted_worker_with_only_a_postterminal_count_has_a_lower_bound(self):
        parent = self._prepare_workers(1, ('postterminal-count-only',))
        worker, = parent.workers.values()
        worker.start_turn()
        worker.interrupt()
        self._wait(lambda: worker.wire.terminal == 'interrupted')
        self.assertTrue(parent.cleanup(monotonic() + 2))
        usage = parent._settlement(worker)['usage']
        self.assertEqual((usage['state'], usage['tokens']['total'], usage['reason']),
                         ('incomplete', 21, 'terminal-counter-unobserved'))

    def test_failed_and_completed_turns_keep_terminal_and_preterminal_counters_distinct(self):
        parent = self._prepare_workers(2, ('failed-terminal-with-counter', 'preterminal-counter-only'))
        failed, completed = parent.workers.values()
        failed.start_turn()
        completed.start_turn()
        self._wait(lambda: failed.wire.terminal == 'failed' and completed.wire.terminal == 'completed')
        self.assertTrue(parent.cleanup(monotonic() + 2))
        first, second = (parent._settlement(worker) for worker in (failed, completed))
        self.assertEqual((first['task_completed'], first['archive_state']), (False, 'archived'))
        self.assertEqual((first['usage']['state'], first['usage']['tokens']['total']), ('complete', 9))
        self.assertEqual((second['task_completed'], second['archive_state']), (True, 'archived'))
        self.assertEqual((second['usage']['state'], second['usage']['tokens']['total'], second['usage']['reason']),
                         ('incomplete', 8, 'terminal-counter-unobserved'))

    def test_stock_final_response_usage_requires_its_bound_provider_record(self):
        parent = self._prepare_workers(3, ('stock-terminal-counters', 'stock-stale-terminal-counters',
                                           'stock-inconsistent-terminal-counters'))
        for worker in parent.workers.values():
            worker.start_turn()
        self._wait(lambda: all(worker.wire.terminal == 'completed' for worker in parent.workers.values()))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        first, second, third = (parent._settlement(worker)['usage'] for worker in parent.workers.values())
        self.assertEqual((first['state'], first['tokens']['total'], first['reason']), ('complete', 12, None))
        self.assertEqual((second['state'], second['tokens']['total'], second['reason']),
                         ('incomplete', 12, 'terminal-counter-unobserved'))
        self.assertEqual(third, second)

    def test_archived_provider_usage_requires_canonical_identities(self):
        behaviors = ('stock-conflicting-turn-usage', 'stock-conflicting-response-identity',
                     'stock-duplicate-response-identity')
        parent = self._prepare_workers(3, behaviors)
        for worker in parent.workers.values():
            worker.start_turn()
        self._wait(lambda: all(worker.wire.terminal == 'completed' for worker in parent.workers.values()))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        for behavior, worker in zip(behaviors, parent.workers.values(), strict=True):
            with self.subTest(behavior=behavior):
                observation = parent._settlement(worker)
                self.assertEqual(observation['archive_state'], 'archived')
                usage = observation['usage']
                self.assertEqual((usage['state'], usage['tokens']['total'], usage['reason']),
                                 ('incomplete', 12, 'terminal-counter-unobserved'))

    def test_archive_settlement_replaces_repeated_response_wire_bound_and_keeps_the_correction(self):
        parent = self._prepare_workers(1, ('mid-request-abort',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker._rollout.exists() and b'token_count' in worker._rollout.read_bytes())
        notification = {'threadId': worker.thread_id, 'turnId': worker.turn_id, 'tokenUsage': {'total': {
            'inputTokens': 40, 'cachedInputTokens': 0, 'outputTokens': 8, 'reasoningOutputTokens': 0, 'totalTokens': 48}}}
        worker.observe_token_usage(notification)
        worker._capture_usage()
        self.assertEqual(worker.accounting_observation()['usage']['tokens']['total'], 48)

        self._append_repeated_response(worker)
        worker.interrupt()
        self._wait(lambda: worker.wire.terminal == 'interrupted')
        self.assertTrue(parent.cleanup(monotonic() + 2))
        observation = parent._settlement(worker)
        self.assertEqual(observation['archive_state'], 'archived')
        expected = {'state': 'incomplete', 'reason': 'terminal-counter-unobserved',
                    'tokens': {'input': 20, 'cached_input': 0, 'output': 4, 'reasoning': 0, 'total': 24}}
        self.assertEqual(observation['usage'], expected)

        worker.observe_token_usage(notification)
        worker._capture_usage()
        self.assertEqual(worker.accounting_observation()['usage'], expected)
        worker._capture_usage(incomplete_reason='rollout-counter-unreadable')
        self.assertEqual(worker.accounting_observation()['usage'], {**expected, 'reason': 'rollout-counter-unreadable'})

    @staticmethod
    def _append_repeated_response(worker):
        first = {'input_tokens': 20, 'cached_input_tokens': 0, 'output_tokens': 4,
                 'reasoning_output_tokens': 0, 'total_tokens': 24}
        doubled = {key: value * 2 for key, value in first.items()}
        with worker._rollout.open('a', encoding='utf-8') as stream:
            for total in (first, doubled):
                provider = {'thread_id': worker.thread_id, 'session_id': worker.thread_id, 'turn_id': worker.turn_id,
                            'root_turn_id': worker.turn_id, 'response_id': 'same-response', 'usage': first,
                            'turn_token_usage': total, 'thread_token_usage': total}
                event = {'type': 'token_count', 'info': {'last_token_usage': first, 'total_token_usage': total}}
                stream.write(json.dumps({'type': 'token_usage_record', 'payload': provider}) + '\n')
                stream.write(json.dumps({'type': 'event_msg', 'payload': event}) + '\n')

    def test_transport_exit_retains_original_partial_rollout_and_exact_turn_wire_lower_bound(self):
        parent = self._prepare_workers(1, ('transport-exit-mid-request',))
        worker, = parent.workers.values()
        try:
            worker.start_turn()
        except adapter.AppServerError:
            # The reader may detect EOF before the caller receives its start reply.
            self.assertIsNotNone(worker.wire._wire_turn)
        self._wait(lambda: worker.wire.transport_failure is not None)
        self.assertIsNone(worker.wire.terminal)
        active = adapter.locate_unique_session(worker.spool, worker.thread_id)
        raw = active.path.read_bytes()
        self.assertTrue(raw.endswith(b'{"uncommitted":'))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        source = adapter.locate_unique_session(worker.spool, worker.thread_id)
        self.assertEqual((source.store, source.source_identity_sha256, source.path.read_bytes()),
                         ('archived_sessions', active.source_identity_sha256, raw))
        observation = parent._settlement(worker)
        self.assertFalse(observation['wire_settled'])
        self.assertEqual(observation['archive']['method'], 'contained-spool-retention')
        usage = observation['usage']
        self.assertEqual((usage['state'], usage['tokens']['total'], usage['reason']),
                         ('incomplete', 25, 'partial-rollout-tail'))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertEqual([row['observation'] for row in worker.containment.observations
                          if row['stage'] == 'rollout-settlement'],
                         [{**worker.accounting_observation(), 'archive': observation['archive']}])

    def test_missing_rollout_prevents_worker_settlement(self):
        parent = self._prepare_workers(1, ('mid-request-abort',))
        worker, = parent.workers.values()
        worker.start_turn()
        worker.interrupt()
        self._wait(lambda: worker.wire.terminal == 'interrupted')
        worker._rollout.unlink()
        self.assertFalse(parent.cleanup(monotonic() + 2))
        self.assertIsNone(parent._settlement(worker)['archive'])

    def test_unpinned_rollout_cannot_archive_opaque_or_wrong_session_bytes(self):
        for raw in (b'{opaque}\n', b'{"type":"session_meta","payload":{"id":"unrelated-thread"}}\n'):
            with self.subTest(raw=raw):
                parent = self._prepare_workers(1)
                worker, = parent.workers.values()
                self.assertIsNone(worker._startup_prefix)
                worker._rollout.parent.mkdir(exist_ok=True)
                worker._rollout.write_bytes(raw)
                self.assertFalse(parent.cleanup(monotonic() + 2))
                self.assertTrue(worker._resources_closed)
                self.assertIsNone(parent._settlement(worker)['archive'])
                self.assertEqual(worker._rollout.read_bytes(), raw)

    def test_archive_stamp_refuses_bytes_appended_after_its_captured_boundary(self):
        parent = self._prepare_workers(1, ('terminal-token-counters',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker.poll() is not None)
        capture = adapter._capture_rollout

        def append_after_capture(path, thread_id, **kwargs):
            captured = capture(path, thread_id, **kwargs)
            with path.open('ab') as stream:
                stream.write(b'{"type":"unrelated_telemetry"}\n')
            return captured

        with patch('cwo_core.supervision.registered_pool._capture_rollout', side_effect=append_after_capture):
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, 'archive-rollout-changed'):
                worker.archive()
        self.assertIsNone(worker._archived)
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertEqual(parent._settlement(worker)['archive']['method'], 'contained-spool-retention')

    def test_archive_accepts_intact_append_until_app_server_is_reaped(self):
        parent = self._prepare_workers(1, ('terminal-token-counters',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker.wire.terminal == 'completed')
        worker.archive()
        original = worker._archived
        source = adapter.locate_unique_session(worker.spool, worker.thread_id)
        with source.path.open('ab') as stream:
            stream.write(b'{"type":"unrelated_telemetry"}\n')
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertEqual(parent._settlement(worker)['archive'], original)
        self.assertTrue(parent._settlement(worker)['wire_settled'])

    def test_malformed_complete_tail_keeps_original_bytes_and_previous_lower_bound(self):
        parent = self._prepare_workers(1, ('malformed-rollout-counter-tail',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker._rollout.exists() and worker._rollout.read_bytes().endswith(b'{malformed complete record}\n'))
        raw = worker._rollout.read_bytes()
        self.assertTrue(parent.cleanup(monotonic() + 2))
        source = adapter.locate_unique_session(worker.spool, worker.thread_id)
        self.assertEqual((source.store, source.path.read_bytes()), ('archived_sessions', raw))
        usage = parent._settlement(worker)['usage']
        self.assertEqual((usage['state'], usage['tokens']['total'], usage['reason']), ('incomplete', 21, 'partial-rollout-tail'))

    def test_retired_archive_can_confirm_its_original_rename_after_sync_failure(self):
        parent = self._prepare_workers(1, ('mid-request-abort',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker._rollout.exists() and b'token_count' in worker._rollout.read_bytes())
        original = adapter.locate_unique_session(worker.spool, worker.thread_id).source_identity_sha256
        sync = rollout_accounting._sync_owned

        def refuse_first_archive_sync(path, *, directory=False):
            if not directory:
                raise OSError('fixture archive fsync failure after the original rename')
            return sync(path, directory=directory)

        with patch.object(rollout_accounting, '_sync_owned', side_effect=refuse_first_archive_sync):
            self.assertFalse(parent.cleanup(monotonic() + 2))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertTrue(parent.cleanup(monotonic() + 2))
        source = adapter.locate_unique_session(worker.spool, worker.thread_id)
        self.assertEqual((source.store, source.source_identity_sha256), ('archived_sessions', original))
        records = [row['observation'] for row in worker.containment.observations if row['stage'] == 'rollout-settlement']
        self.assertEqual([row['archive_state'] for row in records], ['unconfirmed', 'archived'])

    def test_started_worker_without_acknowledged_identity_retains_an_explicit_failure(self):
        parent = self._prepare_workers(1, ('exit-before-thread-start-response',), start_failures=(0,))
        worker, = parent.workers.values()
        self.assertEqual(parent.session_count(), 1)
        self.assertFalse(parent.cleanup(monotonic() + 2))
        cost, = parent.worker_accounting('productive')
        self.assertEqual(cost, {'worker_id': worker.child_id, 'phase': 'productive', 'session_id': None,
                                'archive_state': 'unconfirmed', 'archive_reason': 'thread-identity-unobserved',
                                'usage': {'state': 'incomplete', 'tokens': None, 'reason': 'turn-identity-unobserved'}})
        self.assertTrue(worker._resources_closed)
        record, = [row['observation'] for row in worker.containment.observations if row['stage'] == 'rollout-settlement']
        self.assertEqual(record, {**worker.accounting_observation(), 'archive': None})

    def test_concurrent_repeated_close_archives_only_once(self):
        parent = self._prepare_workers(1, ('terminal-token-counters',))
        worker, = parent.workers.values()
        worker.start_turn()
        self._wait(lambda: worker.wire.terminal == 'completed')
        with patch.object(worker.wire, 'archive_thread', wraps=worker.wire.archive_thread) as archive:
            with ThreadPoolExecutor(max_workers=2) as pool:
                cutoff = monotonic() + 2
                closes = [pool.submit(worker.close, cutoff) for _ in range(2)]
                self.assertTrue(all(close.result() for close in closes))
            archive.assert_called_once_with(worker.thread_id)
        self.assertTrue(parent.cleanup(monotonic() + 2))
        self.assertEqual(parent._settlement(worker)['usage']['tokens']['total'], 12)
        source = adapter.locate_unique_session(worker.spool, worker.thread_id)
        source.path.unlink()
        self.assertFalse(parent.cleanup(monotonic() + 2))
        self.assertFalse(parent.cleanup(monotonic() + 2))
        archive_records = [row['observation'] for row in worker.containment.observations if row['stage'] == 'rollout-settlement']
        self.assertEqual([row['archive_state'] for row in archive_records], ['archived', 'unconfirmed'])
        self.assertEqual(archive_records[-1]['archive_reason'], 'verified-archive-no-longer-present')

    def test_original_rollout_replacement_refuses_after_charge_before_write(self):
        parent = self._prepare_workers(2, ("replace-rollout",))
        first, second = parent.workers.values()
        first.start_turn()
        second.start_turn()
        self._wait(lambda: first.wire.transport_failure is not None and second.poll() is not None)
        self.assertIn("writer-gate-custody-drift", str(first.wire.transport_failure))
        self.assertFalse((first.worktree / first.task["write_path"]).exists())
        self.assertTrue((second.worktree / second.task["write_path"]).exists())

    def test_archive_acknowledgement_without_archive_effect_refuses(self):
        parent = self._prepare_workers(2, ("no-archive-move",))
        first, second = parent.workers.values()
        first.start_turn()
        second.start_turn()
        self._wait(lambda: first.poll() is not None and second.poll() is not None)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "archive-did-not-preserve"):
            first.archive()
        self.assertIsNone(first._archived)

    def test_one_wrong_fixture_result_is_a_child_local_control_decision(self):
        parent = self._prepare_workers(2, ("wrong-marker",))
        first, second = parent.workers.values()
        for worker in (first, second):
            worker.start_turn()
        self._wait(lambda: all(worker.poll() for worker in parent.workers.values()))
        self.assertEqual(adapter._WorkerControl(first, {}).check(), {"decision": "interrupt"})
        self.assertEqual(adapter._WorkerControl(second, {}).check(), {"decision": "complete"})
        for worker in (first, second):
            self.assertIsNone(worker.wire.transport_failure)
            worker.archive()
        self.assertTrue(parent.cleanup(monotonic() + 2))

    def _calibration_writer_refused(self, worker):
        self.assertTrue(worker.parent.calibration_only)
        wire = worker.wire
        if wire is None or worker.turn_id is None:
            return False
        with wire.requests.lock:
            pending = wire._pending
            if pending is None:
                return False
            identity = wire._identity(pending.params)
            evidence = wire.qualified_tool_evidence
            call = evidence.calls.get(identity)
            refusal = adapter._transport.POOL_CALIBRATION_REFUSAL.decode("utf-8")
            return (identity[:2] == (worker.thread_id, worker.turn_id) and call is not None
                    and call.reply == (False, refusal) and evidence.completion(identity) == "committed")

    def test_calibration_refuses_writer_then_interrupts_and_archives_original_turn(self):
        parent = self._prepare_workers(2, ("calibration", "calibration"), calibrating=True)
        workers = tuple(parent.workers.values())
        controls = self._bind_calibration_fixture(parent, workers)
        for key, control in controls.items():
            worker = parent.workers[key]
            control.arm(state_file=control.contract["state_file"], control_turn_id=control.contract["control_turn_id"])
            started = control.send_input(agent_id=worker.thread_id, message=worker.task["prompt"])
            control.mark_dispatched(**started)
        self._wait(lambda: all(self._calibration_writer_refused(worker) for worker in workers))
        self.assertFalse(parent.limits.proofs)
        self.assertFalse(parent.limits.debits)
        self.assertTrue(all(not (worker.worktree / worker.task["write_path"]).exists() for worker in workers))
        for control in controls.values():
            worker = control.worker
            self.assertEqual(control.check(), {"decision": "continue"})
            control.interrupt()
            self._wait(lambda: worker.wire.terminal == "interrupted")
            self.assertEqual(control.check(), {"decision": "complete"})
            control.finalize(control_action="interrupt-confirmed")
            self.assertEqual(control.close(), {"ack": "closed"})
            self.assertIsNotNone(worker._archived)
            self.assertIsNone(worker.wire.transport_failure)

    def _bind_calibration_fixture(self, parent, workers):
        parent.control_root = workers[0].spool.parent / "control"
        parent.control_root.mkdir()
        parent.children = {worker.child_id: worker.child for worker in workers}
        parent.controls = {}
        render = [{"child_id": worker.child_id, "control_turn_id": f"fixture-turn-{index}",
                   "state_file": str(parent.control_root / f"state-{index}.json"),
                   "control_contract_file": str(parent.control_root / f"contract-{index}.json")}
                  for index, worker in enumerate(workers)]
        parent.authority.update(render_request={"children": render}, initial_states={key: {} for key in parent.children})
        allocations = [{"child_id": worker.child_id, "session_id": worker.thread_id} for worker in workers]
        with patch.object(parent, "_verify_artifacts") as verify:
            controls = parent.bind_calibration_controls(parent.plan, allocations, {})
            verify.assert_called_once_with()
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "admitted-startup-set-drift"):
                parent.bind_calibration_controls(parent.plan, allocations, {})
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "calibration-cannot-bind-productive-launch"):
            parent.bind_admitted_launch(parent.plan, allocations, {})
        return controls

    def test_final_phase_is_required(self):
        parent = self._prepare_workers(2, ("missing-marker-phase", "wrong-marker-phase"))
        for worker in parent.workers.values():
            worker.start_turn()
        self._wait(lambda: all(worker.wire.terminal == "completed" for worker in parent.workers.values()))
        for worker in parent.workers.values():
            self.assertIsNone(worker.wire.transport_failure)
            self.assertIsNone(worker.wire.marker)
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "completion-marker-drift"):
                adapter._WorkerControl(worker, {}).check()

    def test_factory_refuses_unprotected_admission_and_has_no_hook_parameters(self):
        with _fixture_root() as root:
            plan, tasks, fixture = _fixture(root, 2)
            authority = root / "records" / "authority.json"
            authority.parent.mkdir()
            values = dict.fromkeys(adapter._AUTHORITY_FIELDS)
            values.update(scope=adapter._ORDINARY_SCOPE, mode="callback-calibration",
                          fixture_root=str(fixture), control_root=str(root / "control"),
                          journal_path=str(root / "control" / "run.jsonl"), beads={"directory": str(root),
                              "database": str(root / "disposable.db"), "actor": "qualification"},
                          spools={c["child_id"]: str(root / f"custody-{i}" / "spool") for i, c in enumerate(plan["children"])})
            (root / "control").mkdir()
            for spool in values["spools"].values():
                Path(spool).mkdir(parents=True, mode=0o700)
            plan = self._seal_authority(plan, authority, values)
            with self.assertRaisesRegex(NativePoolTransactionError, "original-ordinary-approval-required"):
                adapter.build_pool_qualification_runtime(plan, authority_path=authority, admission={})
            ordinary = SimpleNamespace(model=POOL_SELECTION[0], selection=POOL_SELECTION, single_worker=False)
            with patch("cwo_core.supervision.registered_pool_approval.require_ordinary_custody"):
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-admission-required"):
                    adapter.build_pool_qualification_runtime(plan, authority_path=authority, admission={}, ordinary=ordinary)
            with (patch("cwo_core.supervision.registered_pool_approval.require_ordinary_custody"),
                  patch.object(adapter._runtime, "_check_admission"), patch.object(host, "PoolWorkerContainment") as spawn):
                ordinary.project = root / "project"
                ordinary.integration_root = fixture
                ordinary.ledger = SimpleNamespace(root=root / "ledger")
                ordinary.lease_registry_path = root / "leases.json"
                ordinary.children = {child["child_id"]: SimpleNamespace(worktree=fixture / task["worker_slot"])
                                     for child, task in zip(plan["children"], tasks)}
                fixture_admission = SimpleNamespace(receipt={})
                with patch("cwo_core.native_pool_qualification_tasks.ordinary_pool_tasks", return_value={
                    child["child_id"]: task for child, task in zip(plan["children"], tasks)
                }):
                    self._assert_ordinary_runtime_bindings(plan, authority, values, fixture_admission, ordinary, spawn)

    def _assert_ordinary_runtime_bindings(self, plan, authority, values, fixture_admission, ordinary, spawn):
        factory = adapter.build_pool_qualification_runtime
        substitute = Mock(wraps=factory)
        with self.assertRaisesRegex(NativePoolTransactionError, "registered-factory-required"):
            stage.select_contained_pool_runtime(plan, substitute, ordinary=ordinary)
        substitute.assert_not_called()
        selection = stage.select_contained_pool_runtime(plan, factory, authority_path=authority,
                                                        admission=fixture_admission, ordinary=ordinary)
        runtime, bind, close = selection.runtime, selection.bind_limits, selection.cleanup
        parent = runtime.prepare.__self__
        run = stage.make_pool_qualification_run(plan, selection, journal_path=parent.journal.path,
                                               fixture_root=parent.fixture_root)
        for field in ("bind_limits", "cleanup"):
            with patch.object(stage, "_reserve_run") as reserve:
                with self.assertRaisesRegex(NativePoolTransactionError, "contained-runtime-hooks-mismatch"):
                    stage._accounted_run(replace(run, **{field: Mock()}), runtime, None, {})
                reserve.assert_not_called()
        self.assertIs(type(runtime), TransactionRuntime)
        self.assertIs(runtime.prepare.__self__, bind.__self__)
        self.assertIs(bind.__self__, close.__self__)
        self.assertEqual(runtime.trusted_session_count(), 0)
        self.assertEqual(list(Path(values["control_root"]).iterdir()), [])
        spawn.assert_not_called()
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-stage-mode-drift"):
            bind(object.__new__(PoolQualificationRunLimits))
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "calibration-capability-attachment-refused"):
            adapter.build_pool_qualification_runtime(plan, authority_path=authority, admission=fixture_admission, ordinary=ordinary,
                capability=object.__new__(ConnectedPoolCallbackCapability))
        authority.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "protected-artifact-drift"):
            adapter.build_pool_qualification_runtime(plan, authority_path=authority, admission=fixture_admission, ordinary=ordinary)
        self._assert_productive_capability_refusals(plan, authority, values, fixture_admission, ordinary)

    @staticmethod
    def _seal_authority(plan, path, values):
        path.write_text(json.dumps(values), encoding="utf-8")
        path.chmod(0o600)
        return seal_transaction_plan({**plan, "authority_sha256": sha256(path.read_bytes()).hexdigest()})

    def _assert_productive_capability_refusals(self, plan, authority, values, admission, ordinary):
        values = {**values, "mode": adapter._ORDINARY_MODE, "capability_opportunity_sha256": "c" * 64}
        productive_plan = self._seal_authority(plan, authority, values)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-connected-capability-required"):
            adapter.build_pool_qualification_runtime(productive_plan, authority_path=authority, admission=admission, ordinary=ordinary,
                capability={"receipt_sha256": "b" * 64})
        with self.assertRaisesRegex(CallbackCalibrationError, "original-connected-capability-required"):
            adapter.build_pool_qualification_runtime(productive_plan, authority_path=authority, admission=admission, ordinary=ordinary,
                capability=object.__new__(ConnectedPoolCallbackCapability))
        raw_plan = self._seal_authority(plan, authority, {**values, "capability_receipt": {}})
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "invalid-qualification-authority"):
            adapter.build_pool_qualification_runtime(raw_plan, authority_path=authority, admission=admission, ordinary=ordinary)

    def test_transport_eof_after_retirement_has_no_observation(self):
        parent = self._prepare_workers(2)
        self.assertFalse(parent.cleanup(monotonic() + 2))
        first, second = parent.workers.values()
        self.assertEqual(parent._settlement(first)['archive_reason'], 'original-rollout-unavailable')
        self.assertEqual(parent._settlement(second)['archive_state'], 'archived')
        for worker in parent.workers.values():
            wire = worker.wire
            self.assertIsNone(wire.transport_failure)
            self.assertTrue(wire._retiring.is_set())
            failure = EOFError("fixture retired transport")
            wire._fail_transport(failure, source="protocol-read")
            self.assertIs(wire.transport_failure, failure)
            self.assertIsNone(wire.take_transport_failure_observation())


class PatchCallbackTests(unittest.TestCase):
    def test_only_patch_thread_registers_diff_schema(self):
        def schema(*, patch_mode, whole_file=False):
            selectors = config.thread_start_selectors(Path("/checkout"), POOL_SELECTION, patch_mode=patch_mode,
                                                       whole_file=whole_file)
            namespace, = selectors["dynamicTools"]
            tool, = namespace["tools"]
            self.assertEqual((namespace["name"], tool["name"]), (config.FINITE_TOOL_NAMESPACE, config.WRITER_TOOL))
            return tool["inputSchema"]

        self.assertEqual(schema(patch_mode=False), {
            "type": "object", "properties": {}, "additionalProperties": False,
        })
        self.assertEqual(schema(patch_mode=True), {
            "type": "object", "properties": {"diff": {"type": "string", "minLength": 1,
                                                      "maxLength": config.MAX_WORKER_DIFF_BYTES}},
            "required": ["diff"], "additionalProperties": False,
        })
        self.assertEqual(schema(patch_mode=True, whole_file=True), {
            "type": "object", "properties": {"content": {"type": "string", "maxLength": config.MAX_WORKER_PATCH_BYTES}},
            "required": ["content"], "additionalProperties": False,
        })

    @staticmethod
    def _callback_wire(arguments, *, current, patch_mode):
        wire = object.__new__(adapter._WorkerWire)
        task = {"expected_utf8": None, "patch_preimage_sha256": "a" * 64} if patch_mode else {"expected_utf8": "fixed"}
        wire.factory = adapter._PoolWorker(None, {"child_id": "worker"}, task, None, None, 1)
        wire._items, wire._pending, wire.transport_failure = {}, None, None
        wire._transport_failure_lock, wire._transport_failure_observation = Lock(), None
        wire._retiring, wire._wire_turn, wire.connection_epoch_sha256 = Event(), ("thread", "turn", 3), "b" * 64
        wire.requests = adapter.RegisteredServerRequests(wire)
        wire.qualified_tool_evidence = adapter.QualifiedToolEvidence(wire)
        scope = {"threadId": "thread", "turnId": "turn"}
        binding = {"namespace": config.FINITE_TOOL_NAMESPACE, "tool": config.WRITER_TOOL}
        item = {"id": "call", "type": "dynamicToolCall", "status": "inProgress", **binding, "arguments": current}
        notice = {"method": "item/started", "params": {**scope, "item": item}}
        request = {"id": 71, "method": "item/tool/call", "params": {
            **scope, **binding, "callId": "call", "arguments": arguments,
        }}
        frames = [(json.dumps(message, ensure_ascii=True) + "\n").encode() for message in (notice, request)]
        wire.process = SimpleNamespace(stdout=frames, poll=lambda: None)
        lines = wire._protocol_lines()
        next(lines)
        wire._observe_notification(notice)
        next(lines)
        return wire, request, frames[1]

    def _ordinary_stop_fixture(self, *, defer_wire=False):
        wire, request, _ = self._callback_wire({}, current={}, patch_mode=False)
        worker = wire.factory
        parent = object.__new__(adapter._PoolParent)
        parent.authority, parent.plan = {"mode": "ordinary"}, {"transaction_id": "transaction"}
        parent._ordinary_stop_grace_seconds = None
        parent.receipt, parent.workers = {"reservation_sha256": "reservation"}, {worker.child_id: worker}
        parent.limits = SimpleNamespace(deadline=monotonic() + 10, remaining=lambda: 10, _seconds_left=lambda: 10, _turns={"worker": "turn"},
                                        _tools={("worker", 71): True}, _writer_releases={("worker", 71)},
                                        _tools_released=True, _deadline_observed=False, _refusal=None,
                                        _provisional_withdrawal=None, _provisional_arrivals=set(), _condition=Condition())
        parent.require_effect = Mock()
        worker.parent, worker.wire = parent, wire
        worker.thread_id, worker.turn_id, wire.thread_id = "thread", "turn", "thread"
        worker._turn_ready.set()
        wire.terminal, wire.marker = None, None
        pending = wire._take_writer(request)
        owner = Mock()
        owner.census = adapter._runtime.RegisteredRequestCensus(hard_deadline=parent.limits.deadline)
        owner.roster_size = 0
        wire.lifetime = SimpleNamespace(_ending=False, process=wire.process, provider_network=owner)
        authorization = adapter._PoolWriterAuthorization(worker, pending, object())
        worker.containment = SimpleNamespace(_appserver=wire.lifetime, _call=SimpleNamespace(authorize=authorization))
        worker.containment._writer = SimpleNamespace(factory=worker.containment, gate_released=True, contained=True,
                                                     termination_recorded=True)
        worker._writer_done = True
        coordinator = object.__new__(NativePoolCoordinator)
        coordinator.child_ids, coordinator._ordinary_grace, coordinator._ordinary_preemptions = (worker.child_id,), {}, {}
        coordinator.control_file = None
        coordinator._ordinary_withdrawal_poll = None
        coordinator._deferred_ordinary_withdrawals = {}
        coordinator.contract = {"pool_id": "pool", "pool_epoch": "epoch", "contract_sha256": "contract"}
        coordinator.pool_callbacks = {"read_child_evidence": parent._child_evidence}
        coordinator._admission_reservation = parent.receipt.copy()
        coordinator.progress = Mock(return_value={"status": "draining", "state": {"active_children": [worker.child_id]}})
        if defer_wire:
            return coordinator, worker, owner, request

        destination = self._bind_writer_reply_pipe(wire)
        os.set_blocking(wire.process.stdin.descriptor, False)
        wire._sent, wire._replies, wire._response_ids = {}, {}, set()
        wire._wire_turn, wire._request_id = None, 3
        wire._bind_original_admission_epoch(wire.connection_epoch_sha256)
        self.assertIsNotNone(parent.bind_withdrawal_eligibility(coordinator))
        callback_ingress = wire._ingress
        wire._sent.update({"thread/start": (2, "thread-frame"), "turn/start": (3, "turn-frame")})
        self._observe_original_frame(wire, {"id": 2, "result": {"thread": {"id": "thread"}}})
        self._observe_original_frame(wire, {"id": 3, "result": {"turn": {"id": "turn", "status": "inProgress", "items": []}}})
        wire._ingress = callback_ingress

        def begin_seal(cutoff):
            owner.census.seal(cutoff)
            wire.begin_request_admission_seal(cutoff)

        def poll_seal():
            acknowledged = wire.poll_request_admission_seal()
            if acknowledged is not None:
                return acknowledged
            payload = json.loads(os.read(destination, 4096))
            self.assertEqual(payload["method"], "turn/requestAdmission/seal")
            self._observe_original_ack(wire, owner.roster_size)
            return wire.poll_request_admission_seal()

        owner.begin_seal.side_effect = begin_seal
        owner.poll_seal.side_effect = poll_seal
        return parent._ordinary_stop_controller(coordinator, worker, owner), worker, owner, request

    @staticmethod
    def _observe_original_frame(wire, message):
        raw = (json.dumps(message) + "\n").encode()
        message = adapter._transport._registered_protocol().decode_protocol_frame(raw)
        with wire._condition:
            classified = wire._classify_ingress(message)
            wire._ingress = classified, sha256(raw).hexdigest()
            if "method" in message:
                wire._receive_method(message)
            else:
                wire._observe_response(message, wire._ingress[1])

    @staticmethod
    def _original_receipt_metadata(wire, size):
        admission = wire._original_admission
        return {**admission.request_scope, "sealRequestId": admission.request_id,
                "cutoff": size, "capacityRefused": False, "hardStop": None}

    def _observe_original_ack(self, wire, size):
        metadata = self._original_receipt_metadata(wire, size)
        self._observe_original_frame(wire, {"id": metadata["sealRequestId"], "result": metadata})

    def _observe_original_receipts(self, wire, *completed, size=None):
        metadata = self._original_receipt_metadata(wire, len(completed) if size is None else size)
        attempts = [{"sequence": sequence, "status": "completed", "responseId": response_id, "usage": usage}
                    for sequence, (response_id, usage) in enumerate(completed, 1)]
        self._observe_original_frame(wire, {"method": "turn/requestAdmission/terminalReceipts",
            "params": {**metadata, "firstSequence": 1, "lastChunk": len(attempts) == metadata["cutoff"],
                       "attempts": attempts}})

    def _observe_original_terminal(self, wire, *, status="failed"):
        self._observe_original_frame(wire, {"method": "turn/completed", "params": {
            "threadId": "thread", "turnId": "turn", "turn": {"id": "turn", "status": status},
        }})

    def _apply_ordinary_stop(self, controller, decision):
        cutoff = controller.apply(decision, controller.worker, controller.owner)
        acknowledgement = controller.poll_acknowledgement()
        self.assertEqual(acknowledgement, cutoff)
        self.assertTrue(controller.commit_acknowledgement(acknowledgement))
        return cutoff

    @staticmethod
    def _send_stop_writer_reply(worker, request, *, committed=True):
        wire = worker.wire
        response = wire._callback_response(wire._pending, b"original writer output", True)
        evidence = wire.qualified_tool_evidence
        with wire.requests.lock:
            call = evidence.begin_reply(request, response, worker.limits.deadline)
            evidence.finish_reply(call, committed)
        return response

    @staticmethod
    def _observe_stop_writer_completion(worker, request, response):
        params = request["params"]
        item = {"id": params["callId"], "type": "dynamicToolCall", "status": "completed",
                **{key: params[key] for key in ("namespace", "tool", "arguments")}, **response["result"]}
        worker.wire._observe_notification({"method": "item/completed", "params": {
            "threadId": "thread", "turnId": "turn", "item": item,
        }})

    def _acknowledge_stop_writer(self, worker, request):
        self._observe_stop_writer_completion(worker, request, self._send_stop_writer_reply(worker, request))

    @staticmethod
    def _observe_wire_usage(wire, tokens, *, thread_id="thread", turn_id="turn"):
        wire._observe_notification({"method": "thread/tokenUsage/updated", "params": {
            "threadId": thread_id, "turnId": turn_id, "tokenUsage": {"total": {
                "inputTokens": tokens["input"], "cachedInputTokens": tokens["cached_input"],
                "outputTokens": tokens["output"], "reasoningOutputTokens": tokens["reasoning"],
                "totalTokens": tokens["total"],
            }},
        }})

    def test_ordinary_withdrawal_uses_only_bounded_private_host_grace(self):
        cases = (
            (None, 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":0.001}', 0o600, 0.001),
            (b'{"ordinary_stop_grace_seconds":0.5}', 0o600, 0.5),
            (b'{"ordinary_stop_grace_seconds":30}', 0o600, 30.0),
            (b'{"ordinary_stop_grace_seconds":30.01}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":0.0001}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":0}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":true}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":"0.5"}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":NaN}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":0.5,"ordinary_stop_grace_seconds":1}', 0o600, 3.0),
            (b'{"ordinary_stop_grace_seconds":0.5}', 0o644, 3.0),
            (b'{"ordinary_stop_grace_seconds":0.5}', None, 3.0),
        )
        for contents, mode, grace in cases:
            with self.subTest(contents=contents, mode=mode), tempfile.TemporaryDirectory() as root:
                state_root = Path(root)
                setting = state_root / "pool-stop.json"
                if contents is not None:
                    source = setting if mode is not None else state_root / "linked-setting.json"
                    source.write_bytes(contents)
                    source.chmod(mode if mode is not None else 0o600)
                    if mode is None:
                        setting.symlink_to(source)
                controller, worker, owner, request = self._ordinary_stop_fixture()
                worker.containment.host_records = HostRecordStore.for_tests(state_root)
                self._acknowledge_stop_writer(worker, request)
                now = monotonic()
                # This test checks grace configuration while exercising the original seal.
                with (patch.object(owner.census, "_clock", return_value=now),
                      patch.object(adapter._runtime, "monotonic", return_value=now),
                      patch.object(adapter._transport.time, "monotonic", return_value=now)):
                    cutoff = worker.parent.withdraw_worker(controller.coordinator, worker.child_id)
                    self.assertEqual(cutoff, min(now + grace, worker.limits.deadline - .25))
                    if mode is None:
                        setting.unlink()
                    setting.write_bytes(b'{"ordinary_stop_grace_seconds":1}')
                    setting.chmod(0o600)
                    self.assertEqual(
                        worker.parent.withdraw_worker(controller.coordinator, worker.child_id), cutoff,
                    )
                owner.begin_seal.assert_called_once_with(cutoff)

    def test_ordinary_stop_requires_exact_settled_writer_and_retains_observation(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        wire = worker.wire
        with self.assertRaisesRegex(OrdinaryWithdrawalUnavailable, "original-writer-busy"):
            controller.decide(grace_seconds=2)
        owner.begin_seal.assert_not_called()
        self._acknowledge_stop_writer(worker, request)
        with patch.object(worker.containment._writer, "gate_released", False):
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-writer-unsettled"):
                controller.decide(grace_seconds=2)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "invalid-grace"):
            controller.decide(grace_seconds=31)
        decision = controller.decide(grace_seconds=20)
        self.assertLessEqual(decision.cutoff, worker.limits.deadline - .25)
        self.assertIs(controller.decide(grace_seconds=1), decision)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-decision-required"):
            controller.apply(replace(decision), worker, owner)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-request-owner-required"):
            controller.apply(decision, worker, Mock())
        with patch.dict(controller.coordinator.contract, {"pool_epoch": "different"}):
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "binding-drift"):
                controller.apply(decision, worker, owner)
        with patch.object(owner, "census", adapter._runtime.RegisteredRequestCensus(hard_deadline=worker.limits.deadline)):
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "binding-drift"):
                controller.apply(decision, worker, owner)
        owner.begin_seal.assert_not_called()
        self.assertEqual(self._apply_ordinary_stop(controller, decision), decision.cutoff)
        self.assertEqual(controller.apply(decision, worker, owner), decision.cutoff)
        owner.begin_seal.assert_called_once_with(decision.cutoff)
        self.assertEqual(owner.census.sealed_cutoff, decision.cutoff)
        owner.revoke.assert_not_called()
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "effects-closed"):
            worker.start_turn()
        with wire.requests.lock:
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "effects-closed"):
                wire._require_pending(wire._pending)
        self.assertIsNone(wire.requests.cancelled_turn)
        scope = {"threadId": "thread", "turnId": "turn"}
        marker = {"id": "marker", "type": "agentMessage", "phase": "final_answer", "text": "same turn"}
        wire._observe_notification({"method": "item/started", "params": {**scope, "item": marker}})
        wire._observe_notification({"method": "item/completed", "params": {**scope, "item": marker}})
        tokens = {"input": 30, "cached_input": 0, "output": 3, "reasoning": 0, "total": 33}
        self._observe_wire_usage(wire, tokens)
        wire._observe_notification({"method": "turn/completed", "params": {**scope, "turn": {"id": "turn", "status": "completed"}}})
        self._observe_wire_usage(wire, dict(tokens, output=20, total=50))
        self.assertEqual((wire.marker, wire.terminal, wire.ordinary_stop_wire_counter), ("same turn", "completed", tokens))
        self.assertLessEqual(wire.terminal_observed_at, monotonic())

    def test_ordinary_stop_preserves_protected_refusal_for_wrong_owner_or_malformed_capability(self):
        controller, worker, _, _ = self._ordinary_stop_fixture()
        worker._ordinary_stop = None
        malformed = SimpleNamespace(revoke=Mock())
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-request-owner-required") as error:
            worker.parent._ordinary_stop_controller(controller.coordinator, worker, malformed)
        self.assertNotIsInstance(error.exception, OrdinaryWithdrawalUnavailable)
        for capability, reason in (({"begin_seal": None}, "owner"),
                                   ({"begin_seal": Mock(), "poll_seal": None}, "owner"),
                                   ({"begin_seal": Mock(), "poll_seal": Mock(), "census": None}, "census")):
            with self.subTest(capability=capability):
                malformed = SimpleNamespace(revoke=Mock(), **capability)
                with (patch.object(worker.wire.lifetime, "provider_network", malformed),
                      self.assertRaisesRegex(adapter.PoolQualificationAdapterError, f"original-request-{reason}-required") as error):
                    worker.parent._ordinary_stop_controller(controller.coordinator, worker, malformed)
                self.assertNotIsInstance(error.exception, OrdinaryWithdrawalUnavailable)
                malformed.revoke.assert_not_called()

    def test_ordinary_stop_treats_an_original_released_writer_as_busy(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        coordinator = controller.coordinator
        writer = worker.containment._writer
        authorization = worker.containment._call.authorize
        key = worker.child_id, request["id"]
        worker._writer_done, worker._writer_authorization = False, authorization
        worker.limits._tools_released = True
        worker.limits._tools[key] = False
        writer.contained = writer.termination_recorded = False
        writer.awaiting_writer_release = lambda: False

        with self.assertRaisesRegex(OrdinaryWithdrawalUnavailable, "original-writer-busy"):
            controller.decide()

        children = (worker.child_id, "peer")
        coordinator._state = {"status": "running", "active_children": list(children)}
        coordinator._progress = {child_id: {"phase": "waiting"} for child_id in children}
        coordinator._protected_fault = False
        coordinator._ordinary_withdrawal_poll = Mock(side_effect=[worker.child_id, "peer", None, None, None])
        coordinator._ordinary_withdrawal = Mock(side_effect=lambda _, child: controller.decide() if child == worker.child_id else 1.0)
        coordinator._poll_ordinary_withdrawal()
        coordinator._ordinary_withdrawal.assert_called_once_with(coordinator, worker.child_id)
        coordinator._ordinary_withdrawal_poll.assert_called_once_with(frozenset(children))
        self.assertFalse(coordinator._protected_fault)
        self.assertTrue(all(progress["phase"] == "waiting" for progress in coordinator._progress.values()))
        self.assertEqual(coordinator._ordinary_grace, {})
        self.assertIsNone(controller.decision)
        owner.begin_seal.assert_not_called()
        owner.revoke.assert_not_called()

        for invalid_state, reason in (
            (patch.object(worker.limits, "_writer_releases", set()), "original-writer-unsettled"),
            (patch.object(worker.wire, "transport_failure", RuntimeError("original wire failed")),
             "worker-wire-no-longer-available"),
        ):
            with invalid_state:
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, reason) as failure:
                    controller.decide()
                self.assertNotIsInstance(failure.exception, OrdinaryWithdrawalUnavailable)

        coordinator._poll_ordinary_withdrawal()
        coordinator._ordinary_withdrawal.assert_called_with(coordinator, "peer")
        worker._writer_done, worker._writer_authorization = True, None
        worker.limits._tools[key] = True
        writer.contained = writer.termination_recorded = True
        coordinator._poll_ordinary_withdrawal()
        self.assertEqual(coordinator._ordinary_withdrawal.call_count, 2)

        self._acknowledge_stop_writer(worker, request)
        coordinator._poll_ordinary_withdrawal()
        coordinator._ordinary_withdrawal.assert_called_with(coordinator, worker.child_id)
        self.assertIsNotNone(controller.decision)
        coordinator._poll_ordinary_withdrawal()
        self.assertEqual(coordinator._ordinary_withdrawal.call_count, 3)

    def test_ordinary_stop_waits_for_original_writer_reply_after_retirement(self):
        for debit_acknowledged in (False, True):
            with self.subTest(debit_acknowledged=debit_acknowledged):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                coordinator = controller.coordinator
                child_id = worker.child_id
                key = child_id, request["id"]
                worker._writer_done = worker.limits._tools[key] = debit_acknowledged
                coordinator._state = {"status": "running", "active_children": [child_id]}
                coordinator._progress = {child_id: {"phase": "waiting"}}
                coordinator._protected_fault = False
                coordinator._ordinary_withdrawal_poll = Mock(side_effect=[child_id, None, None, None])

                def withdraw(_, selected):
                    self.assertEqual(selected, child_id)
                    return controller.apply(controller.decide(), worker, owner)

                coordinator._ordinary_withdrawal = Mock(side_effect=withdraw)
                coordinator._poll_ordinary_withdrawal()
                self.assertIn(child_id, coordinator._deferred_ordinary_withdrawals)
                self.assertIsNone(controller.decision)
                owner.begin_seal.assert_not_called()
                owner.revoke.assert_not_called()

                worker._writer_done = worker.limits._tools[key] = True
                response = self._send_stop_writer_reply(worker, request)
                coordinator._poll_ordinary_withdrawal()
                self.assertEqual(coordinator._ordinary_withdrawal.call_count, 1)
                owner.begin_seal.assert_not_called()

                self._observe_stop_writer_completion(worker, request, response)
                coordinator._poll_ordinary_withdrawal()
                coordinator._poll_ordinary_withdrawal()
                self.assertEqual(coordinator._ordinary_withdrawal.call_count, 2)
                self.assertEqual(coordinator._deferred_ordinary_withdrawals, {})
                self.assertFalse(controller.applied)
                controller.commit_acknowledgement(controller.poll_acknowledgement())
                self.assertTrue(controller.applied)
                owner.begin_seal.assert_called_once_with(controller.decision.cutoff)
                owner.revoke.assert_not_called()

    def test_ordinary_stop_refuses_contradictory_retired_writer_reply(self):
        for receipt_fault in ("failed-reply", "foreign-request", "missing-termination", "missing-release"):
            with self.subTest(receipt_fault=receipt_fault):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                if receipt_fault == "failed-reply":
                    self._send_stop_writer_reply(worker, request, committed=False)
                elif receipt_fault == "foreign-request":
                    identity = worker.wire._identity(request["params"])
                    worker.wire.qualified_tool_evidence.calls[identity].request_sha256 = "a" * 64
                elif receipt_fault == "missing-termination":
                    worker.containment._writer.termination_recorded = False
                else:
                    worker.limits._writer_releases.clear()

                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-writer-unsettled") as failure:
                    controller.decide()
                self.assertNotIsInstance(failure.exception, OrdinaryWithdrawalUnavailable)
                owner.begin_seal.assert_not_called()

    @staticmethod
    def _reset_stop_writer_effect(worker):
        worker.containment._writer = worker.containment._call = None
        worker._writer_done = worker.limits._tools_released = False
        worker.limits._tools.clear()
        worker.limits._writer_releases.clear()

    def test_ordinary_stop_queues_original_callback_before_writer_attestation(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        coordinator = controller.coordinator
        child_id = worker.child_id
        key = child_id, request["id"]
        containment = worker.containment
        writer, call = containment._writer, containment._call
        self._reset_stop_writer_effect(worker)
        coordinator._state = {"status": "running", "active_children": [child_id]}
        coordinator._progress = {child_id: {"phase": "waiting"}}
        coordinator._protected_fault = False
        coordinator._ordinary_withdrawal_poll = Mock(side_effect=[child_id, None, None, None, None])
        coordinator._ordinary_withdrawal = Mock(side_effect=lambda *_: controller.apply(controller.decide(), worker, owner))

        coordinator._poll_ordinary_withdrawal()
        self.assertIn(child_id, coordinator._deferred_ordinary_withdrawals)
        self.assertIsNone(controller.decision)
        owner.begin_seal.assert_not_called()

        worker.limits._tools[key] = False
        coordinator._poll_ordinary_withdrawal()
        worker.limits._tools_released = True
        worker._writer_authorization = call.authorize
        containment._call = call
        writer.gate_released = writer.contained = writer.termination_recorded = False
        writer.awaiting_writer_release = lambda: False
        containment._writer = writer
        coordinator._poll_ordinary_withdrawal()
        self.assertEqual(coordinator._ordinary_withdrawal.call_count, 1)
        owner.begin_seal.assert_not_called()

        writer.awaiting_writer_release = lambda: True
        coordinator._poll_ordinary_withdrawal()
        coordinator._poll_ordinary_withdrawal()
        self.assertEqual(coordinator._ordinary_withdrawal.call_count, 2)
        self.assertFalse(controller.applied)
        owner.begin_seal.assert_called_once_with(controller.decision.cutoff)
        with worker.wire.requests.lock:
            self.assertTrue(controller.withholds_writer(worker.wire._pending))
        controller.commit_acknowledgement(controller.poll_acknowledgement())
        self.assertTrue(controller.applied)
        self.assertFalse(writer.gate_released)
        owner.revoke.assert_not_called()

    def test_ordinary_stop_renews_unused_decision_if_writer_releases_before_apply(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        containment = worker.containment
        writer, call = containment._writer, containment._call
        key = worker.child_id, request["id"]
        worker._writer_done = False
        worker._writer_authorization = call.authorize
        worker.limits._tools[key] = False
        worker.limits._writer_releases.clear()
        writer.gate_released = writer.contained = writer.termination_recorded = False
        writer.awaiting_writer_release = lambda: not writer.gate_released
        now = monotonic()
        with patch.object(adapter._runtime, "monotonic", return_value=now):
            original = controller.decide(grace_seconds=1)
            worker.limits._writer_releases.add(key)
            writer.gate_released = True
            with self.assertRaisesRegex(OrdinaryWithdrawalUnavailable, "original-writer-busy"):
                controller.apply(original, worker, owner)
        owner.begin_seal.assert_not_called()
        self.assertIsNone(controller.decision)
        self.assertIsNone(worker.wire._ordinary_stop)

        worker._writer_done, worker._writer_authorization = True, None
        worker.limits._tools[key] = True
        writer.contained = writer.termination_recorded = True
        self._acknowledge_stop_writer(worker, request)
        with patch.object(adapter._runtime, "monotonic", return_value=now + 2):
            renewed = controller.decide(grace_seconds=1)
            self.assertIsNot(renewed, original)
            self.assertEqual(renewed.cutoff, now + 3)
            self.assertEqual(self._apply_ordinary_stop(controller, renewed), renewed.cutoff)
            self.assertEqual(controller.apply(renewed, worker, owner), renewed.cutoff)
        owner.begin_seal.assert_called_once_with(renewed.cutoff)
        owner.revoke.assert_not_called()

    def test_expired_tentative_withdrawal_leaves_the_scheduler_runnable(self):
        for expire_during_registration in (False, True):
            with self.subTest(expire_during_registration=expire_during_registration):
                self._check_expired_tentative_withdrawal(expire_during_registration)

    def _check_expired_tentative_withdrawal(self, expire_during_registration):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        coordinator, child_id = controller.coordinator, worker.child_id
        coordinator._state = {"status": "running", "active_children": [child_id]}
        coordinator._progress = {child_id: {"phase": "waiting"}}
        coordinator._protected_fault = False
        coordinator._ordinary_withdrawal = worker.parent.withdraw_worker
        grace = worker.parent._ordinary_stop_grace_seconds = .001
        now = monotonic()
        with (_pool_test_directory() as state,
              open_withdrawal_receipts(Path(state), pool_id="pool", approval_sha256="approval",
                  transaction_id="transaction", pool_epoch="epoch", contract_sha256="contract",
                  child_ids=(child_id, "peer")) as poll,
              patch.object(adapter._runtime, "monotonic", return_value=now) as clock,
              patch.object(adapter._transport.time, "monotonic", side_effect=clock),
              patch.object(adapter._runtime, "Timer") as timer):
            active = frozenset({child_id})
            coordinator._ordinary_withdrawal_poll = poll
            self.assertIsNone(poll(active))
            publish_withdrawal(Path(state), pool_id="pool", approval_sha256="approval", child_id=child_id)
            tentative = controller.decide(grace_seconds=grace)
            if not expire_during_registration:
                clock.return_value = tentative.cutoff
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-request-owner-required"):
                controller.apply(tentative, worker, Mock())
            self.assertIs(controller.decision, tentative)

            register_grace = coordinator._register_ordinary_grace

            def register_and_advance_time(*args, **kwargs):
                register_grace(*args, **kwargs)
                clock.return_value = tentative.cutoff

            with patch.object(coordinator, "_register_ordinary_grace", side_effect=(
                    register_and_advance_time if expire_during_registration else register_grace)):
                self.assertFalse(coordinator._poll_ordinary_withdrawal())
            self.assertIsNone(poll(active))
            self.assertIsNone(controller.decision)
            self.assertIsNone(worker.wire._ordinary_stop)
            self.assertIsNone(worker.wire._original_admission.cutoff)
            self.assertIsNone(owner.census.sealed_cutoff)
            self.assertEqual(coordinator._ordinary_grace, {})
            self.assertEqual(coordinator._ordinary_preemptions, {})
            owner.begin_seal.assert_not_called()
            owner.revoke.assert_not_called()
            timer.assert_not_called()

            self.assertFalse(coordinator._poll_ordinary_withdrawal())
            renewed = controller.decision
            self.assertIsNotNone(renewed)
            self.assertIsNot(renewed, tentative)
            self.assertEqual(renewed.cutoff, tentative.cutoff + grace)
            self.assertTrue(controller.latched)
            owner.begin_seal.assert_called_once_with(renewed.cutoff)
            clock.return_value = renewed.cutoff
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "ordinary-stop-grace-expired") as failure:
                controller.apply(renewed, worker, owner)
            self.assertNotIsInstance(failure.exception, OrdinaryWithdrawalUnavailable)
            self.assertIs(controller.decision, renewed)

    def test_grace_elapsing_after_latch_settles_only_the_selected_worker(self):
        for boundary in ("cutoff", "timer", "retiring-wire", "hard-stop"):
            with self.subTest(boundary=boundary):
                self._check_grace_elapsing_after_latch(boundary)

    def _check_grace_elapsing_after_latch(self, boundary):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        coordinator, child_id = controller.coordinator, worker.child_id
        coordinator._protected_fault = False
        coordinator._state = {"status": "running", "active_children": [child_id]}
        coordinator._progress = {child_id: {"phase": "waiting"}}
        coordinator._ordinary_withdrawal_poll = Mock(side_effect=[child_id, None])
        coordinator._ordinary_withdrawal = worker.parent.withdraw_worker
        coordinator._interrupt_expired_withdrawal = Mock(side_effect=lambda _: owner.revoke.assert_called_once_with())
        worker.parent._ordinary_stop_grace_seconds = .001

        def elapse(cutoff):
            self.assertTrue(controller.latched)
            clock.return_value = cutoff
            if boundary == "timer":
                clock.return_value += .001
                controller._revoke_at_cutoff(cutoff)
                self.assertEqual(owner.census.sealed_cutoff, cutoff)
            elif boundary == "retiring-wire":
                worker.wire._retiring.set()
            elif boundary == "hard-stop":
                controller.preempt()

        with (patch.object(adapter._runtime, "monotonic", return_value=monotonic()) as clock,
              patch.object(adapter._transport.time, "monotonic", side_effect=clock),
              patch.object(owner.census, "_clock", side_effect=clock),
              patch.object(controller, "_arm_grace_timer", side_effect=elapse)):
            if boundary in {"retiring-wire", "hard-stop"}:
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-admission-seal-binding"):
                    coordinator._poll_ordinary_withdrawal()
                self.assertEqual(owner.census.readiness(), "hard-stop")
                coordinator._interrupt_expired_withdrawal.assert_not_called()
                return

            self.assertFalse(coordinator._poll_ordinary_withdrawal())
            decision = controller.decision
            self.assertIs(worker.wire._ordinary_stop, decision)
            self.assertEqual(owner.census.sealed_cutoff, decision.cutoff)
            self.assertEqual(worker.wire._original_admission.cutoff, decision.cutoff)
            self.assertIsNone(worker.wire.poll_request_admission_seal())
            self.assertNotIn(adapter._transport._REQUEST_ADMISSION_SEAL, worker.wire._sent)
            self.assertIn(child_id, coordinator._ordinary_grace)
            self.assertFalse(coordinator._deferred_ordinary_withdrawals)
            coordinator.pool_callbacks["monotonic_ns"] = lambda: int(clock.return_value * 1_000_000_000) + 1
            coordinator._expire_ordinary_grace()
            self.assertEqual(owner.census.readiness(), "grace-expired")
            self.assertIs(controller.decision, decision)
            coordinator._interrupt_expired_withdrawal.assert_called_once_with(child_id)

    def test_interleaved_stop_fences_record_the_first_reason_in_the_census(self):
        for first, second in (("hard-stop", "grace-expired"), ("grace-expired", "hard-stop")):
            with self.subTest(first=first):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                decision = controller.decide(grace_seconds=5)
                with patch.object(adapter._runtime, "Timer"):
                    controller.apply(decision, worker, owner)
                first_fence, second_attempt = Event(), Event()
                preempt, lock = owner.census.preempt, worker.wire._transport_failure_lock

                def wait_for_competitor(reason):
                    if not first_fence.is_set():
                        self.assertFalse(worker.wire._original_seal_authorized(decision.cutoff))
                        self.assertEqual(worker.wire._original_seal_authorized(decision.cutoff, recording=True),
                                         first == "grace-expired")
                        first_fence.set()
                        self.assertTrue(second_attempt.wait(1))
                    preempt(reason)

                def enter_fence():
                    if first_fence.is_set():
                        second_attempt.set()
                    return lock.__enter__()

                with (patch.object(owner.census, "preempt", side_effect=wait_for_competitor),
                      patch.object(worker.wire, "_transport_failure_lock", autospec=True) as fence,
                      ThreadPoolExecutor(max_workers=2) as pool):
                    fence.__enter__.side_effect = enter_fence
                    fence.__exit__.side_effect = lock.__exit__
                    first_result = pool.submit(controller.fence, first)
                    self.assertTrue(first_fence.wait(1))
                    second_result = pool.submit(controller.fence, second)
                    first_result.result(timeout=1)
                    second_result.result(timeout=1)
                self.assertEqual(controller._revocation_reason, first)
                self.assertEqual(owner.census.readiness(), first)
                self.assertEqual(owner.census.sealed_cutoff, decision.cutoff)
                self.assertIs(worker.wire._ordinary_stop, decision)

    def test_stops_share_first_reason_when_census_observes_grace_expiry(self):
        for expiry_first in (True, False):
            with self.subTest(expiry_first=expiry_first):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                lock = worker.wire._transport_failure_lock

                @contextmanager
                def elapse_after_wire_fence():
                    with lock:
                        yield
                    clock.return_value = decision.cutoff
                    owner.census.readiness()

                with (patch.object(adapter._runtime, "Timer"),
                      patch.object(adapter._runtime, "monotonic", return_value=monotonic()) as clock,
                      patch.object(owner.census, "_clock", side_effect=clock)):
                    decision = controller.decide(grace_seconds=5)
                    controller.apply(decision, worker, owner)
                    if expiry_first:
                        clock.return_value = decision.cutoff
                        self.assertEqual(owner.census.readiness(), "grace-expired")
                    with patch.object(worker.wire, "_transport_failure_lock", elapse_after_wire_fence()):
                        controller.preempt(reason="hard-stop")
                    worker._capture_drained_usage()
                expected = "grace-expired" if expiry_first else "hard-stop"
                self.assertEqual(worker.accounting_observation()["usage"]["reason"], expected)
                self.assertEqual(owner.census.readiness(), expected)
                self.assertEqual(controller._revocation_reason, expected)
                owner.revoke.assert_called_once_with()

    def test_seal_frame_validation_preserves_cutoff_and_integrity(self):
        for boundary in ("current", "expired", "expired-with-frame-drift"):
            with self.subTest(boundary=boundary):
                self._check_seal_frame_cutoff(boundary)

    def _check_seal_frame_cutoff(self, boundary):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        coordinator, wire = controller.coordinator, worker.wire
        coordinator._protected_fault = False
        coordinator._interrupt_expired_withdrawal = Mock(side_effect=lambda _: owner.revoke.assert_called_once_with())
        owner.poll_seal.side_effect = wire.poll_request_admission_seal
        check_frame = wire._checked_write_frame
        seal = adapter._transport._REQUEST_ADMISSION_SEAL

        def check_at_boundary(binding, frame, deadline, method):
            self.assertEqual(method, seal)
            if boundary != "current":
                clock.return_value = decision.cutoff
            if boundary == "expired-with-frame-drift":
                frame += b" "
            return check_frame(binding, frame, deadline, method)

        with (patch.object(adapter._runtime, "monotonic", return_value=monotonic()) as clock,
              patch.object(adapter._transport.time, "monotonic", side_effect=clock),
              patch.object(adapter._runtime, "Timer"),
              patch.object(wire, "_checked_write_frame", side_effect=check_at_boundary)):
            decision = controller.decide(grace_seconds=5)
            controller.apply(decision, worker, owner)
            coordinator.pool_callbacks["monotonic_ns"] = lambda: int(clock.return_value * 1_000_000_000) + 1

            if boundary == "expired-with-frame-drift":
                with self.assertRaisesRegex(adapter._transport.OutboundRefused, "prepared frame differs"):
                    coordinator._poll_ordinary_acknowledgements()
                owner.revoke.assert_called_once_with()
                self.assertEqual(owner.census.readiness(), "hard-stop")
                coordinator._interrupt_expired_withdrawal.assert_not_called()
                self.assertNotIn(seal, wire._sent)
                return

            self.assertFalse(coordinator._poll_ordinary_acknowledgements())
            self.assertIsNone(wire.transport_failure)
            self.assertIs(controller.decision, decision)
            if boundary == "current":
                self.assertIn(seal, wire._sent)
                owner.revoke.assert_not_called()
                coordinator._interrupt_expired_withdrawal.assert_not_called()
            else:
                self.assertNotIn(seal, wire._sent)
                self.assertEqual(owner.census.readiness(), "grace-expired")
                coordinator._interrupt_expired_withdrawal.assert_called_once_with(worker.child_id)

    def test_ordinary_stop_refuses_contradictory_preparation(self):
        for contradiction in ("foreign-request", "foreign-debit", "foreign-writer"):
            with self.subTest(contradiction=contradiction):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._reset_stop_writer_effect(worker)
                if contradiction == "foreign-request":
                    identity = worker.wire._identity(request["params"])
                    worker.wire.qualified_tool_evidence.calls[identity].request_sha256 = "a" * 64
                elif contradiction == "foreign-debit":
                    worker.limits._tools[worker.child_id, 72] = False
                else:
                    worker.containment._writer = SimpleNamespace(factory=object())

                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-writer-unsettled") as failure:
                    controller.decide()
                self.assertNotIsInstance(failure.exception, OrdinaryWithdrawalUnavailable)
                owner.begin_seal.assert_not_called()

    def test_ordinary_stop_revalidates_queued_writer_after_hard_control_check(self):
        controller, worker, owner, _ = self._ordinary_stop_fixture()
        self._reset_stop_writer_effect(worker)
        coordinator = controller.coordinator
        child_id = worker.child_id
        coordinator._state = {"status": "running", "active_children": [child_id]}
        coordinator._progress = {child_id: {"phase": "waiting"}}
        coordinator._protected_fault = False
        coordinator._ordinary_withdrawal_poll = Mock(side_effect=[child_id, None, None])
        coordinator._ordinary_withdrawal = Mock(side_effect=lambda *_: controller.apply(controller.decide(), worker, owner))

        coordinator._poll_ordinary_withdrawal()
        worker.wire._pending = replace(worker.wire._pending)
        with patch.object(coordinator, "_interrupt_for_control_request", return_value=True):
            self.assertTrue(coordinator._poll_ordinary_withdrawal())
        self.assertEqual(coordinator._ordinary_withdrawal.call_count, 1)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-writer-unsettled"):
            coordinator._poll_ordinary_withdrawal()
        owner.begin_seal.assert_not_called()

    def test_ordinary_stop_revokes_on_request_fence_failure(self):
        for phase in ("begin", "poll", "commit"):
            with self.subTest(phase=phase):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                decision = controller.decide(grace_seconds=2)
                error = RuntimeError("request fence failed")
                if phase == "begin":
                    owner.begin_seal.side_effect = error
                elif phase == "poll":
                    owner.poll_seal.side_effect = error
                else:
                    owner.poll_seal.side_effect = lambda: decision.cutoff + 1
                with self.assertRaisesRegex((RuntimeError, adapter.PoolQualificationAdapterError),
                                            "request fence failed|request-cutoff-drift"):
                    controller.apply(decision, worker, owner)
                    controller.commit_acknowledgement(controller.poll_acknowledgement())
                self.assertFalse(controller.applied)
                self.assertIs(worker.wire._ordinary_stop, decision)
                owner.revoke.assert_called_once_with()
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "effects-closed"):
                    controller.apply(decision, worker, owner)
                owner.begin_seal.assert_called_once_with(decision.cutoff)

    def test_failed_provisional_ack_revokes_cohort_before_waiting_for_effect_lock(self):
        controller, worker, owner, _ = self._ordinary_stop_fixture()
        parent, limits = worker.parent, worker.limits
        self._reset_stop_writer_effect(worker)
        limits._provisional_arrivals.add(worker.child_id)
        limits._provisional_cohort_ready = lambda: False
        limits._closed = False
        limits._latch_protected_stop = MethodType(PoolQualificationRunLimits._latch_protected_stop, limits)
        limits._close_locked = MethodType(PoolQualificationRunLimits._close_locked, limits)
        decision = controller.decide(grace_seconds=5)
        controller.apply(decision, worker, owner)
        self.assertTrue(worker._withdrew_provisional_writer())
        failure = OrdinaryWithdrawalUnavailable("inert owner acknowledgement failure")
        owner.poll_seal.side_effect = failure
        peers = [Mock(child_id=child_id, wire=None, _resources_closed=False, _hard_stop_reason=None,
                      _active_ordinary_stop=None) for child_id in ("peer-1", "peer-2")]
        parent.workers.update((peer.child_id, peer) for peer in peers)
        close_entered = Event()
        close_state = []

        def close_authority():
            revocations = tuple(peer.containment.revoke_provider_network.call_count for peer in peers)
            close_state.append((limits._closed, owner.revoke.call_count, revocations))
            close_entered.set()
            PoolQualificationRunLimits._close(limits)

        def settle_workers(_cutoff):
            for member in parent.workers.values():
                member._resources_closed = True
            return True

        def poll_then_contain():
            try:
                controller.coordinator._poll_ordinary_acknowledgements()
            except adapter.PoolQualificationAdapterError as error:
                parent.runtime().contain(tuple(parent.workers), str(error), {})
                raise

        limits._close = close_authority
        with patch.object(parent, "cleanup", side_effect=settle_workers), ThreadPoolExecutor(max_workers=1) as pool:
            with limits._condition:
                hard_stop = pool.submit(poll_then_contain)
                self.assertTrue(close_entered.wait(1))
                self.assertEqual(close_state, [(True, 1, (1, 1))])
            with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "ordinary-stop-owner-seal-failed") as raised:
                hard_stop.result(timeout=1)
        self.assertIs(raised.exception.__cause__, failure)
        self.assertTrue(all(member._resources_closed for member in parent.workers.values()))

    def test_ordinary_stop_revokes_when_owner_reports_an_unsealed_cutoff(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide(grace_seconds=2)
        owner.begin_seal.side_effect = None
        owner.begin_seal.return_value = None
        owner.poll_seal.side_effect = lambda: decision.cutoff

        self.assertEqual(controller.apply(decision, worker, owner), decision.cutoff)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "request-census-cutoff-drift"):
            controller.commit_acknowledgement(controller.poll_acknowledgement())

        owner.begin_seal.assert_called_once_with(decision.cutoff)
        owner.revoke.assert_called_once_with()
        self.assertIsNone(worker.wire._original_admission.cutoff)
        self.assertEqual(controller.coordinator._ordinary_grace, {})
        self.assertFalse(controller.applied)

    def test_ordinary_stop_rejects_owner_acknowledgement_without_original_wire_ack(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide()
        owner.poll_seal.side_effect = lambda: decision.cutoff
        controller.apply(decision, worker, owner)
        self.assertEqual(owner.census.sealed_cutoff, decision.cutoff)
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-admission-ack-required"):
            controller.commit_acknowledgement(controller.poll_acknowledgement())
        self.assertFalse(controller.applied)
        owner.revoke.assert_called_once_with()

    def test_ordinary_stop_ack_does_not_block_preceding_original_terminal(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        wire = worker.wire
        decision = controller.decide(grace_seconds=5)
        seal_started, read_terminal, acknowledgement = Event(), Event(), Event()
        tokens = {"input": 30, "cached_input": 0, "output": 3, "reasoning": 0, "total": 33}
        self._observe_wire_usage(wire, tokens)

        def begin_seal(cutoff):
            owner.census.seal(cutoff)
            wire.begin_request_admission_seal(cutoff)
            seal_started.set()

        def read_original_stream():
            self.assertTrue(seal_started.wait(1))
            self.assertIs(wire._ordinary_stop, decision)
            self.assertTrue(read_terminal.wait(1))
            self._observe_original_receipts(wire, ("first", tokens))
            self._observe_original_terminal(wire, status="completed")
            self._observe_original_ack(wire, 1)
            acknowledgement.set()

        owner.begin_seal.side_effect = begin_seal
        owner.poll_seal.side_effect = wire.poll_request_admission_seal
        with ThreadPoolExecutor(max_workers=1) as pool:
            reader = pool.submit(read_original_stream)
            self.assertEqual(controller.apply(decision, worker, owner), decision.cutoff)
            self.assertIsNone(controller.poll_acknowledgement())
            self.assertFalse(controller.applied)
            read_terminal.set()
            reader.result(timeout=1)
        self.assertTrue(acknowledgement.is_set())
        first_terminal = wire.terminal_observed_at
        self.assertLess(first_terminal, decision.cutoff)
        self._observe_wire_usage(wire, dict(tokens, output=20, total=50))
        controller.commit_acknowledgement(controller.poll_acknowledgement())
        self.assertTrue(controller.applied)
        self.assertEqual(wire.ordinary_stop_wire_counter, tokens)
        self.assertEqual(wire.terminal_observed_at, first_terminal)
        self.assertIn(worker.child_id, controller.coordinator._ordinary_grace)
        owner.revoke.assert_not_called()

    def test_ordinary_stop_defers_contended_commit_and_enforces_the_original_cutoff(self):
        for expires in (False, True):
            with self.subTest(expires=expires):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                coordinator = controller.coordinator
                coordinator._protected_fault = False
                decision = controller.decide(grace_seconds=2)
                now = decision.cutoff - 1
                coordinator.pool_callbacks["monotonic_ns"] = lambda: int(now * 1_000_000_000) + 1
                interrupt = coordinator._interrupt_expired_withdrawal = Mock(
                    side_effect=lambda _: owner.revoke.assert_called_once_with(),
                )
                with (patch.object(adapter._runtime, "monotonic", lambda: now),
                      patch.object(coordinator, "_interrupt_for_control_request", return_value=False),
                      ThreadPoolExecutor(max_workers=1) as pool):
                    self.assertEqual(controller.apply(decision, worker, owner), decision.cutoff)
                    with worker.wire.requests.lock:
                        first_poll = pool.submit(coordinator._poll_ordinary_acknowledgements)
                        self.assertFalse(first_poll.result(timeout=1))
                        self.assertFalse(controller.applied)
                        self.assertIn(worker.child_id, coordinator._ordinary_grace)
                        if expires:
                            now = decision.cutoff
                            expiry = pool.submit(coordinator._poll_ordinary_acknowledgements)
                            self.assertFalse(expiry.result(timeout=1))
                            self.assertNotIn(worker.child_id, coordinator._ordinary_grace)
                            self.assertEqual(owner.census.readiness(), "grace-expired")
                            interrupt.assert_called_once_with(worker.child_id)
                    self.assertFalse(coordinator._poll_ordinary_acknowledgements())
                owner.poll_seal.assert_called_once_with()
                self.assertIs(controller.applied, not expires)
                if not expires:
                    owner.revoke.assert_not_called()
                    interrupt.assert_not_called()

    def test_ordinary_stop_refuses_to_begin_after_an_original_terminal(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide(grace_seconds=5)
        worker.wire._observe_notification({"method": "turn/completed", "params": {
            "threadId": "thread", "turn": {"id": "turn", "status": "completed"},
        }})
        with self.assertRaisesRegex(OrdinaryWithdrawalUnavailable, "original-turn-unavailable"):
            controller.apply(decision, worker, owner)
        self.assertIsNone(worker.wire._ordinary_stop)
        self.assertEqual(controller.coordinator._ordinary_grace, {})
        owner.begin_seal.assert_not_called()
        owner.poll_seal.assert_not_called()
        owner.revoke.assert_not_called()

    def _stopped_wire_with_late_writer(self, *, item_before_stop=False, pending_ack=False):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        wire = worker.wire
        item = wire._items["thread", "turn", "call"]
        notice = {"method": "item/started", "params": {"threadId": "thread", "turnId": "turn", "item": item}}
        request_ingress = wire._ingress
        self._reset_stop_writer_effect(worker)
        wire._pending = None
        if item_before_stop:
            frame = (json.dumps(notice, ensure_ascii=True) + "\n").encode()
            wire._ingress = wire._classify_ingress(notice), sha256(frame).hexdigest()
        else:
            wire._items.clear()
        wire.qualified_tool_evidence.calls.clear()
        wire._request_ids = set()
        decision = controller.decide(grace_seconds=2)
        if pending_ack:
            owner.poll_seal.side_effect = lambda: None
            self.assertEqual(controller.apply(decision, worker, owner), decision.cutoff)
            self.assertIsNone(controller.poll_acknowledgement())
        else:
            self.assertEqual(self._apply_ordinary_stop(controller, decision), decision.cutoff)
        if not item_before_stop:
            wire._observe_notification(notice)
        wire._ingress = request_ingress
        reader = self._bind_writer_reply_pipe(wire)
        worker.write = Mock(side_effect=AssertionError("ordinary stop cannot dispatch a writer"))
        return worker, request, reader

    def _bind_writer_reply_pipe(self, wire):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        os.set_blocking(reader, False)
        wire._condition = Condition()
        wire.process.stdin = SimpleNamespace(descriptor=writer, _lock=Lock(), flush=Mock())
        return reader

    def test_ordinary_stop_refuses_one_original_late_writer_and_observes_its_peer_completion(self):
        worker, request, reader = self._stopped_wire_with_late_writer()
        wire = worker.wire
        wire._receive_request(request)
        wire._ordinary_refusal_thread.join(1)
        self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        result = {"contentItems": [{"type": "inputText", "text": "Writer refused after ordinary stop."}], "success": False}
        self.assertEqual(json.loads(os.read(reader, 4096)), {"id": 71, "result": result})
        self.assertIsNone(wire._pending)
        self.assertIsNone(worker.containment._writer)
        self.assertEqual(worker.limits._tools, {})
        self.assertEqual(worker.limits._writer_releases, set())
        worker.write.assert_not_called()
        scope = {"threadId": "thread", "turnId": "turn"}
        item = {**wire._items["thread", "turn", "call"], "status": "failed", **result}
        wire._observe_notification({"method": "item/completed", "params": {**scope, "item": item}})
        self.assertEqual(wire.qualified_tool_evidence.completion(("thread", "turn", "call")), "committed")
        marker = {"id": "marker", "type": "agentMessage", "phase": "final_answer", "text": "same turn"}
        wire._observe_notification({"method": "item/started", "params": {**scope, "item": marker}})
        wire._observe_notification({"method": "item/completed", "params": {**scope, "item": marker}})
        wire._observe_notification({"method": "turn/completed", "params": {**scope, "turn": {"id": "turn", "status": "completed"}}})
        self.assertEqual((wire.marker, wire.terminal, wire.transport_failure), ("same turn", "completed", None))

    def test_ordinary_stop_refuses_original_writer_while_owner_acknowledgement_is_pending(self):
        worker, request, reader = self._stopped_wire_with_late_writer(pending_ack=True)
        wire, controller = worker.wire, worker._ordinary_stop
        self.assertFalse(controller.applied)
        wire._receive_request(request)
        wire._ordinary_refusal_thread.join(1)
        self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        self.assertEqual(json.loads(os.read(reader, 4096)), {"id": 71, "result": {
            "contentItems": [{"type": "inputText", "text": "Writer refused after ordinary stop."}], "success": False,
        }})
        self.assertIsNone(wire._pending)
        self.assertIsNone(worker.containment._writer)
        self.assertEqual(worker.limits._tools, {})
        self.assertEqual(worker.limits._writer_releases, set())
        worker.write.assert_not_called()
        self.assertFalse(controller.applied)

    def test_ordinary_stop_refuses_exact_writer_request_after_its_item_started(self):
        worker, request, reader = self._stopped_wire_with_late_writer(item_before_stop=True)
        wire = worker.wire
        wire._receive_request(request)
        wire._ordinary_refusal_thread.join(1)
        self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        self.assertEqual(json.loads(os.read(reader, 4096)), {"id": 71, "result": {
            "contentItems": [{"type": "inputText", "text": "Writer refused after ordinary stop."}], "success": False,
        }})
        self.assertIsNone(wire._pending)
        self.assertIsNone(worker.containment._writer)
        self.assertEqual(worker.limits._tools, {})
        worker.write.assert_not_called()

    def test_ordinary_stop_refuses_malformed_writer_item_before_request(self):
        controller, worker, owner, _ = self._ordinary_stop_fixture()
        self._reset_stop_writer_effect(worker)
        wire = worker.wire
        wire._pending = None
        wire.qualified_tool_evidence.calls.clear()
        wire._items["thread", "turn", "call"]["arguments"] = {"wrong": "writer mode"}
        with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, "original-writer-unsettled") as failure:
            controller.decide()
        self.assertNotIsInstance(failure.exception, OrdinaryWithdrawalUnavailable)
        owner.begin_seal.assert_not_called()

    def test_pending_writer_refusal_loses_to_protected_control_during_effect_check(self):
        for reason in ("run-effects-closed", "binding-drift"):
            with self.subTest(reason=reason):
                worker, request, reader = self._stopped_wire_with_late_writer(pending_ack=True)
                wire = worker.wire

                def require_effect():
                    worker.parent._protected_stop_started = True
                    raise adapter.PoolQualificationAdapterError(f"pool-qualification-adapter-{reason}")

                with patch.object(worker, "require_effect", side_effect=require_effect):
                    wire._receive_request(request)
                    wire._ordinary_refusal_thread.join(1)
                self.assertFalse(wire._ordinary_refusal_thread.is_alive())
                with self.assertRaises(BlockingIOError):
                    os.read(reader, 4096)
                if reason == "run-effects-closed":
                    self.assertIsNone(wire.transport_failure)
                else:
                    self.assertIn(reason, str(wire.transport_failure))
                worker.write.assert_not_called()

    def test_ordinary_stop_late_writer_reply_can_be_cancelled_before_commit(self):
        worker, request, reader = self._stopped_wire_with_late_writer()
        wire = worker.wire
        with wire.process.stdin._lock:
            wire._receive_request(request)
            wire.requests.cancel_turn("thread", "turn")
        wire._ordinary_refusal_thread.join(1)
        self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        with self.assertRaises(BlockingIOError):
            os.read(reader, 4096)
        self.assertIsNone(wire._pending)
        self.assertIsNone(wire.transport_failure)
        worker.write.assert_not_called()

    def test_ordinary_stop_late_writer_reply_loses_to_original_wire_retirement(self):
        worker, request, reader = self._stopped_wire_with_late_writer()
        wire = worker.wire
        evidence = wire.qualified_tool_evidence
        begin_reply = evidence.begin_reply

        def begin_retirement(*args):
            call = begin_reply(*args)
            with wire._transport_failure_lock:
                wire._retiring.set()
            return call

        with patch.object(evidence, "begin_reply", side_effect=begin_retirement):
            wire._receive_request(request)
            wire._ordinary_refusal_thread.join(1)
        self.assertFalse(wire._ordinary_refusal_thread.is_alive())
        with self.assertRaises(BlockingIOError):
            os.read(reader, 4096)
        self.assertIsNone(wire.transport_failure)
        worker.write.assert_not_called()

    def test_ordinary_stop_refuses_second_or_unrelated_late_writer(self):
        for unrelated in (False, True):
            with self.subTest(unrelated=unrelated):
                worker, request, reader = self._stopped_wire_with_late_writer()
                wire = worker.wire
                if not unrelated:
                    wire._receive_request(request)
                    wire._ordinary_refusal_thread.join(1)
                    self.assertTrue(os.read(reader, 4096))
                params = dict(request["params"], callId="foreign")
                next_request = {**request, "id": 72, "params": params}
                wire._ingress = wire._classify_ingress(next_request), "a" * 64
                if not unrelated:
                    item = {**wire._items["thread", "turn", "call"], "id": "foreign"}
                    wire.requests.observe({"method": "item/started", "params": {**params, "item": item}})
                wire._receive_method(next_request)
                reason = "refusal-already-bound" if not unrelated else "callback-without-original-item"
                self.assertIn(reason, str(wire.transport_failure))
                with self.assertRaises(BlockingIOError):
                    os.read(reader, 4096)
                worker.write.assert_not_called()

    def test_ordinary_stop_replies_only_for_exact_verified_retired_writer(self):
        for failure in (None, "released", "substituted", "cancelled", "expired"):
            with self.subTest(failure=failure):
                controller, worker, _, _ = self._ordinary_stop_fixture()
                wire = worker.wire
                pending = wire._pending
                cutoff = monotonic() + (2 if failure != "expired" else -1)
                decision = adapter._OrdinaryStopDecision(controller.binding, cutoff)
                controller.applied, controller.decision, wire._ordinary_stop = True, decision, decision
                worker._writer_done = False
                worker.containment._writer.gate_released = failure == "released"
                worker.limits._tools[(worker.child_id, pending.request_id)] = False
                worker.limits._writer_releases.clear()
                request = replace(pending) if failure == "substituted" else pending
                worker.write = Mock(return_value=adapter._transport.PoolWriterRefusal(request, decision))
                reader = self._bind_writer_reply_pipe(wire)
                if failure == "cancelled":
                    wire.requests.cancel_turn("thread", "turn")
                wire._run_callback(pending)
                if failure is None:
                    self.assertFalse(json.loads(os.read(reader, 4096))["result"]["success"])
                    self.assertIs(wire._ordinary_refusal.request, pending)
                else:
                    with self.assertRaises(BlockingIOError):
                        os.read(reader, 4096)
                    self.assertIsNone(wire._ordinary_refusal)
                expected = {"released": "retired-writer-unverified", "substituted": "retired-writer-binding"}.get(failure)
                if expected:
                    self.assertIn(expected, str(wire.transport_failure))
                else:
                    self.assertIsNone(wire.transport_failure)
                self.assertIs(wire._pending, pending)
                self.assertIs(worker.limits._tools[(worker.child_id, pending.request_id)], False)

    def test_ordinary_withdrawal_poll_defers_while_original_request_lock_is_busy(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self.addCleanup(lambda: controller.latched and controller.preempt())
        self._acknowledge_stop_writer(worker, request)
        coordinator = controller.coordinator
        coordinator._protected_fault = False
        coordinator._state = {"status": "running", "active_children": [worker.child_id]}
        coordinator._progress = {worker.child_id: {"phase": "waiting"}}
        coordinator._ordinary_withdrawal = worker.parent.withdraw_worker
        coordinator._ordinary_withdrawal_poll = Mock(side_effect=(worker.child_id, None))
        worker.parent._ordinary_stop_grace_seconds = 2
        with ThreadPoolExecutor(max_workers=1) as pool:
            with worker.wire.requests.lock:
                poll = pool.submit(coordinator._poll_ordinary_withdrawal)
                self.assertFalse(poll.result(timeout=1), "Withdrawal polling must leave the scheduler runnable")
                ready = coordinator._deferred_ordinary_withdrawals[worker.child_id]
                self.assertFalse(pool.submit(ready).result(timeout=1))
                self.assertFalse(controller.latched)
                owner.begin_seal.assert_not_called()

        self.assertFalse(coordinator._poll_ordinary_withdrawal())
        self.assertTrue(controller.latched)
        self.assertNotIn(worker.child_id, coordinator._deferred_ordinary_withdrawals)
        owner.begin_seal.assert_called_once_with(controller.decision.cutoff)

    def test_ordinary_withdrawal_apply_defers_while_peer_holds_effect_condition(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self.addCleanup(lambda: controller.latched and controller.preempt())
        self._acknowledge_stop_writer(worker, request)
        tentative = controller.decide(grace_seconds=2)
        with ThreadPoolExecutor(max_workers=1) as pool:
            with worker.limits._condition:
                applying = pool.submit(controller.apply, tentative, worker, owner)
                with self.assertRaises(adapter._runtime.OrdinaryWithdrawalDeferred) as busy:
                    applying.result(timeout=1)
                self.assertFalse(pool.submit(busy.exception.ready).result(timeout=1))
                self.assertIsNone(controller.decision)
                self.assertFalse(controller.latched)
                owner.begin_seal.assert_not_called()

        self.assertTrue(busy.exception.ready())
        fresh = controller.decide(grace_seconds=2)
        self.assertIsNot(fresh, tentative)
        self.assertTrue(controller.apply(fresh, worker, owner))
        owner.begin_seal.assert_called_once_with(fresh.cutoff)

    def test_provisional_writer_notification_waits_without_stalling_seal_dispatch(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self.addCleanup(controller.preempt)
        self._reset_stop_writer_effect(worker)
        limits, wire = worker.limits, worker.wire
        coordinator = controller.coordinator
        coordinator._protected_fault = False
        coordinator._monotonic_ns = lambda: int(monotonic() * 1_000_000_000)
        key = worker.child_id, request["id"]
        limits._provisional_arrivals.add(worker.child_id)
        limits._provisional_cohort_ready = lambda: False
        decision = controller.decide(grace_seconds=5)
        sealing, peer_holds_condition = Event(), Event()
        begin_seal = owner.begin_seal.side_effect

        def begin_while_peer_arrives(cutoff):
            begin_seal(cutoff)
            sealing.set()
            self.assertTrue(peer_holds_condition.wait(2))

        owner.begin_seal.side_effect = begin_while_peer_arrives
        owner.poll_seal.side_effect = wire.poll_request_admission_seal
        with ThreadPoolExecutor(max_workers=1) as scheduler:
            applying = scheduler.submit(controller.apply, decision, worker, owner)
            self.assertTrue(sealing.wait(2))
            with limits._condition:
                peer_holds_condition.set()
                self.assertEqual(applying.result(timeout=1), decision.cutoff)
                self.assertEqual(limits._provisional_withdrawal, (key, False))

            with wire.process.stdin._lock:
                self.assertFalse(coordinator._poll_ordinary_acknowledgements())
                self.assertNotIn("turn/requestAdmission/seal", wire._sent)
                self.assertEqual(limits._provisional_withdrawal, (key, False))

            with limits._condition:
                self.assertFalse(scheduler.submit(coordinator._poll_ordinary_acknowledgements).result(timeout=1))
                self.assertIn("turn/requestAdmission/seal", wire._sent)
                self._observe_original_ack(wire, 0)
                self.assertFalse(scheduler.submit(coordinator._poll_ordinary_acknowledgements).result(timeout=1))
                self.assertEqual(limits._provisional_withdrawal, (key, False))

        self.assertFalse(controller.applied)
        self.assertFalse(coordinator._poll_ordinary_acknowledgements())
        self.assertEqual(limits._provisional_withdrawal, (key, True))
        self.assertTrue(controller.applied)
        self.assertEqual(limits._tools, {})
        owner.begin_seal.assert_called_once_with(decision.cutoff)
        owner.revoke.assert_not_called()

    def test_dispatched_seal_does_not_wake_provisional_writer_after_stop(self):
        for reason in ("hard-stop", "grace-expired"):
            with self.subTest(reason=reason):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self.addCleanup(controller.preempt)
                self._reset_stop_writer_effect(worker)
                limits, wire, coordinator = worker.limits, worker.wire, controller.coordinator
                key = worker.child_id, request["id"]
                limits._provisional_arrivals.add(worker.child_id)
                limits._provisional_cohort_ready = lambda: False
                decision = controller.decide(grace_seconds=5)
                controller.apply(decision, worker, owner)
                owner.poll_seal.side_effect = wire.poll_request_admission_seal
                coordinator._protected_fault = False
                coordinator._monotonic_ns = lambda: int(decision.cutoff * 1_000_000_000) + 1
                coordinator._interrupt_expired_withdrawal = Mock()

                def take_hard_control():
                    self.assertIn("turn/requestAdmission/seal", wire._sent)
                    coordinator._preempt_ordinary_withdrawals()
                    return True

                hard_stop = reason == "hard-stop"
                with (
                    patch.object(coordinator, "_interrupt_for_control_request", return_value=False,
                                 side_effect=take_hard_control if hard_stop else None),
                    patch.object(adapter._runtime, "monotonic", return_value=decision.cutoff),
                ):
                    self.assertEqual(coordinator._poll_ordinary_acknowledgements(), hard_stop)
                self.assertEqual(limits._provisional_withdrawal, (key, False))
                self.assertIn("turn/requestAdmission/seal", wire._sent)
                self.assertFalse(controller.applied)
                owner.revoke.assert_called_once_with()

    def test_ordinary_stop_expiry_revokes_before_interrupt_once(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        owner.roster_size = 1
        decision = controller.decide(grace_seconds=2)
        self._apply_ordinary_stop(controller, decision)
        interrupt = Mock(side_effect=lambda _: owner.revoke.assert_called_once())
        controller.coordinator._interrupt_expired_withdrawal = interrupt
        self.assertFalse(controller.expire())
        owner.revoke.assert_not_called()
        revoked = Event()

        def revoke():
            self.assertEqual(owner.census.readiness(), "grace-expired")
            revoked.set()

        owner.revoke.side_effect = revoke
        with patch.object(adapter._runtime, "monotonic", return_value=decision.cutoff):
            with ThreadPoolExecutor(max_workers=1) as pool:
                with worker.wire.requests.lock:
                    expiry = pool.submit(controller.expire)
                    self.assertTrue(revoked.wait(1), "Wire request lock delayed grace expiry")
                self.assertTrue(expiry.result(timeout=1))
            self.assertTrue(controller.expire())
        owner.revoke.assert_called_once()
        interrupt.assert_called_once_with(worker.child_id)

    def test_repeated_expiry_waits_for_original_provider_revocation(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide(grace_seconds=2)
        self._apply_ordinary_stop(controller, decision)
        interrupt = controller.coordinator._interrupt_expired_withdrawal = Mock()
        revoking, release, repeated = Event(), Event(), Event()

        def revoke():
            revoking.set()
            self.assertTrue(release.wait(3))

        def expire_again():
            repeated.set()
            return controller.expire()

        owner.revoke.side_effect = revoke
        with (patch.object(adapter._runtime, "monotonic", return_value=decision.cutoff),
              ThreadPoolExecutor(max_workers=2) as pool):
            expiry = pool.submit(controller.expire)
            try:
                self.assertTrue(revoking.wait(1))
                repeat = pool.submit(expire_again)
                self.assertTrue(repeated.wait(1))
                with self.assertRaises(TimeoutError):
                    repeat.result(timeout=0.1)
                interrupt.assert_not_called()
            finally:
                release.set()
            self.assertTrue(expiry.result(timeout=1))
            self.assertTrue(repeat.result(timeout=1))
        owner.revoke.assert_called_once_with()
        interrupt.assert_called_once_with(worker.child_id)

    def test_hard_preemption_revokes_every_provider_before_waiting_for_wire_requests(self):
        first, first_worker, first_owner, first_request = self._ordinary_stop_fixture()
        peer, peer_worker, peer_owner, peer_request = self._ordinary_stop_fixture()
        for controller, worker, owner, request in (
                (first, first_worker, first_owner, first_request), (peer, peer_worker, peer_owner, peer_request)):
            self._acknowledge_stop_writer(worker, request)
            owner.roster_size = 1
            self._apply_ordinary_stop(controller, controller.decide())
        coordinator = first.coordinator
        coordinator._ordinary_preemptions["peer"] = peer.preempt
        peer_revoked = Event()

        def revoke_peer():
            self.assertEqual(peer_owner.census.readiness(), "hard-stop")
            peer_revoked.set()

        peer_owner.revoke.side_effect = revoke_peer
        with ThreadPoolExecutor(max_workers=1) as pool:
            with first_worker.wire.requests.lock, peer_worker.wire.requests.lock:
                preemption = pool.submit(coordinator._preempt_ordinary_withdrawals)
                self.assertTrue(peer_revoked.wait(1), "Wire request locks delayed sibling provider revocation")
                preemption.result(timeout=1)
        for owner in (first_owner, peer_owner):
            owner.revoke.assert_called_once_with()
            self.assertEqual(owner.census.readiness(), "hard-stop")

    def test_hard_preemption_revokes_a_wire_terminal_before_archive_settlement(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        owner.roster_size = 1
        self._apply_ordinary_stop(controller, controller.decide())
        self._observe_original_terminal(worker.wire, status="completed")
        self.assertEqual(worker.wire.terminal, "completed")
        self.assertIsNone(worker._archived)
        preempt = controller.coordinator._ordinary_preemptions[worker.child_id]
        preempt()
        preempt()
        self.assertEqual(owner.census.wait_until_ready(), "hard-stop")
        self.assertIn(("thread", "turn"), worker.wire.requests.terminals)
        owner.revoke.assert_called_once_with()
        worker._capture_drained_usage()
        self.assertEqual(worker.accounting_observation()["usage"]["reason"], "hard-stop")

    def test_signed_deadline_preempts_applied_census_before_original_provider(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        owner.roster_size = 1
        self._apply_ordinary_stop(controller, controller.decide())
        tokens = {"input": 18, "cached_input": 0, "output": 3, "reasoning": 0, "total": 21}
        self._observe_wire_usage(worker.wire, tokens)
        worker._capture_usage()
        parent = worker.parent
        deadline = parent.limits.deadline
        limits = parent.limits = object.__new__(PoolQualificationRunLimits)
        clock = Mock(return_value=100.0)
        limits._allowance = SimpleNamespace(accounting=SimpleNamespace(
            expires_at=100.0, ledger=SimpleNamespace(current_time=clock),
        ))
        limits._deadline, limits._condition, limits._refusal = deadline, Condition(), None
        limits._deadline_observed = limits._closed = False

        def revoke():
            self.assertTrue(limits._closed)
            self.assertEqual(owner.census.readiness(), "hard-deadline")

        owner.revoke.side_effect = revoke
        with (patch.object(stage, "monotonic", return_value=deadline - 1),
              patch.object(adapter._runtime, "monotonic", return_value=deadline - 1)):
            with self.assertRaisesRegex(NativePoolTransactionError, "^pool-qualification-run-deadline-expired$"):
                limits._time_left()
            parent._stop_protected_cohort(((worker, owner, owner.revoke),))
            controller.preempt()
            worker._capture_drained_usage()
        clock.assert_called_once_with()
        owner.revoke.assert_called_once_with()
        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "incomplete", "tokens": tokens, "reason": "hard-deadline",
        })

    def test_grace_timer_preserves_a_settled_zero_usage_roster(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide(grace_seconds=2)
        zero = {"input": 0, "cached_input": 0, "output": 0, "reasoning": 0, "total": 0}
        archived_zero = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0,
                         "reasoning_output_tokens": 0, "total_tokens": 0}
        rows = [{"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn",
                                                     "info": {"total_token_usage": archived_zero}}}]

        with patch.object(adapter._runtime, "Timer") as timer:
            self._apply_ordinary_stop(controller, decision)
            self._observe_original_receipts(worker.wire)
            self._observe_wire_usage(worker.wire, zero)
            self._observe_original_terminal(worker.wire)
            with patch.object(adapter._runtime, "monotonic", return_value=decision.cutoff):
                expire = timer.call_args.args[1]
                expire(*timer.call_args.kwargs["args"])
                owner.revoke.assert_not_called()
                self.assertFalse(controller.expire())
                worker._archived, worker._drain_archive_rows = {"method": "thread/archive"}, rows
                worker._capture_drained_usage()

        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "drained", "tokens": zero, "reason": None,
        })

    def test_ordinary_drain_requires_latest_scoped_wire_counter_at_terminal(self):
        tokens = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 1, "total": 14}
        durable = {"input_tokens": 10, "cached_input_tokens": 2, "output_tokens": 4,
                   "reasoning_output_tokens": 1, "total_tokens": 14}
        rows = [{"type": "token_usage_record", "payload": {"thread_id": "thread", "session_id": "thread",
                 "turn_id": "turn", "root_turn_id": "turn", "response_id": "first", "usage": durable,
                 "turn_token_usage": durable, "thread_token_usage": durable}},
                {"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn"}}]
        cases = (
            ("matching", tokens, "drained", None),
            ("regressed", dict(tokens, output=3, total=13), "incomplete", "wire-counter-unconfirmed"),
            ("malformed", dict(tokens, total=True), "incomplete", "wire-counter-unconfirmed"),
        )
        for name, latest, state, reason in cases:
            with self.subTest(name=name):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                owner.roster_size = 1
                wire = worker.wire
                self._observe_wire_usage(wire, tokens)
                self._apply_ordinary_stop(controller, controller.decide())
                self._observe_original_receipts(wire, ("first", tokens))
                self._observe_wire_usage(wire, latest)
                foreign = dict(tokens, output=40, total=50)
                self._observe_wire_usage(wire, foreign, thread_id="other")
                self._observe_wire_usage(wire, foreign, turn_id="other")
                self._observe_original_terminal(wire)
                self.assertEqual(worker._wire_tokens, tokens)
                self._observe_wire_usage(wire, dict(tokens, total=True) if reason is None else tokens)
                worker._capture_usage(rows)
                worker._archived, worker._drain_archive_rows = {"method": "thread/archive"}, rows
                worker._capture_drained_usage()
                self.assertEqual(worker.accounting_observation()["usage"], {
                    "state": state, "tokens": tokens, "reason": reason,
                })

    def test_withdrawal_settlement_keeps_only_pre_repeat_usage_after_wire_and_archive_copy(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        owner.roster_size = 1
        self._apply_ordinary_stop(controller, controller.decide())
        first = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 1, "total": 14}
        inflated = {key: 2 * value for key, value in first.items()}
        self._observe_original_receipts(worker.wire, ("first", first))
        self._observe_wire_usage(worker.wire, inflated)
        worker._capture_usage()
        self.assertEqual(worker.accounting_observation()["usage"]["tokens"], inflated)

        rows = []
        original_usage = {"input_tokens": 10, "cached_input_tokens": 2, "output_tokens": 4,
                          "reasoning_output_tokens": 1, "total_tokens": 14}
        for total in (original_usage, {key: 2 * value for key, value in original_usage.items()}):
            provider = {"thread_id": "thread", "session_id": "thread", "turn_id": "turn", "root_turn_id": "turn",
                        "response_id": "first", "usage": original_usage, "turn_token_usage": total,
                        "thread_token_usage": total}
            rows.append({"type": "token_usage_record", "payload": provider})
            rows.append({"type": "event_msg", "payload": {"type": "token_count", "turn_id": "turn",
                         "info": {"total_token_usage": total, "last_token_usage": original_usage}}})
        rows.append({"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn"}})
        self._observe_original_terminal(worker.wire)
        worker._capture_usage(rows)
        worker._archived, worker._drain_archive_rows = {"method": "thread/archive"}, rows
        worker._capture_drained_usage()
        worker._capture_usage()
        self.assertEqual(worker.accounting_observation()["usage"], {
            "state": "incomplete", "tokens": first, "reason": "response-census-mismatch",
        })

    def test_ordinary_drain_requires_monotonic_scoped_wire_components(self):
        first = {"input": 8, "cached_input": 2, "output": 3, "reasoning": 1, "total": 11}
        regressed = {"input": 10, "cached_input": 1, "output": 4, "reasoning": 2, "total": 14}
        healthy = dict(regressed, cached_input=2)
        final = {"input": 12, "cached_input": 3, "output": 6, "reasoning": 3, "total": 18}
        higher = dict(final, input=13, total=19)
        durable = {"input_tokens": 12, "cached_input_tokens": 3, "output_tokens": 6,
                   "reasoning_output_tokens": 3, "total_tokens": 18}
        rows = [{"type": "token_usage_record", "payload": {"thread_id": "thread", "session_id": "thread",
                 "turn_id": "turn", "root_turn_id": "turn", "response_id": "first", "usage": durable,
                 "turn_token_usage": durable, "thread_token_usage": durable}},
                {"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn"}}]
        cases = (
            ("monotonic", healthy, final, final, "drained", None),
            ("post-terminal regression", healthy, first, final, "drained", None),
            ("recovered component", regressed, final, final, "incomplete", "drain-counter-regressed"),
            ("stronger lower bound", regressed, higher, higher, "incomplete", "drain-counter-regressed"),
        )
        for name, middle, after_terminal, bound, state, reason in cases:
            with self.subTest(name=name):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                decision = controller.decide(grace_seconds=2)
                now = decision.cutoff - 1
                wire = worker.wire
                with (patch.object(owner.census, "_clock", return_value=now),
                      patch.object(adapter._runtime, "monotonic", return_value=now),
                      patch.object(adapter._transport.time, "monotonic", return_value=now)):
                    owner.roster_size = 1
                    self._observe_wire_usage(wire, first)
                    self._observe_wire_usage(wire, regressed, thread_id="other")
                    self._observe_wire_usage(wire, regressed, turn_id="other")
                    self._observe_wire_usage(wire, middle)
                    self._apply_ordinary_stop(controller, decision)
                    self._observe_original_receipts(wire, ("first", final))
                    self._observe_wire_usage(wire, final)
                    self._observe_original_terminal(wire)
                    self._observe_wire_usage(wire, after_terminal)
                    self.assertEqual(wire.ordinary_stop_wire_counter, final)
                    worker._capture_usage(rows)
                    worker._archived, worker._drain_archive_rows = {"method": "thread/archive"}, rows
                    worker._capture_drained_usage()
                self.assertEqual(worker.accounting_observation()["usage"], {
                    "state": state, "tokens": bound, "reason": reason,
                })

    def test_control_check_defers_early_wire_terminal_until_original_roster_is_acknowledged(self):
        controller, worker, owner, request = self._ordinary_stop_fixture()
        self._acknowledge_stop_writer(worker, request)
        decision = controller.decide(grace_seconds=2)
        now = decision.cutoff - 1
        first_tokens = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 1, "total": 14}
        last_tokens = {"input": 5, "cached_input": 0, "output": 4, "reasoning": 1, "total": 9}
        total = {key: value + last_tokens[key] for key, value in first_tokens.items()}
        control = adapter._runtime._WorkerControl(worker, {})
        result = {"task_completed": False, "terminal": {"status": "failed"}}
        wire = worker.wire
        owner.poll_seal.side_effect = wire.poll_request_admission_seal
        with (patch.object(owner.census, "_clock", lambda: now),
              patch.object(adapter._runtime, "monotonic", lambda: now),
              patch.object(adapter._transport.time, "monotonic", lambda: now),
              patch.object(worker, "_verify_result", return_value=result) as verify):
            controller.apply(decision, worker, owner)
            self.assertIsNone(controller.poll_acknowledgement())
            self._observe_original_receipts(wire, ("first", first_tokens), ("last", last_tokens))
            self._observe_wire_usage(wire, first_tokens)
            self._observe_original_terminal(wire)
            for _ in range(2):
                self.assertEqual(control.check(), {"decision": "continue"})
            verify.assert_not_called()
            self.assertIsNone(worker._end_ns)
            owner.revoke.assert_not_called()

            now += .5
            self._observe_original_ack(wire, 2)
            self.assertTrue(controller.commit_acknowledgement(controller.poll_acknowledgement()))
            for _ in range(2):
                self.assertEqual(control.check(), {"decision": "interrupt"})
            verify.assert_called_once_with("failed")
            self.assertEqual(worker.wire.ordinary_stop_wire_counter, first_tokens)
            names = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens", "total_tokens")
            first_usage, last_usage, cumulative = (dict(zip(names, tokens.values(), strict=True))
                                                    for tokens in (first_tokens, last_tokens, total))
            scope = {"thread_id": "thread", "session_id": "thread", "turn_id": "turn", "root_turn_id": "turn"}
            worker._archived = {"method": "thread/archive"}
            worker._drain_archive_rows = [
                {"type": "token_usage_record", "payload": {**scope, "response_id": "first", "usage": first_usage,
                 "turn_token_usage": first_usage, "thread_token_usage": first_usage}},
                {"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn"}},
                {"type": "token_usage_record", "payload": {**scope, "response_id": "last", "usage": last_usage,
                 "turn_token_usage": cumulative, "thread_token_usage": cumulative}},
            ]
            worker._capture_drained_usage()
            self.assertEqual(worker.accounting_observation()["usage"], {
                "state": "incomplete", "tokens": total, "reason": "archive-response-after-terminal",
            })

    def test_ordinary_stop_expiry_checks_admitted_requests_after_early_wire_terminal(self):
        tokens = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 1, "total": 14}
        durable = {"input_tokens": 10, "cached_input_tokens": 2, "output_tokens": 4,
                   "reasoning_output_tokens": 1, "total_tokens": 14}
        rows = [{"type": "token_usage_record", "payload": {"thread_id": "thread", "session_id": "thread",
                 "turn_id": "turn", "root_turn_id": "turn", "response_id": "first", "usage": durable,
                 "turn_token_usage": durable, "thread_token_usage": durable}},
                {"type": "event_msg", "payload": {"type": "task_failed", "turn_id": "turn"}}]
        for outstanding in (False, True):
            with self.subTest(outstanding=outstanding):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                decision = controller.decide(grace_seconds=2)
                now = decision.cutoff - 1
                with (patch.object(owner.census, "_clock", lambda: now),
                      patch.object(adapter._runtime, "monotonic", lambda: now)):
                    owner.roster_size = 2 if outstanding else 1
                    self._apply_ordinary_stop(controller, decision)
                    self._observe_original_receipts(worker.wire, ("first", tokens), size=owner.roster_size)
                    self._observe_wire_usage(worker.wire, tokens)
                    with patch.object(adapter._transport.time, "monotonic", return_value=now + 0.5):
                        self._observe_original_terminal(worker.wire)
                    interrupt = Mock(side_effect=lambda _: owner.revoke.assert_called_once())
                    controller.coordinator._interrupt_expired_withdrawal = interrupt
                    control = adapter._runtime._WorkerControl(worker, {})
                    now = decision.cutoff
                    result = {"task_completed": False, "terminal": {"status": "failed"}}
                    with patch.object(worker, "_verify_result", return_value=result):
                        if outstanding:
                            self.assertEqual(control.check(), {"decision": "continue"})
                            self.assertEqual(control.close(), {"close_wait_required": True})
                        self.assertIs(controller.expire(), outstanding)
                        self.assertIs(controller.expire(), outstanding)
                        self.assertEqual(control.check(), {"decision": "interrupt"})
                    if outstanding:
                        owner.revoke.assert_called_once_with()
                        interrupt.assert_called_once_with(worker.child_id)
                    else:
                        owner.revoke.assert_not_called()
                        interrupt.assert_not_called()
                    worker._archived, worker._drain_archive_rows = {"method": "thread/archive"}, rows
                    worker._capture_drained_usage()
                    self.assertEqual(worker.accounting_observation()["usage"], {
                        "state": "incomplete" if outstanding else "drained", "tokens": tokens,
                        "reason": "grace-expired" if outstanding else None,
                    })

    def test_synchronous_close_waits_before_archive_and_honors_earlier_cutoff(self):
        for reaches_cutoff in (False, True):
            with self.subTest(reaches_cutoff=reaches_cutoff):
                controller, worker, owner, request = self._ordinary_stop_fixture()
                self._acknowledge_stop_writer(worker, request)
                decision = controller.decide(grace_seconds=2)
                now = decision.cutoff - 1
                close_cutoff = now + .5
                result = {"task_completed": False, "terminal": {"status": "failed"}}
                owner.roster_size = 1
                self._apply_ordinary_stop(controller, decision)
                if reaches_cutoff:
                    with patch.object(adapter._transport.time, "monotonic", return_value=now):
                        self._observe_original_terminal(worker.wire)

                def provider_progress(*, timeout):
                    nonlocal now
                    self.assertEqual(timeout, .5)
                    self.assertIsNone(worker.poll())
                    archive.assert_not_called()
                    reap.assert_not_called()
                    if reaches_cutoff:
                        now = close_cutoff
                    else:
                        tokens = dict.fromkeys(("input", "cached_input", "output", "reasoning", "total"), 0)
                        self._observe_original_receipts(worker.wire, ("settled", tokens))
                        self._observe_original_terminal(worker.wire)

                def reap_wire(cutoff):
                    self.assertEqual(cutoff, close_cutoff)
                    if reaches_cutoff:
                        owner.revoke.assert_called_once_with()
                        archive.assert_not_called()
                        self.assertEqual(owner.census.readiness(), "hard-stop")
                    else:
                        archive.assert_called_once_with()
                        owner.revoke.assert_not_called()
                    return True

                with (patch.object(owner.census, "_clock", lambda: now),
                      patch.object(adapter._runtime, "monotonic", lambda: now),
                      patch.object(owner.census._changed, "wait", side_effect=provider_progress) as wait,
                      patch.object(worker, "_verify_result", return_value=result),
                      patch.object(worker, "archive", side_effect=lambda: self.assertIs(worker.poll(), result)) as archive,
                      patch.object(worker, "_close_wire", side_effect=reap_wire) as reap):
                    self.assertTrue(worker.close(close_cutoff))
                    self.assertTrue(worker.close(close_cutoff))
                    wait.assert_called_once_with(timeout=.5)
                    reap.assert_called_once_with(close_cutoff)

    def test_patch_callback_freezes_utf8_limited_diff_and_original_frame_hash(self):
        diff = "é" * (config.MAX_WORKER_DIFF_BYTES // 2)
        arguments = {"diff": diff}
        wire, request, original = self._callback_wire(arguments, current=arguments, patch_mode=True)
        pending = wire._take_writer(request)
        self.assertEqual((pending.request_id, pending.request_sha256), (71, sha256(original).hexdigest()))
        pending.params["arguments"]["diff"] = "alternate"
        self.assertEqual(pending.params["arguments"], {"diff": diff})
        with wire.requests.lock:
            wire._require_pending(pending)

    def test_patch_callback_refuses_wrong_mode_shape_or_current_item(self):
        for arguments, current, patch_mode, reason in (
            ({"diff": "text"}, {"diff": "text"}, False, "writer-policy"),
            ({}, {}, True, "writer-policy"),
            ({"diff": "", "path": "other"}, {"diff": "", "path": "other"}, True, "writer-policy"),
            ({"diff": "é" * (config.MAX_WORKER_DIFF_BYTES // 2 + 1)}, {}, True, "writer-policy"),
            ({"diff": "\ud800"}, {}, True, "writer-policy"),
            ({"diff": "submitted"}, {"diff": "observed"}, True, "callback-without-original-item"),
        ):
            with self.subTest(reason=reason, patch_mode=patch_mode):
                wire, request, _ = self._callback_wire(arguments, current=current, patch_mode=patch_mode)
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, reason):
                    wire._take_writer(request)
                self.assertIsNone(wire._pending)
                self.assertEqual(wire.qualified_tool_evidence.calls, {})

    def test_deferred_callback_attestation_uses_the_selected_argument_contract(self):
        from cwo_core import native_pool_deferred_attestation as attestation

        startup = SimpleNamespace(session_id="thread", connection_epoch_sha256="a" * 64, owner_identity_sha256="b" * 64)
        callback = {"thread_id": startup.session_id, "turn_id": "turn", "epoch": startup.connection_epoch_sha256,
                    "owner_identity_sha256": startup.owner_identity_sha256, "tool": attestation.QUALIFICATION_TOOL,
                    "request_id": 71, "request_sha256": "c" * 64}
        for arguments, patch_mode in (({}, False), ({"diff": "approved diff"}, True)):
            with self.subTest(patch_mode=patch_mode):
                observation = {**callback, "arguments": arguments}
                self.assertEqual(attestation._pending_callback(observation, startup, "turn", patch_mode=patch_mode),
                                 (71, "c" * 64))
                with self.assertRaisesRegex(attestation.DeferredAttestationError, "pending-callback-binding-mismatch"):
                    attestation._pending_callback(observation, startup, "turn", patch_mode=not patch_mode)

    def test_patch_calibration_refuses_before_the_writer(self):
        arguments = {"diff": "inert calibration payload"}
        wire, request, _ = self._callback_wire(arguments, current=arguments, patch_mode=True)
        pending = wire._take_writer(request)
        wire.factory.parent = SimpleNamespace(calibration_only=True, limits=SimpleNamespace(remaining=lambda: 1))
        wire.factory._turn_ready.set()
        with patch.object(wire.factory, "write") as write, patch.object(wire, "_commit_callback_reply") as reply:
            wire._run_callback(pending)
        write.assert_not_called()
        reply.assert_called_once_with(pending, adapter._transport.POOL_CALIBRATION_REFUSAL, success=False)

    def test_writer_mode_requires_exact_retained_task_selection(self):
        child = {"child_id": "worker"}
        for expected, preimage, reason in ((None, None, "fixed-writer-task-invalid"),
                                           ("fixed", "a" * 64, "patch-writer-task-invalid"),
                                           (None, "not-a-digest", "patch-writer-task-invalid")):
            with self.subTest(reason=reason):
                task = {"expected_utf8": expected, "patch_preimage_sha256": preimage}
                worker = adapter._PoolWorker(None, child, task, None, None, 1)
                with self.assertRaisesRegex(adapter.PoolQualificationAdapterError, reason):
                    worker._writer_selection()
        task = {"expected_utf8": None, "patch_preimage_sha256": "a" * 64}
        worker = adapter._PoolWorker(None, child, task, None, None, 1)
        task["patch_preimage_sha256"] = None
        self.assertEqual(worker._writer_selection(), (None, "a" * 64))


if __name__ == "__main__":
    unittest.main()
