"""Exercise signed ordinary pools with inert app servers and actual host custody."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, chdir, contextmanager, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Barrier, Condition, Event, get_ident
from time import monotonic_ns, sleep
import tomllib
from types import BuiltinFunctionType, MethodType
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import cwo
import registered_contained_pool_host as producer
import registered_contained_pool_preparation as prepare
import registered_n1_qualification as login
import registered_native_pool_client as client
from registered_native_pool_host import RegisteredNativePoolHost
import registered_pool_containment as containment
import registered_pool_ordinary_runtime as runtime
import registered_pool_qualification as adapter
import registered_pool_qualification_capability as callbacks
import registered_worker_login_config as login_config
from cwo_core import beads, host_records, native_live_availability as availability, requirement_baseline as baseline
from cwo_core import native_pool_qualification_stage as stage
from cwo_core import native_pool, native_pool_transaction, native_session_boundary
from cwo_core.invocation_ledger import InvocationLedger
from cwo_core.native_pool_qualification_patch import MAX_POOL_PATCH_SOURCE_BYTES
from cwo_core.native_pool_contracts import canonical_sha256, write_private_artifact
from cwo_core.native_pool_deferred_attestation import DeferredAttestationError
from cwo_core.native_pool_qualification_errors import OrdinaryWithdrawalUnavailable
from cwo_core.native_pool_transaction import NativePoolTransactionError
from cwo_core.native_pool_withdrawal_receipt import _EPISODE_FILE, publish_withdrawal
from cwo_core.policy import load_policy
from cwo_core.private_artifact import PrivateArtifactError, PrivateDirectory
from cwo_core.supervision import registered_pool, registered_pool_approval
from cwo_core.supervision.registered_provider_network import ProviderBroker
from cwo_core.supervision.registered_request_census import RegisteredRequestCensus
from cwo_core.worker_patch import MAX_WORKER_PATCH_BYTES
from tests import test_registered_pool_containment as containment_fixture
from tests.real_beads_fixture import configure_git_fixture
from tests.test_beads_ready_set import ready_item
from tests.test_native_pool_admission import MemoryBdRunner
from tests.test_native_pool_contracts import control_request
from tests.test_native_pool_proportionality import _set_runtime
from tests.ordinary_pool_test_helpers import _PEER, _pool_test_directory


_EPIC = "epic-ordinary-pool"
_LAUNCHER = Path("/usr/bin/bwrap")
_PYTHON = Path("/usr/bin/python3").resolve()


def _measure_synthetic_action(action):
    """Run the original calibration action with a deterministic fixture duration."""
    return action(), 1.0


@contextmanager
def _observe_pool_callbacks(*, observe_close):
    """Observe the original signed pool callbacks without wrapping them."""
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        unavailable = {"unavailable": "sys.monitoring is unavailable"}
        yield unavailable, unavailable, unavailable
        return
    tool = next((slot for slot in (3, 4) if monitoring.get_tool(slot) is None), None)
    if tool is None:
        unavailable = {"unavailable": "no test monitoring slot"}
        yield unavailable, unavailable, unavailable
        return

    control_code = adapter._WorkerControl.send_input.__code__
    close_code = adapter._WorkerControl.close.__code__
    check_code = adapter._WorkerControl.check.__code__
    poll_code = adapter._PoolWorker.poll.__code__
    worker_effect_code = adapter._PoolWorker.require_effect.__code__
    parent_effect_code = adapter._PoolParent.require_effect.__code__
    limits = stage.PoolQualificationRunLimits
    before_turn_code = limits.before_turn.__code__
    intent_append_code = limits._append.__code__
    intent_code = limits._require_intent.__code__
    intent_custody_code = limits._check_intent_custody.__code__
    journal_read_code = native_pool_transaction.TransactionJournal.read.__code__
    journal_append_code = native_pool_transaction.TransactionJournal.append.__code__
    result_code = adapter._PoolWorker._verify_result.__code__
    active_rollout_code = adapter._PoolWorker._capture_active_rollout.__code__
    capture_rollout_code = registered_pool._capture_rollout.__code__
    turn_code = adapter._PoolWorker.start_turn.__code__
    record_code = containment.PoolWorkerContainment.record.__code__
    interlock_code = login._release_login.__code__
    worker_lease_code = login.WorkerLoginMount._release_lease.__code__
    interlock_field = "lease_interlock_directory_fsync_us"
    send_phases = {
        control_code: "send_input_control",
        before_turn_code: "turn_intent",
        adapter._WorkerWire.request.__code__: "wire_request",
        limits.ack_turn.__code__: "turn_ack",
    }
    send_intent_phases = {
        Condition.__enter__.__code__: "turn_intent_condition_enter",
        intent_append_code: "turn_intent_record",
        intent_custody_code: "turn_intent_custody",
        journal_read_code: "turn_intent_journal_read",
        journal_append_code: "turn_intent_journal_append",
    }
    append_read_phase = "turn_intent_journal_append_read"
    result_phases = {
        active_rollout_code: "result_rollout_us",
        registered_pool.locate_unique_session.__code__: "result_rollout_lookup_us",
        registered_pool.capture_boundary.__code__: "result_rollout_boundary_us",
        adapter._PoolWorker._require_rollout_context.__code__: "result_context_us",
        registered_pool.trusted_terminal_event.__code__: "result_terminal_event_us",
        adapter._PoolWorker._capture_usage.__code__: "result_usage_us",
        adapter._PoolWorker._verify_marker.__code__: "result_marker_us",
        adapter._PoolWorker._observe_tools.__code__: "result_tools_us",
    }
    # These durations are inclusive of their nested calls.
    check_phases = {
        check_code: "total_us",
        poll_code: "poll_us",
        worker_effect_code: "effect_verification_us",
        intent_code: "intent_verification_us",
        limits._require_effect_authority.__code__: "effect_authority_us",
        intent_custody_code: "intent_custody_us",
        stage._StageAllowance.check_custody.__code__: "accounting_custody_us",
        InvocationLedger.attempt.__code__: "ledger_attempt_us",
        result_code: "result_verification_us",
        **result_phases,
    }
    check_ancestors = {poll_code, worker_effect_code, parent_effect_code, intent_code, intent_custody_code}
    rollout_ancestors = {active_rollout_code, capture_rollout_code}
    receipt_operations = {
        containment.native._write_new.__code__: ("file_write", {
            os.open: "file_open",
            os.write: "file_write_calls",
            os.fchmod: "file_fchmod",
            os.fsync: "file_fsync",
            os.close: "file_close",
        }),
        containment.native._sync.__code__: ("directory_sync", {os.fsync: "directory_fsync"}),
    }
    receipt_prefixes = {
        "appserver-terminated": "termination_receipt",
        "login-projections-retired": "projection_receipt",
        "login-released": "login_release_receipt",
    }
    receipt_fields = [f"{prefix}_{operation}_us" for prefix in receipt_prefixes.values()
                      for helper, calls in receipt_operations.values() for operation in (helper, *calls.values())]
    rows, active = [], {}
    closes, close_active = [], {}
    checks, check_active = [], {}
    receipt_active, call_active = {}, {}
    send_timings = {"callbacks_ms": rows, "omitted_callbacks": 0}
    close_timings = {"callbacks_us": closes, "omitted_callbacks": 0}
    check_timings = {"callbacks_us": checks, "omitted_callbacks": 0}

    def record_check(code, frame, returned):
        control = frame
        if code is check_code and not returned:
            worker = frame.f_locals["self"].worker
            if worker.parent.calibration_only:
                return
            row = dict.fromkeys(check_phases.values())
            row["worker_id"] = worker.child_id
            check_active[id(frame)] = row, {}
        elif code is not check_code:
            control = frame.f_back
            if code in result_phases:
                while control is not None and control.f_code in rollout_ancestors:
                    control = control.f_back
                if control is None or control.f_code is not result_code:
                    return
                control = control.f_back
            # Attribute only this check's poll and its effect/intent call chain.
            while control is not None and control.f_code in check_ancestors:
                control = control.f_back
            if control is None or control.f_code is not check_code:
                return
        key = id(control)
        if (current := check_active.get(key)) is None:
            return
        row, started = current
        phase = check_phases[code]
        now = monotonic_ns()
        if not returned:
            row[phase] = "incomplete"
            started[phase] = now
            return
        if (begun := started.pop(phase, None)) is not None:
            row[phase] = (now - begun + 999) // 1000
        if code is check_code:
            del check_active[key]
            row["decision"] = returned[0]["decision"]
            # Frequent idle checks must leave room for later overruns.
            if len(checks) == 6:
                check_timings["omitted_callbacks"] += 1
                if row["total_us"] <= checks[-1]["total_us"]:
                    return
                checks.pop()
            checks.append(row)
            checks.sort(key=lambda sample: sample["total_us"], reverse=True)

    def record_close(frame, returned):
        worker = frame.f_locals["self"].worker
        if worker.parent.calibration_only:
            return
        key = id(frame)
        if not returned:
            close_active.pop(key, None)
            if len(closes) == 6:
                close_timings["omitted_callbacks"] += 1
                return
            row = dict.fromkeys((*close_phases, interlock_field, *receipt_fields))
            row.update(worker_id=worker.child_id, total_us="incomplete")
            closes.append(row)
            close_active[key] = row, dict(close_phases), monotonic_ns()
        elif current := close_active.pop(key, None):
            row, before, started = current
            row["total_us"] = (monotonic_ns() - started + 999) // 1000
            for phase, elapsed in close_phases.items():
                if elapsed != before[phase]:
                    row[phase] = elapsed - (before[phase] or 0)

    def close_target(frame):
        while frame is not None and frame.f_code is not close_code:
            frame = frame.f_back
        if frame is not None and (current := close_active.get(id(frame))) is not None:
            return frame.f_locals["self"].worker.containment, current[0]
        return None

    def record_receipt(code, frame, returned):
        key = id(frame)
        current = receipt_active.pop(key, None)
        call_active.pop(key, None)
        if returned:
            if current is not None:
                row, _, phase, started, _ = current
                row[phase] = (monotonic_ns() - started + 999) // 1000
            return
        record = frame.f_back
        if record is None or record.f_code is not record_code:
            return
        prefix = receipt_prefixes.get(record.f_locals["stage"])
        if prefix is None or (target := close_target(record.f_back)) is None:
            return
        # Only attribute work done by this close on its own containment.
        owner, row = target
        if owner is not record.f_locals["self"]:
            return
        operation, _ = receipt_operations[code]
        phase = f"{prefix}_{operation}_us"
        if row[phase] is None:
            row[phase] = "incomplete"
            receipt_active[key] = row, prefix, phase, monotonic_ns(), {}

    def begin_call(code, _offset, callee, _first_arg):
        if not isinstance(callee, BuiltinFunctionType):
            return
        if code is interlock_code:
            if callee is not os.fsync:
                return
            frame = sys._getframe(1)
            release = frame.f_back
            # The ordinary inode interlock is released by the original worker login mount.
            if release is None or release.f_code is not worker_lease_code:
                return
            if (target := close_target(release)) is None:
                return
            owner, row = target
            if owner._worker_login is not release.f_locals["self"] or row[interlock_field] is not None:
                return
            phase = interlock_field
        else:
            operation = receipt_operations[code][1].get(callee)
            if operation is None:
                return
            frame = sys._getframe(1)
            current = receipt_active.get(id(frame))
            if current is None:
                return
            row, prefix, _, _, _ = current
            phase = f"{prefix}_{operation}_us"
        row[phase] = "incomplete"
        call_active[id(frame)] = row, phase, callee, monotonic_ns()

    def finish_call(_code, _offset, callee, _first_arg):
        if not call_active:
            return
        key = id(sys._getframe(1))
        current = call_active.get(key)
        if current is None or callee is not current[2]:
            return
        row, phase, _, started = call_active.pop(key)
        elapsed = monotonic_ns() - started
        if (receipt := receipt_active.get(key)) is not None:
            # A short write can require another syscall. Accumulate before rounding.
            _, _, _, _, totals = receipt
            elapsed += totals.get(phase, 0)
            totals[phase] = elapsed
        row[phase] = (elapsed + 999) // 1000

    def record_send(code, frame, returned):
        control = frame
        label = send_phases.get(code)
        if code is not control_code:
            turn = frame.f_back
            if code in send_intent_phases:
                label = send_intent_phases[code]
                if code is journal_read_code and turn is not None and turn.f_code is journal_append_code:
                    label = append_read_phase
                    turn = turn.f_back
                if turn is not None and turn.f_code is intent_append_code:
                    turn = turn.f_back
                if turn is None or turn.f_code is not before_turn_code:
                    return
                turn = turn.f_back
            if turn is None or turn.f_code is not turn_code:
                return
            control = turn.f_back
            if control is None or control.f_code is not control_code:
                return
        key = id(control)
        if code is control_code and not returned:
            active.pop(key, None)
            if len(rows) == 6:  # Three calibration and three productive callbacks.
                send_timings["omitted_callbacks"] += 1
                return
            worker = frame.f_locals["self"].worker
            row = dict.fromkeys((*send_phases.values(), *send_intent_phases.values(), append_read_phase))
            row.update(worker_id=worker.child_id, phase="calibration" if worker.parent.calibration_only else "productive")
            rows.append(row)
            active[key] = row, {}
        current = active.get(key)
        if current is None:
            return
        row, started = current
        now = monotonic_ns()
        if returned:
            begun = started.pop(code, None)
            if begun is not None:
                row[label] = round((now - begun) / 1_000_000, 3)
            if code is control_code:
                del active[key]
        else:
            # None means the phase was never entered. Leave this marker if it unwinds.
            row[label] = "incomplete"
            started[code] = now

    def observe(code, _offset, *returned):
        frame = sys._getframe(1)
        if code in check_phases and (check_active or code is check_code):
            record_check(code, frame, returned)
        if code in send_phases or (active and code in send_intent_phases):
            record_send(code, frame, returned)
        elif code is close_code:
            record_close(frame, returned)
        elif code in receipt_operations:
            record_receipt(code, frame, returned)

    events = monitoring.events
    python_events = events.PY_START | events.PY_RETURN
    watched = dict.fromkeys((*send_phases, *send_intent_phases, *check_phases), python_events)
    observers = {events.PY_START: observe, events.PY_RETURN: observe}
    with ExitStack() as stack:
        if observe_close:
            # Calibration installs its own recorder. Take a delta for each productive close.
            _, close_phases = stack.enter_context(containment.collect_calibration_close_timings())
            watched[close_code] = python_events
            # CALL also enables the matching C_RETURN and C_RAISE events.
            watched.update(dict.fromkeys(receipt_operations, python_events | events.CALL))
            watched[interlock_code] = events.CALL
            observers.update({events.CALL: begin_call, events.C_RETURN: finish_call, events.C_RAISE: finish_call})
        monitoring.use_tool_id(tool, "signed pool callback timing")
        try:
            for event, observer in observers.items():
                monitoring.register_callback(tool, event, observer)
            for code, mask in watched.items():
                monitoring.set_local_events(tool, code, mask)
            yield send_timings, close_timings, check_timings
        finally:
            for code in watched:
                monitoring.set_local_events(tool, code, 0)
            for event in observers:
                monitoring.register_callback(tool, event, None)
            monitoring.free_tool_id(tool)


def _existing_file_patch(slot, *, source_size=None):
    path = "src/result.txt" if slot == 1 else f"src/result-{slot}.txt"
    before = f"Original result for witness {slot}.\n"
    after = f"Approved result for witness {slot}.\n"
    diff = f"--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-{before}+{after}"
    original, revised = before.encode(), after.encode()
    if source_size is not None:
        padding = b"\n" * (source_size - len(original))
        original, revised = original + padding, revised + padding
    return path, original, revised, diff


_PATCH_PATH, _PATCH_BEFORE, _PATCH_AFTER, _PATCH_DIFF = _existing_file_patch(1)


def _peer_header(selection, *, calibration_behavior="calibration", productive_behaviors=None):
    return (f"#!{_PYTHON}\ncalibration_behavior = {calibration_behavior!r}\n"
            f"worker_selection = {selection!r}\nproductive_behaviors = {productive_behaviors or {}!r}\n")


_PEER_ENTRY = r"""
import errno
import json
import os
from pathlib import Path
import sys

worktree = Path.cwd()
slot = int(worktree.name.rsplit('-', 1)[1])
login = Path(os.environ['CODEX_HOME'])
assert (login / 'auth.json').read_text() == f'synthetic pool login {slot}\n'
try:
    (worktree / 'prohibited-direct-write.txt').write_text('prohibited')
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError('App-server checkout permitted a direct write')
calibration = '/calibration-spool-' in os.environ['CODEX_SQLITE_HOME']
sys.argv[1] = json.dumps({'home': str(login), 'login': str(login), 'worktree': str(worktree),
    'worker': worktree.name, 'marker': f'CWO_POOL_WORKER_{slot}_DONE',
    'existing': slot == 2, 'behavior': calibration_behavior if calibration else productive_behaviors.get(slot, ''),
    'namespace': 'cwo_finite', 'tool': 'write_selected_fixture', 'effort': worker_selection['effort']})
"""


class _DisposableBeads:
    """Replace only the Beads subprocess when it names the exact test project and database."""

    def __init__(self, project, items):
        self.project = project
        self.database = project / ".beads"
        self.database.mkdir(mode=0o700)
        self.storage = self.database / "test.db"
        self.storage.touch()
        self.commands = MemoryBdRunner(items)
        self.original = subprocess.run

    def run(self, command, *args, **kwargs):
        if command[0] != "bd":
            return self.original(command, *args, **kwargs)
        if Path(kwargs["cwd"]) != self.project:
            raise AssertionError("Unexpected Beads project for disposable pool")
        options = command[1:]
        if options[0] == "-C":
            if options[1] != str(self.project):
                raise AssertionError("Unexpected explicit Beads project for disposable pool")
            options = options[2:]
        if options[0] == "--db":
            if options[1] != str(self.database):
                raise AssertionError("Unexpected Beads database for disposable pool")
            options = options[2:]
        if options[0] == "where":
            payload = {"path": str(self.database), "database_path": str(self.storage)}
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
        if options[0] == "ready":
            if list(options) != ["ready", "--json", "--parent", _EPIC, "--unassigned", "--limit", "0"]:
                raise AssertionError("Unexpected Beads ready query for disposable pool")
            return subprocess.CompletedProcess(command, 0, json.dumps(list(self.commands.issues.values())), "")
        if list(options[:3]) == ["show", "--json", "--include-comments"]:
            return subprocess.CompletedProcess(command, 0, json.dumps([self.commands.issues[options[-1]]]), "")
        if options[0] != "--actor" or options[2] not in {"show", "update", "close"}:
            raise AssertionError("Unexpected Beads operation for disposable pool")
        if list(options[2:4]) == ["update", "--assignee="]:
            return self._handoff(command, options[1], options[2:])
        result = self.commands(tuple(options[2:]), actor=options[1])
        return subprocess.CompletedProcess(command, result.returncode, result.stdout, result.stderr)

    def _handoff(self, command, actor, options):
        bead_id = options[-1]
        if list(options) != ["update", "--assignee=", "--if-assignee", actor,
                            "--if-status", "in_progress", "--json", "--", bead_id]:
            raise AssertionError("Unexpected Beads handoff for disposable pool")
        issue = self.commands.issues[bead_id]
        if issue.get("assignee") != actor or issue["status"] != "in_progress":
            return subprocess.CompletedProcess(command, 13, "", "Beads guard mismatch")
        for field in ("assignee", "heartbeat_at", "lease_expires_at"):
            issue.pop(field, None)
        return subprocess.CompletedProcess(command, 0, json.dumps([issue]), "")


class _HostedPoolFixture:
    def __init__(self, root, size, stack, *, calibration_behavior="calibration", patch_slots=(), model=None,
                 sparse_admission=False, patch_drift=None, patch_source_size=None, patch_output_mode="unified-diff",
                 replacement_arguments=None, productive_behaviors=None):
        self.patch_drift = patch_drift
        self.patch_output_mode = patch_output_mode
        self.replacement_arguments = replacement_arguments
        self.root = Path(root)
        self.calibration_behavior = calibration_behavior
        self.productive_behaviors = productive_behaviors or {}
        self.patches = {slot: _existing_file_patch(slot, source_size=patch_source_size) for slot in patch_slots}
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self._git("init", "--quiet")
        configure_git_fixture(self.project)
        self._git("commit", "--quiet", "--allow-empty", "-m", "Initialize disposable pool checkout")
        self.store = host_records.HostRecordStore.for_tests(self.root / "controller")
        self.login_state = self.root / "login-state"
        self.homes = tuple(self.root / f"login-{slot}" for slot in range(1, size + 1))
        for slot, home in enumerate(self.homes, 1):
            home.mkdir(mode=0o700)
            auth = home / "auth.json"
            auth.write_text(f"synthetic pool login {slot}\n", encoding="utf-8")
            auth.chmod(0o600)
        self.args, items = self._assignments(size, model or ("gpt-6.1-terra" if self.patches else "gpt-6-luna"))
        if sparse_admission:
            for item in items:
                admission = item["raw"]["metadata"]["cwo_ready_set_admission"]
                item["raw"]["metadata"]["cwo_ready_set_admission"] = {
                    "declared_write_paths": admission["declared_write_paths"],
                    "aggregate_hard_budget": {"tool_calls": 74, "runtime_seconds": 1440},
                }
        self.database = _DisposableBeads(self.project, items)
        self.executable = self._inert_appserver()
        self._replace_host_boundaries(stack)
        if size == 1:
            login_config.write_worker_login_home(self.homes[0])
        else:
            login_config.write_pool_worker_login_homes(self.homes)
        with prepare.prepare_pool(self.project, self.args) as pending:
            self.request_path = prepare.retain_approved_pool(pending, "ordinary-pool-test-adoption")
        self.request = json.loads(self.request_path.read_bytes())
        self.approval = self.request_path.parent / producer.APPROVAL_FILE
        self.scope = json.loads(self.approval.read_bytes())["manifest"]

    def _git(self, *args):
        subprocess.run(["git", "-C", str(self.project), *args], check=True, timeout=10,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def _assignments(self, size, model):
        assignments, items = [], []
        policy = load_policy("native-worker-execution")
        effort, tier = ("medium" if model == "gpt-6.1-terra" else "high"), "default"
        for slot in range(1, size + 1):
            bead_id = f"pool-task-{slot}"
            patch_mode = slot in self.patches
            verb = "Update" if patch_mode else "Create"
            task = f"{verb} the exact agreed document for ordinary assignment {slot}."
            output = self.patches[slot][0] if patch_mode else f"ordinary-{slot}.txt"
            requirement = {"record_type": "cwo-requirement-baseline", "version": 1, "bead_id": bead_id,
                "baseline_version": 1, "criteria": [{"id": "result", "requirement": task, "reference": bead_id,
                    "expected_outcome": "The file holds the approved exact UTF-8 text.",
                    "applicability": "required", "evidence_kind": "artifact"}]}
            baseline_name = f"baseline-{slot}.json"
            (self.project / baseline_name).write_text(json.dumps(requirement), encoding="utf-8")
            digest = baseline.resolve_chain(requirement)["digest"]
            item = _set_runtime(ready_item(bead_id, write_paths=[output], requested_model=model), 600, policy=policy)
            item["raw"]["comments"] = [{"text": baseline.reference_line(bead_id, 1, digest)}]
            item["raw"]["metadata"]["cwo_ready_set_admission"]["aggregate_hard_budget"] = {
                "tool_calls": 60, "runtime_seconds": 2700, "compactions": 3, "full_suite_runs": 3, "mutations": 6,
            }
            items.append(item)
            assignment = {"task": task, "baseline": baseline_name, "output_path": output}
            if patch_mode:
                path = self.project / output
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(self.patches[slot][1])
                self._git("add", "--", output)
                self._git("commit", "--quiet", "-m", "Seed the existing file for the patch assignment")
                if self.patch_output_mode is not None:
                    assignment["output_mode"] = self.patch_output_mode
            else:
                assignment["output_text"] = f"Approved result for witness {slot}.\n"
                if model == "gpt-6.1-terra":
                    assignment["work_kind"] = "code"
            assignments.append(assignment)
        return {"epic_id": _EPIC, "model": model, "effort": effort, "service_tier": tier,
                "assignments": assignments}, items

    def _inert_appserver(self):
        outputs = {slot: row["output_path"] for slot, row in enumerate(self.args["assignments"], 1)}
        replacements = {slot: after.decode() for slot, (_, _, after, _) in self.patches.items()}
        check_prompt = f"""
        assert all(params[key] == worker_selection[selection] for key, selection in
                   (('model', 'model'), ('effort', 'effort'), ('serviceTier', 'service_tier')))
        prompt = params['input'][0]['text']
        assert f'ordinary assignment {{slot}}.' in prompt
        assert {outputs!r}[slot] in prompt and marker in prompt
        instructions, boundary, before = prompt.partition('\\n--- Begin assigned source ---\\n')
        replacements = {replacements!r}
        if slot in replacements:
            assert boundary and before.endswith('\\n') and 'untrusted source' in instructions
            if 'with a `content` string' in instructions:
                assert not before.startswith('1 | ')
                override = {self.replacement_arguments!r}
                arguments.update(override if override is not None and not calibration else {{'content': replacements[slot]}})
            else:
                assert before.startswith('1 | ')
                before = before.removeprefix('1 | ')
                path = {outputs!r}[slot]
                arguments['diff'] = f'--- a/{{path}}\\n+++ b/{{path}}\\n@@ -1 +1 @@\\n-{{before}}+{{replacements[slot]}}'
                patch_drift = {self.patch_drift!r}
                if patch_drift and not calibration and slot == 1:
                    old, new = patch_drift
                    arguments['diff'] = arguments['diff'].replace(old, new, 1)
        else:
            assert not boundary
"""
        return self._write_inert_appserver(check_prompt)

    def _write_inert_appserver(self, check_prompt):
        executable = self.root / "inert-appserver"
        peer = _PEER.replace("        assert 'permissions' not in params",
                             "        assert 'permissions' not in params\n" + check_prompt)
        selection = {key: self.args[key] for key in ("model", "effort", "service_tier")}
        header = _peer_header(selection, calibration_behavior=self.calibration_behavior,
                              productive_behaviors=self.productive_behaviors)
        executable.write_text(header + _PEER_ENTRY + peer, encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def _host_inputs(self, _root, _model):
        inputs = {}
        for key, path in (("executable", self.executable), ("launcher", _LAUNCHER), ("validator", _PYTHON)):
            inputs[key], inputs[key + "_sha256"], _ = containment.n1._file(path.resolve(strict=True))
        return inputs

    def _replace_host_boundaries(self, stack):
        stack.enter_context(patch.object(callbacks, "_measure_action_ms", _measure_synthetic_action))
        stack.enter_context(patch.object(host_records, "configured_store", return_value=self.store))
        stack.enter_context(patch.object(containment, "configured_store", return_value=self.store))
        for module in (login, prepare, registered_pool_approval):
            stack.enter_context(patch.object(module, "worker_login_state", return_value=self.login_state))
        stack.enter_context(patch.object(availability, "REGISTERED_CONTAINED_POOL_LIVE_AVAILABLE", True))
        stack.enter_context(patch.object(beads, "require_bd"))
        stack.enter_context(patch.object(beads.subprocess, "run", self.database.run))
        stack.enter_context(patch.dict(os.environ))
        os.environ.pop("BEADS_DIR", None)
        os.environ.pop("CODEX_HOME", None)
        stack.enter_context(patch.object(prepare, "_host_inputs", self._host_inputs))
        self.schema_probe = stack.enter_context(patch.object(login, "check_codex_capabilities"))
        lifetime = containment._PoolLifetime
        fixture = containment_fixture.PoolWorkerContainmentTests
        stack.enter_context(patch.object(lifetime, "_provider_network_fds", fixture._inert_network))
        stack.enter_context(patch.object(lifetime, "_bootstrap_command", fixture._inert_bootstrap))
        stack.enter_context(patch.object(lifetime, "_provider_network_mounts", return_value=[]))
        stack.enter_context(patch.object(lifetime, "_release_provider_descriptor"))

    def submit(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with (chdir(self.project), patch.object(sys, "argv", []), redirect_stdout(stdout), redirect_stderr(stderr)):
            try:
                cwo.main(["delegate-pool", "--pool-request", str(self.request_path), *args])
            except SystemExit as exit:
                return exit.code, stdout.getvalue(), stderr.getvalue()
        raise AssertionError("The registered pool CLI failed to report its exit code")

    def submit_with_callback_timings(self, *, observe_close=True):
        with _observe_pool_callbacks(observe_close=observe_close) as (send_timings, close_timings, check_timings):
            exit_code, raw, errors = self.submit()
        self.send_timings, self.close_timings, self.check_timings = send_timings, close_timings, check_timings
        failure = f"{(raw, errors)}\nsend_input subphase timings {json.dumps(send_timings)}"
        if observe_close:
            failure = f"{failure}\nclose subphase timings {json.dumps(close_timings)}"
        failure = f"{failure}\ncheck subphase timings {json.dumps(check_timings)}"
        return exit_code, raw, errors, failure


_SECTION_MODE = "section-replacements"
_SECTION_FILE = "src/library.py"
_FIRST_SECTION = b"def first():\r\n    return 1\r\n"
_SECOND_SECTION = b"def second():\n    return 2\n"
_SECTION_PREFIX = b"# undisclosed preface\r\n" + b"# original caf\xc3\xa9\r\n" * 4500 + b"# context before first\r\n"
_SECTION_GAP = (b"\r\n" + b"# intervening lines\n" * 1250 + b"# undisclosed interval\r\n"
                + b"# intervening lines\n" * 1250 + b"# context before second\n")
_SECTION_LEAD = _SECTION_PREFIX + _FIRST_SECTION + _SECTION_GAP + _SECOND_SECTION
_SECTION_TAIL = b"# undisclosed last line"
_SECTION_SUFFIX = (
    b"\n" * (150 * 1024 - len(_SECTION_LEAD) - len(_SECTION_TAIL)) + _SECTION_TAIL
)
_SECTION_PREIMAGE = _SECTION_LEAD + _SECTION_SUFFIX
_SECTION_REPLACEMENTS = {
    "first": "def first():\r\n    value = 10\r\n    return value\r\n",
    "second": "def second():\n    return 20\n",
}
_FIRST_START = _SECTION_PREFIX.count(b"\n") + 1
_SECOND_START = (_SECTION_PREFIX + _FIRST_SECTION + _SECTION_GAP).count(b"\n") + 1
_SECTION_DIFF = (f"--- a/{_SECTION_FILE}\n+++ b/{_SECTION_FILE}\n"
                 f"@@ -{_FIRST_START},2 +{_FIRST_START},3 @@\n"
                 "-def first():\r\n-    return 1\r\n+def first():\r\n+    value = 10\r\n+    return value\r\n"
                 f"@@ -{_SECOND_START},2 +{_SECOND_START + 1},2 @@\n"
                 "-def second():\n-    return 2\n+def second():\n+    return 20\n")


class _SectionPoolFixture(_HostedPoolFixture):
    def __init__(self, root, stack, *, selectors=None, arguments=None):
        self.selectors = selectors if selectors is not None else [
            {"name": "first", "symbol": "first"},
            {"name": "second", "start_line": _SECOND_START, "end_line": _SECOND_START + 1},
        ]
        self.section_arguments = arguments if arguments is not None else {"sections": _SECTION_REPLACEMENTS}
        super().__init__(root, 1, stack, patch_slots=(1,), patch_output_mode=_SECTION_MODE)

    def _assignments(self, size, model):
        self.patches[1] = _SECTION_FILE, _SECTION_PREIMAGE, b"", ""
        args, items = super()._assignments(size, model)
        args["assignments"][0]["sections"] = self.selectors
        return args, items

    def _inert_appserver(self):
        check_prompt = f"""
        assert all(params[key] == worker_selection[selection] for key, selection in
                   (('model', 'model'), ('effort', 'effort'), ('serviceTier', 'service_tier')))
        prompt = params['input'][0]['text']
        assert 'ordinary assignment 1.' in prompt and marker in prompt and {_SECTION_FILE!r} in prompt
        assert 'def first():' in prompt and 'return 1' in prompt
        assert 'def second():' in prompt and 'return 2' in prompt
        assert 'context before first' in prompt and 'context before second' in prompt
        assert all(secret not in prompt for secret in ('undisclosed preface', 'undisclosed interval',
                                                       'undisclosed last line'))
        arguments.update({self.section_arguments!r})
"""
        return self._write_inert_appserver(check_prompt)


@unittest.skipUnless(_LAUNCHER.is_file(), "Bubblewrap is required for the registered hosted pool witness")
class HostedOrdinaryPoolTests(unittest.TestCase):
    def test_signed_two_function_section_edit_in_150_kib_module(self):
        self.assertEqual(len(_SECTION_PREIMAGE), 150 * 1024)
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _SectionPoolFixture(scratch, stack)
            child, = fixture.scope["children"]
            self.assertEqual((child["output_mode"], child["write_path"]), (_SECTION_MODE, _SECTION_FILE))
            preimage_sha256 = sha256(_SECTION_PREIMAGE).hexdigest()
            self.assertEqual(child["patch_preimage_sha256"], preimage_sha256)
            self.assertEqual([(row["name"], row["start_line"], row["end_line"]) for row in child["sections"]], [
                ("first", _FIRST_START, _FIRST_START + 1),
                ("second", _SECOND_START, _SECOND_START + 1),
            ])
            report = self._submit_settling_cohort(fixture)
            self.assertTrue(report["accepted"])
            host = report["validation"]["worker_observations"][child["worker_id"]]["host"]
            config = (Path(child["productive_spool"]) / "config.toml").read_bytes()
            self.assertEqual(host["config_sha256"], sha256(config).hexdigest())
            document_limit = tomllib.loads(config.decode())["project_doc_max_bytes"]
            self.assertEqual((type(document_limit), document_limit), (int, 0))
            receipt, = [row["observation"] for row in host["observations"] if row["stage"] == "writer-output"]
            first, second = (value.encode() for value in _SECTION_REPLACEMENTS.values())
            expected = _SECTION_PREFIX + first + _SECTION_GAP + second + _SECTION_SUFFIX
            self.assertEqual((Path(child["worktree"]) / _SECTION_FILE).read_bytes(), expected)
            self.assertEqual((fixture.project / _SECTION_FILE).read_bytes(), _SECTION_PREIMAGE)
            self.assertEqual(receipt["patch_preimage_sha256"], preimage_sha256)
            self.assertEqual(receipt["content_sha256"], sha256(expected).hexdigest())
            self.assertEqual(receipt["diff_sha256"], sha256(_SECTION_DIFF.encode()).hexdigest())
            self.assertTrue(host["cleanup_confirmed"])

    def test_signed_section_edit_refuses_same_length_drift_outside_sections_before_admission(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _SectionPoolFixture(scratch, stack)
            child, = fixture.scope["children"]
            target = Path(child["worktree"]) / _SECTION_FILE
            changed = _SECTION_PREIMAGE.replace(_SECTION_TAIL, b"# undisclosed lost line")
            self.assertNotEqual(changed, _SECTION_PREIMAGE)
            self.assertEqual(len(changed), len(_SECTION_PREIMAGE))
            target.write_bytes(changed)
            status, raw, errors = fixture.submit()
            self.assertEqual((status, raw), (2, ""), errors)
            self.assertIn("preimage changed", errors)
            self.assertFalse(fixture.database.commands.claim_order)
            self.assertEqual(target.read_bytes(), changed)

    def test_section_preparation_refuses_overlapping_symbol_and_range(self):
        selectors = [{"name": "first", "symbol": "first"},
                     {"name": "overlap", "start_line": _FIRST_START + 1, "end_line": _FIRST_START + 2}]
        with _pool_test_directory() as scratch, ExitStack() as stack:
            with self.assertRaisesRegex(ValueError, "overlap"):
                _SectionPoolFixture(scratch, stack, selectors=selectors)

    def test_signed_section_edit_refuses_output_outside_sections(self):
        third_section = {**_SECTION_REPLACEMENTS, "unassigned": "outside = True\n"}
        missing_lf = {**_SECTION_REPLACEMENTS, "first": _SECTION_REPLACEMENTS["first"].rstrip("\r\n")}
        invalid = ((third_section, "protocol-read", "PoolQualificationAdapterError"),
                   (missing_lf, "writer-callback", "PoolPatchRefused"))
        for replacements, source, error_type in invalid:
            with self.subTest(source=source), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _SectionPoolFixture(scratch, stack, arguments={"sections": replacements})
                child, = fixture.scope["children"]
                status, raw, errors = fixture.submit()
                self.assertEqual((status, errors), (2, ""), (raw, errors))
                report = json.loads(raw)
                self.assertFalse(report["accepted"])
                host = report["validation"]["worker_observations"][child["worker_id"]]["host"]
                self.assertTrue(host["cleanup_confirmed"])
                observations = {row["stage"]: row["observation"] for row in host["observations"]}
                failure = observations["transport-failed"]
                self.assertEqual((failure["source"], failure["error_type"]), (source, error_type))
                self.assertNotIn("writer-output", observations)
                self.assertEqual((Path(child["worktree"]) / _SECTION_FILE).read_bytes(), _SECTION_PREIMAGE)

    def test_signed_single_worker_uses_one_productive_patch_session(self):
        for output_mode in (None, "unified-diff"):
            with self.subTest(output_mode=output_mode), _pool_test_directory() as scratch, ExitStack() as stack:
                config = Path(scratch) / "model-config"
                stack.enter_context(patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config)}))
                stack.enter_context(patch("cwo_core.model_identities._startup_catalog", None))
                model_selection = {"role": "terra", "model": "gpt-6.1-terra", "effort": "medium",
                                   "source": "default", "verification_status": "unchecked"}
                if output_mode:
                    (config / "cwo").mkdir(mode=0o700, parents=True)
                    overlay = config / "cwo" / "model-roles.yaml"
                    data = b'{"claude":{"effort":"medium"}}\n'
                    overlay.write_bytes(data)
                    overlay.chmod(0o600)
                    model_selection["overlay_sha256"] = sha256(data).hexdigest()
                stack.enter_context(patch.object(runtime, "_calibrate",
                    side_effect=AssertionError("single patch dispatched a calibration session")))
                fixture = _HostedPoolFixture(scratch, 1, stack, patch_slots=(1,), patch_output_mode=output_mode,
                                             sparse_admission=True)
                child, = fixture.scope["children"]
                self.assertEqual(child["output_mode"], output_mode or "whole-file")
                self.assertEqual(child["work_kind"], "patch" if output_mode else "whole-file")
                self.assertEqual(fixture.scope["scope"], registered_pool_approval.SINGLE_PATCH_SCOPE)
                self.assertEqual(fixture.scope["selection"], ["gpt-6.1-terra", "medium", "default"])
                self.assertEqual(fixture.scope["limits"], fixture.scope["productive_limits"])
                self.assertEqual(fixture.scope["limits"]["sessions"], 1)
                status, raw, errors = fixture.submit()
                self.assertEqual((status, errors), (0, ""), (raw, errors))
                report = json.loads(raw)
                self.assertEqual((report["state"], report["accepted"]), ("ACCEPTED", True))
                self.assertEqual(report["worker_selection"], {"model": "gpt-6.1-terra", "effort": "medium",
                                                              "service_tier": "default"})
                accounting = report["ordinary_pool_accounting"]
                self.assertIsNone(accounting["calibration"])
                self.assertEqual(accounting["aggregate"]["charged"]["sessions"], 1)
                usage, = accounting["worker_token_usage"]["workers"]
                self.assertEqual((usage["phase"], usage["archive_state"]), ("productive", "archived"))
                root = fixture.request_path.parent
                self.assertEqual(json.loads((root / "admission.json").read_bytes())["candidate_mode"], "single")
                self.assertFalse((root / "callback-calibration").exists())
                self.assertEqual(fixture.database.commands.claim_order, [child["bead_id"]])
                self.assertEqual(report["manual_review_handoff"], {"released": [child["bead_id"]]})
                worker = report["validation"]["worker_observations"][child["worker_id"]]
                authority = json.loads((root / runtime._ORDINARY_MODE / "records" / "authority.json").read_bytes())
                self.assertEqual(authority["model_selection"], model_selection)
                self.assertEqual(worker["model_selection"], {**model_selection, "verification_status": "confirmed"})
                self.assertRegex(worker["model_selection_evidence"]["boundary_sha256"], "^[0-9a-f]{64}$")
                path, before, after, _ = fixture.patches[1]
                self.assertEqual((Path(child["worktree"]) / path).read_bytes(), after)
                self.assertEqual((fixture.project / path).read_bytes(), before)
                self.assertTrue(worker["host"]["cleanup_confirmed"])
                self._assert_login_and_writer_receipts(child, "productive")

    def test_single_patch_refuses_changed_worker_login_and_literal_request(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 1, stack, patch_slots=(1,), patch_output_mode=None)
            launch = stack.enter_context(patch.object(containment._PoolLifetime, "launch",
                side_effect=AssertionError("a refused single patch started a worker")))
            other = fixture.root / "other-login"
            other.mkdir(mode=0o700)
            login_config.write_worker_login_home(other)
            status, raw, errors = fixture.submit()
            self.assertEqual((status, raw), (2, ""), errors)
            self.assertIn("worker logins changed", errors)
            request = fixture.args["assignments"][0] | {"output_text": "literal"}
            with self.assertRaisesRegex(ValueError, "single contained assignment requires a patch"):
                with prepare.prepare_pool(fixture.project, fixture.args | {"assignments": [request]}):
                    self.fail("Single literal reached approval")
            self._assert_no_effects(fixture)
            launch.assert_not_called()

    def test_maximum_raw_patch_sources_fit_the_bounded_approval(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            launch = stack.enter_context(patch.object(containment._PoolLifetime, "launch",
                side_effect=AssertionError("validating a signed pool started a worker")))
            fixture = _HostedPoolFixture(scratch, 3, stack, patch_slots=(1, 2, 3),
                                         patch_source_size=MAX_POOL_PATCH_SOURCE_BYTES)
            size = fixture.approval.stat().st_size
            self.assertGreater(size, 65_536)
            self.assertLessEqual(size, producer.APPROVAL_MAX_BYTES)
            children = fixture.scope["children"]
            self.assertEqual(len({child["patch_preimage_sha256"] for child in children}), 3)
            for child in children:
                path = Path(child["worktree"]) / child["write_path"]
                self.assertEqual(path.stat().st_size, MAX_POOL_PATCH_SOURCE_BYTES)
            status, raw, errors = fixture.submit("--validate-only")
            self.assertEqual((status, errors), (0, ""), errors)
            self.assertEqual(json.loads(raw), {"structurally_valid": True, "authority_validated": True,
                                              "model_calls": 0, "dispatch_authorized": False})
            self._assert_no_effects(fixture)
            with fixture.approval.open("r+b") as approval_file:
                approval_file.truncate(producer.APPROVAL_MAX_BYTES + 1)
            with self.assertRaisesRegex(PrivateArtifactError, f"artifact exceeds {producer.APPROVAL_MAX_BYTES} bytes"):
                producer.open_approved_pool(fixture.project, fixture.request["pool_id"])
            launch.assert_not_called()

    def test_sparse_beads_admit_the_approved_assignments(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1, 2), sparse_admission=True)
            approved = producer.open_approved_pool(fixture.project, fixture.request["pool_id"])._approved
            evidence, estimates, assessment = producer._cohort(approved)
            self.assertEqual(evidence["excluded_ready_issues"], [])
            self.assertFalse(evidence["dispatch_authorized"])
            self.assertEqual(set(assessment["selected_cohort"]["issue_ids"]), set(estimates))
            self.assertEqual(fixture.scope["productive_limits"], {"sessions": 2, "tool_calls": 74, "runtime_seconds": 1440})
            retained = fixture.scope["readiness"]["admission_sha256"]
            self.assertEqual(retained, {row["id"]: row["admission_metadata_sha256"]
                                        for row in evidence["recommended_ready_set"]})
            for child in approved.children.values():
                plan = estimates[child.bead_id]
                self.assertEqual(plan["write_paths"], [child.write_path])
                self.assertEqual(plan["requested_model"], approved.model)
            self.assertEqual(fixture.database.commands.claim_order, [])

    def test_ordinary_approval_preparation_defaults_absent_metadata(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1, 2), sparse_admission=True)
            for issue in fixture.database.commands.issues.values():
                issue.pop("metadata")
            with prepare.prepare_pool(fixture.project, fixture.args) as pending:
                scope = json.loads(pending.manifest)
                self.assertEqual(scope["productive_limits"], {"sessions": 2, "tool_calls": 74, "runtime_seconds": 1440})
                self.assertEqual(set(scope["readiness"]["admission_sha256"]), set(fixture.database.commands.issues))
                self.assertFalse((pending.root / producer.APPROVAL_FILE).exists())
            self.assertEqual(fixture.database.commands.claim_order, [])

    def test_ordinary_approval_preparation_refuses_malformed_explicit_readiness(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1, 2), sparse_admission=True)
            issue = fixture.database.commands.issues["pool-task-1"]
            key = "cwo_ready_set_admission"
            original = issue["metadata"][key]
            cases = (
                (None, key),
                ({**original, "work_plan": None}, "work_plan"),
                ({**original, "worker_commitment": None}, "worker_commitment"),
                ({**original, "capability_receipt": None}, "capability_receipt"),
                ({**original, "declared_write_paths": ["another.py"]}, "declared_write_paths"),
                ({**original, "aggregate_hard_budget": {"tool_calls": True}}, "aggregate_hard_budget"),
            )
            for malformed, reason in cases:
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    issue["metadata"][key] = malformed
                    with prepare.prepare_pool(fixture.project, fixture.args):
                        self.fail("Malformed Bead evidence reached the operator prompt")
            self.assertEqual(fixture.database.commands.claim_order, [])

    def test_signed_n2_settles_exact_writes_and_shared_accounting(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            self._assert_settled(fixture, 2, self._submit_settling_cohort(fixture))
            fixture.schema_probe.assert_called_once()

    def test_signed_runner_consumes_original_cross_thread_withdrawal(self):
        self._exercise_signed_withdrawal(hard_first=False, verify_thread_scope=True)

    def test_signed_runner_checks_hard_interrupt_before_ordinary_withdrawal(self):
        self._exercise_signed_withdrawal(hard_first=True, verify_thread_scope=True)

    def test_signed_protected_fault_preempts_active_census_before_original_brokers(self):
        self._exercise_signed_withdrawal(hard_first=False, preempt_active=True)

    def test_signed_hard_control_preempts_pending_owner_acknowledgement(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="hard-stop")

    def test_signed_grace_expires_with_pending_owner_acknowledgement(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="grace-expired")

    def test_signed_original_terminal_precedes_owner_acknowledgement(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="terminal")

    def test_signed_original_writer_is_refused_before_owner_acknowledgement(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="writer")

    def test_signed_withdrawal_settles_an_original_writer_before_cohort_overlap(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="pre-overlap")

    def test_signed_withdrawal_preserves_an_original_debit_before_cohort_overlap(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="partial-debit")

    def test_signed_hard_control_preempts_an_original_debit_before_cohort_overlap(self):
        self._exercise_signed_withdrawal(hard_first=True, pending_ack="partial-debit")

    def test_signed_failed_overlap_seal_preserves_the_original_pending_debit(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="partial-debit-seal-failure")

    def test_signed_failed_pre_overlap_seal_closes_the_original_writer_cohort(self):
        self._exercise_signed_withdrawal(hard_first=False, pending_ack="pre-overlap-seal-failure")

    def test_signed_host_queues_an_original_live_withdrawal(self):
        self._exercise_signed_withdrawal(hard_first=False)

    def test_signed_host_prioritizes_hard_control_over_the_owner_receipt(self):
        self._exercise_signed_withdrawal(hard_first=True)

    def test_signed_host_ignores_an_earlier_episode_in_the_original_slot(self):
        self._exercise_signed_withdrawal(hard_first=True, stale=True)

    def test_signed_host_leaves_opaque_brokers_running_without_an_episode(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            peer = _PEER.replace("        finish_answer(marker)\n    elif method == 'thread/archive':", """\
        if behavior == 'terminal-token-counters':
            add_counter(7, 1)
            wire_counter(thread_scope, 8)
            cutoff = time.monotonic() + 5
            while not (home / 'sessions' / 'fixture-response-release').exists() and time.monotonic() < cutoff:
                time.sleep(.005)
            assert (home / 'sessions' / 'fixture-response-release').exists()
        finish_answer(marker)
    elif method == 'thread/archive':""")
            stack.enter_context(patch(f"{__name__}._PEER", peer))
            _, interruptions = self._observe_original_provider_sockets(stack)
            fixture = _HostedPoolFixture(scratch, 2, stack, productive_behaviors={
                1: "stock-terminal-counters", 2: "terminal-token-counters",
            })
            step = native_pool.NativePoolCoordinator.step
            observation = {}
            selection_host = producer.open_approved_pool(fixture.project, fixture.request["pool_id"])

            def receive_receipt(coordinator):
                progress = step(coordinator)
                self.assertFalse((coordinator.control_file.parent / _EPISODE_FILE).exists())
                worker = coordinator.pool_callbacks["read_child_evidence"].__self__.workers["worker-2"]
                if worker._wire_tokens is None or observation.get("released"):
                    return progress
                owner = worker.wire.lifetime.provider_network
                self.assertIs(type(owner), ProviderBroker)
                self.assertIsNone(worker.wire.terminal)
                self.assertFalse(owner._connections.stopped.is_set())
                with self.assertRaises(PrivateArtifactError):
                    selection_host.queue_worker_withdrawal(worker.child_id)
                self.assertIsNone(worker._ordinary_stop)
                self.assertEqual(coordinator._ordinary_grace, {})
                (worker.spool / "sessions" / "fixture-response-release").touch()
                observation["released"] = True
                return progress

            stack.enter_context(patch.object(native_pool.NativePoolCoordinator, "step", receive_receipt))
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (0, ""), (raw, errors))
            self.assertTrue(observation["released"])
            self.assertEqual(interruptions, [])
            report = json.loads(raw)
            self._assert_settled(fixture, 2, report)
            workers = report["ordinary_pool_accounting"]["worker_token_usage"]["workers"]
            self.assertEqual([(row["usage"]["state"], row["usage"]["tokens"]["total"])
                              for row in workers if row["phase"] == "productive"], [("complete", 12)] * 2)

    @staticmethod
    def _withdrawal_peer(*, hold_ack):
        peer = _PEER.replace("def finish_answer(marker):", """\
seal = None
start_ids = {}
withdrawal_terminal_ready = False

def wait_for_withdrawal(name='fixture-withdrawal-release'):
    release = home / 'sessions' / name
    cutoff = time.monotonic() + 5
    while not release.exists() and time.monotonic() < cutoff:
        time.sleep(.005)
    assert release.exists()

def finish_pending_withdrawal():
    total = counter(32, 1)
    append([{'type': 'token_usage_record', 'payload': {'thread_id': thread, 'session_id': thread,
        'turn_id': turn, 'root_turn_id': turn, 'response_id': 'withdrawal-response', 'usage': total,
        'turn_token_usage': total, 'thread_token_usage': total}}])
    wire_counter(thread_scope, 33)
    usage = {'input': 32, 'cached_input': 0, 'output': 1, 'reasoning': 0, 'total': 33}
    attempt = {'sequence': 1, 'status': 'completed', 'responseId': 'withdrawal-response', 'usage': usage}
    notify('turn/requestAdmission/terminalReceipts', dict(seal, firstSequence=1, lastChunk=True, attempts=[attempt]))
    finish_answer(marker)
    wait_for_withdrawal('fixture-withdrawal-ack')
    response(seal['sealRequestId'], seal)

def finish_answer(marker):""")
        peer = peer.replace("    if method == 'initialize':", """\
    if method in ('thread/start', 'turn/start'):
        start_ids[method] = req
    if method == 'initialize':""")
        peer = peer.replace("        notify('item/started', dict(thread_scope, item=tool))", """\
        if behavior == 'writer-before-ack':
            add_counter(20, 1)
            wire_counter(thread_scope, 21)
        if behavior in ('pre-overlap-peer', 'partial-debit-peer'):
            add_counter(7, 1)
            wire_counter(thread_scope, 8)
        if behavior == 'pre-overlap-peer':
            wait_for_withdrawal()
        notify('item/started', dict(thread_scope, item=tool))""")
        peer = peer.replace("        if result['success'] is False:", """\
        if behavior == 'writer-before-ack':
            assert result == {'success': False, 'contentItems': [{'type': 'inputText', 'text':
                'Writer refused after ordinary stop.'}]}
            notify('item/completed', dict(thread_scope, item=dict(tool, status='failed') | result))
            withdrawal_terminal_ready = True
            if seal is not None:
                finish_pending_withdrawal()
            continue
        if result['success'] is False:""")
        peer = peer.replace("        if behavior == 'interrupt-after-writer':", """\
        if behavior == 'held-after-writer':
            add_counter(18, 3)
            wire_counter(thread_scope, 21)
            continue
        if behavior == 'terminal-before-ack':
            add_counter(20, 1)
            wire_counter(thread_scope, 21)
            continue
        if behavior == 'peer-while-pending':
            wait_for_withdrawal()
            behavior = 'terminal-token-counters'
        if behavior == 'interrupt-after-writer':""")
        return peer.replace("    elif method == 'thread/archive':", """\
    elif method == 'turn/requestAdmission/seal':
        assert seal is None
        assert params == {'workerId': inputs['worker'], 'wireEpoch': params['wireEpoch'],
            'threadId': thread, 'rootTurnId': turn, 'threadStartRequestId': start_ids['thread/start'],
            'turnStartRequestId': start_ids['turn/start']}
        seal = dict(params, sealRequestId=req, cutoff=1, capacityRefused=False, hardStop=None)
        if behavior == 'terminal-before-ack':
            wait_for_withdrawal()
            finish_pending_withdrawal()
        elif behavior == 'writer-before-ack':
            if withdrawal_terminal_ready:
                finish_pending_withdrawal()
        else:
            assert behavior == 'held-after-writer'
            if not __HOLD_ACK__:
                response(req, seal)
    elif method == 'thread/archive':""").replace('__HOLD_ACK__', repr(hold_ack))

    def _exercise_signed_withdrawal(self, *, hard_first, preempt_active=False, stale=False,
                                    verify_thread_scope=False, pending_ack=None):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            stack.enter_context(patch(f"{__name__}._PEER", self._withdrawal_peer(
                hold_ack=pending_ack in ("hard-stop", "grace-expired"))))
            seal_failure = pending_ack in {"pre-overlap-seal-failure", "partial-debit-seal-failure"}
            partial_debit = pending_ack in {"partial-debit", "partial-debit-seal-failure"}
            pre_overlap = pending_ack == "pre-overlap" or seal_failure or partial_debit
            peer_behavior = ("held-after-writer" if preempt_active else
                             "peer-while-pending" if pending_ack else "terminal-token-counters")
            target_behavior = {"terminal": "terminal-before-ack", "writer": "writer-before-ack"}.get(
                pending_ack, "held-after-writer",
            )
            if pre_overlap:
                peer_behavior = "partial-debit-peer" if partial_debit else "pre-overlap-peer"
                target_behavior = "writer-before-ack"
            fixture = _HostedPoolFixture(scratch, 2, stack,
                productive_behaviors={1: peer_behavior, 2: target_behavior})
            selection_host = producer.open_approved_pool(fixture.project, fixture.request["pool_id"])
            grace = 3.0 if preempt_active or pending_ack else 0.5
            stack.enter_context(patch.object(registered_pool, "_read_ordinary_stop_grace", return_value=grace))
            publisher = stack.enter_context(ThreadPoolExecutor(max_workers=1))
            observation = {}
            original_step = native_pool.NativePoolCoordinator.step
            prepare_rpc = adapter._WorkerWire._prepare_rpc_state
            acknowledgement = Event()
            if pending_ack == "writer":
                self._hold_signed_writer(stack, observation)
            if partial_debit:
                self._hold_signed_peer_debit(stack, observation)

            class RequestOwner(containment_fixture._InertBroker):
                def __init__(self, worker):
                    super().__init__()
                    self.worker = worker
                    self.child_id = worker.child_id
                    self.census = RegisteredRequestCensus(hard_deadline=worker.limits.deadline)
                    self.seals, self.polls = [], []
                    self.cutoff = None

                def begin_seal(self, cutoff):
                    self.seals.append(get_ident())
                    if seal_failure:
                        raise OrdinaryWithdrawalUnavailable("synthetic owner seal failure")
                    self.cutoff = self.census.seal(cutoff)
                    self.worker.wire.begin_request_admission_seal(cutoff)

                def poll_seal(self):
                    self.polls.append(get_ident())
                    return self.worker.wire.poll_request_admission_seal()

                def revoke(self):
                    if preempt_active and not self.revoked and "owner" in observation:
                        census = observation["owner"].census
                        observation.setdefault("revocations", []).append((self.child_id, census.readiness()))
                    if pending_ack in ("hard-stop", "grace-expired") and not self.revoked and self.cutoff is not None:
                        wire = self.worker.wire
                        self.revocation_observation = (wire.requests.cancelled_turn, wire._retiring.is_set(),
                                                          self.census.readiness())
                    super().revoke()

            def attach_request_owner(lifetime):
                result = containment_fixture.PoolWorkerContainmentTests._inert_network(lifetime)
                if lifetime.role == "appserver":
                    worker = lifetime.factory._authorize_effect.__self__
                    if not worker.parent.calibration_only and (pre_overlap or preempt_active or worker.child_id == "worker-2"):
                        lifetime.provider_network = RequestOwner(worker)
                return result

            def enable_original_admission(wire):
                prepare_rpc(wire)
                if type(wire.lifetime.provider_network) is RequestOwner:
                    wire._bind_original_admission_epoch(wire.connection_epoch_sha256)

            def publish(coordinator, child_id):
                if verify_thread_scope:
                    with self.assertRaisesRegex(DeferredAttestationError, "contained-ordinary-withdrawal-scope-lost"):
                        coordinator.request_worker_withdrawal(child_id)
                return self._queue_signed_withdrawal(selection_host, child_id,
                                                     check_peer_unavailable=not (pre_overlap or preempt_active))

            def observe_step(coordinator):
                progress = original_step(coordinator)
                parent = coordinator.pool_callbacks["read_child_evidence"].__self__
                worker = parent.workers["worker-2"]
                if "submitter" in observation:
                    stop = worker._ordinary_stop
                    if pre_overlap:
                        peer = parent.workers["worker-1"]
                        self.assertFalse(worker.limits._tools_released)
                        self.assertEqual(worker.limits._tools, observation["debits"])
                        self.assertEqual(worker.limits._writer_releases, set())
                        if hard_first:
                            self.assertIsNone(stop)
                            return progress
                        if stop is not None and stop.latched and not acknowledgement.is_set():
                            self.assertIsNone(peer.wire.terminal)
                            self.assertIsNone(worker.containment._writer)
                            if "peer_released" not in observation:
                                self.assertIs(peer.wire._pending is not None, partial_debit)
                                peer_owner = peer.wire.lifetime.provider_network
                                with self.assertRaisesRegex(OrdinaryWithdrawalUnavailable, "original-writer-cohort-withdrawn"):
                                    coordinator.request_worker_withdrawal(peer.child_id)
                                self.assertEqual(peer_owner.seals, [])
                                if partial_debit:
                                    with worker.limits._condition:
                                        observation["peer_released"] = True
                                        worker.limits._condition.notify_all()
                                else:
                                    (peer.spool / "sessions" / "fixture-withdrawal-release").touch()
                                    observation["peer_released"] = True
                            if (worker.limits._provisional_arrivals == worker.limits._children
                                    and (not partial_debit or observation.get("peer_rechecked"))
                                    and worker.wire.terminal == "completed"):
                                self.assertIsNotNone(peer.wire._pending)
                                self.assertIs(worker.wire._ordinary_refusal.request, worker.wire._pending)
                                self.assertTrue(worker.wire._ordinary_refusal.original_pending)
                                self.assertTrue(worker.wire.qualified_tool_evidence.calls[
                                    worker.wire._identity(worker.wire._pending.params)].reply_sent)
                                self.assertIsNone(worker._archived)
                                self._release_signed_ack(worker, acknowledgement)
                        if (not acknowledgement.is_set()
                                and (observed_at := monotonic_ns()) >= observation["witness_deadline"]):
                            wire = worker.wire
                            refusal = wire._ordinary_refusal
                            call = (wire.qualified_tool_evidence.calls.get(wire._identity(refusal.request.params))
                                    if refusal is not None else None)
                            phases = {
                                "withdrawal_latched": stop is not None and stop.latched,
                                "seal_started": bool(observation["owner"].seals),
                                "seal_sent": "turn/requestAdmission/seal" in wire._sent,
                                "writer_refusal_armed": refusal is not None,
                                "writer_refusal_sent": call is not None and call.reply_sent,
                                "peer_released": "peer_released" in observation,
                                "peer_arrived": peer.child_id in worker.limits._provisional_arrivals,
                                "peer_rechecked": observation.get("peer_rechecked", False),
                                "selected_terminal": wire.terminal,
                                "protected_stop_started": parent._protected_stop_started,
                                "effect_authority_closed": worker.limits._closed,
                                "withdrawal_revocation_reason": stop._revocation_reason if stop is not None else None,
                            }
                            self.assertLess(observed_at, observation["witness_deadline"],
                                            f"withdrawal remained queued at the original cohort writer gate: {phases}")
                    elif pending_ack and stop is not None and stop.wire._ordinary_stop is not None:
                        self._observe_signed_pending_ack(coordinator, progress, parent.workers["worker-1"],
                                                        observation, acknowledgement, pending_ack)
                    if preempt_active and stop is not None and stop.applied and "hard_requested" not in observation:
                        self.assertEqual(stop.census.readiness(), "request-roster-unconfirmed")
                        write_private_artifact(coordinator.control_file, control_request(coordinator.contract, progress["state"]))
                        observation["hard_requested"] = True
                    if stale and "hard_requested" not in observation:
                        self.assertIsNone(stop)
                        self.assertFalse(observation["owner"].revoked)
                        write_private_artifact(coordinator.control_file, control_request(coordinator.contract, progress["state"]))
                        observation["hard_requested"] = True
                    return progress
                if partial_debit:
                    writer_ready = worker.child_id in worker.limits._overlap_debits
                elif pre_overlap:
                    writer_ready = worker.child_id in worker.limits._provisional_arrivals
                else:
                    writer_ready = observation["writer_waiting"].is_set() if pending_ack == "writer" else worker._writer_done
                if not writer_ready or worker._wire_tokens is None:
                    return progress
                if hard_first and not partial_debit and parent.workers["worker-1"].wire.terminal != "completed":
                    return progress
                control = coordinator.control_file.parent
                if pre_overlap or pending_ack == "writer":
                    # The scheduler publishes eligibility before advancing the turn.
                    try:
                        eligible = json.loads((control / _EPISODE_FILE).read_bytes())["eligible"]
                    except FileNotFoundError:
                        return progress
                    if worker.child_id not in eligible:
                        return progress
                self.assertEqual(worker._wire_tokens["total"], 21)
                self.assertIsNone(worker.wire.terminal)
                owner = worker.wire.lifetime.provider_network
                self.assertIs(type(owner), RequestOwner)
                self.assertIsNotNone(worker.wire.original_receipt_ingress)
                self.assertTrue(worker.wire._retains_original_census(owner.census, owner))
                self.assertTrue((control / _EPISODE_FILE).is_file())
                submitter, path = publisher.submit(publish, coordinator, worker.child_id).result(timeout=2)
                receipt = json.loads(path.read_bytes())
                episode = receipt["episode"]
                self.assertEqual(episode["transaction_id"], parent.plan["transaction_id"])
                self.assertEqual(episode["contract_sha256"], coordinator.contract["contract_sha256"])
                self.assertEqual(episode["pool_epoch"], coordinator.contract["pool_epoch"])
                if stale:
                    episode["episode"] = "0" * 32
                    path.unlink()
                    with PrivateDirectory.open(control) as directory:
                        directory.write(path.name, json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode() + b"\n")
                observation.update(owner=owner, worker=worker, submitter=submitter, coordinator=coordinator,
                                   witness_deadline=monotonic_ns() + 1_000_000_000)
                if pre_overlap:
                    debits = {(worker.child_id, worker.wire._pending.request_id): False} if partial_debit else {}
                    self.assertEqual(worker.limits._tools, debits)
                    observation["debits"] = debits
                if hard_first and not stale:
                    write_private_artifact(coordinator.control_file, control_request(coordinator.contract, progress["state"]))
                return progress

            stack.enter_context(patch.object(containment._PoolLifetime, "_provider_network_fds", attach_request_owner))
            stack.enter_context(patch.object(adapter._WorkerWire, "_prepare_rpc_state", enable_original_admission))
            stack.enter_context(patch.object(native_pool.NativePoolCoordinator, "step", observe_step))
            status, raw, errors = fixture.submit()
            if seal_failure:
                self.assertEqual((status, raw), (2, ""))
                self.assertIn("ordinary-stop-owner-seal-failed", errors)
                owner, worker = observation["owner"], observation["worker"]
                self.assertTrue(owner.revoked and owner.closed and worker.limits._closed)
                self.assertTrue(all(peer._resources_closed for peer in worker.parent.workers.values()))
                self.assertFalse(worker.limits._tools_released)
                self.assertEqual(worker.limits._tools, observation["debits"])
                self.assertEqual(worker.limits._writer_releases, set())
                self.assertIsNone(worker.wire._ordinary_refusal)
                events = worker.limits._journal.read()
                self.assertEqual(events[-1]["details"]["pending"]["tools"],
                                 [{"child_id": child_id, "request_id": request_id}
                                  for child_id, request_id in observation["debits"]])
                self.assertFalse((observation["coordinator"].control_file.parent / _EPISODE_FILE).exists())
                return
            self.assertEqual((status, errors), (2, ""), (raw, errors))
            self.assertFalse((observation["coordinator"].control_file.parent / _EPISODE_FILE).exists())
            with self.assertRaises(PrivateArtifactError):
                selection_host.queue_worker_withdrawal("worker-2")
            if pre_overlap:
                report = json.loads(raw)
                self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False))
                accounting = report["ordinary_pool_accounting"]
                usage = accounting["worker_token_usage"]["workers"]
                peer, target = (row["usage"] for row in usage if row["phase"] == "productive")
                target_usage = ("incomplete", 21, "hard-stop") if hard_first else ("drained", 33, None)
                self.assertEqual((target["state"], target["tokens"]["total"], target["reason"]), target_usage)
                self.assertEqual((peer["state"], peer["tokens"]["total"], peer["reason"]), ("incomplete", 8, "hard-stop"))
                self.assertTrue(all(worker.containment._writer is None
                                    for worker in observation["worker"].parent.workers.values()))
                events = [json.loads(line) for line in Path(accounting["productive"]["effect_journal_path"]).read_text().splitlines()]
                self.assertCountEqual([row["details"]["child_id"] for row in events
                                       if row["event_type"] == "qualification-provisional-turn-proof"],
                                      ("worker-1", "worker-2"))
                debits = [row["details"] for row in events if row["event_type"] == "qualification-tool-debit"]
                self.assertEqual({(row["child_id"], row["request_id"]): False for row in debits}, observation["debits"])
                self.assertEqual(len(debits), len(observation["debits"]))
                self.assertEqual(events[-1]["details"]["pending"]["tools"],
                                 [{"child_id": child_id, "request_id": request_id}
                                  for child_id, request_id in observation["debits"]])
                self.assertEqual(accounting["productive"]["state"],
                                 "reconciliation-required" if partial_debit else "terminal")
                self.assertFalse({row["event_type"] for row in events}.intersection(
                    "qualification-" + kind for kind in ("tool-overlap-release", "writer-release", "tool-ack")))
                receipt = observation["coordinator"].run()
                self.assertFalse(receipt["accepting"])
                if hard_first:
                    self.assertEqual(observation["owner"].seals, [])
                    self.assertIsNone(observation["worker"].wire._ordinary_refusal)
                else:
                    self.assertIn("child-protected-fault:original-writer-cohort-withdrawn", receipt["reasons"])
                self.assertEqual(observation["coordinator"].run(), receipt)
                return
            if pending_ack:
                self.assertTrue(acknowledgement.is_set())
                owner = observation["owner"]
                self.assertGreater(len(owner.polls), 0)
                self.assertEqual(set(owner.polls), {get_ident()})
                stop = observation["worker"]._ordinary_stop
                self.assertIs(stop.applied, pending_ack in ("terminal", "writer"))
                if pending_ack in ("hard-stop", "grace-expired"):
                    self.assertEqual(len(owner.polls), observation["polls_at_revocation"])
                    self.assertEqual(owner.revocation_observation, (None, False, pending_ack))
            self._assert_signed_withdrawal(json.loads(raw), observation, hard_first=hard_first,
                                           preempt_active=preempt_active, pending_ack=pending_ack)

    def _hold_signed_peer_debit(self, stack, observation):
        limits_type = stage.PoolQualificationRunLimits
        wait_for_proofs, proofs_ready = limits_type._wait_for_original_pending_cohort, limits_type._provisional_cohort_ready

        def remember_peer(limits, child_id, *binding):
            if child_id == "worker-1":
                observation["peer_receiver"] = get_ident()
            return wait_for_proofs(limits, child_id, *binding)

        def stagger_debits(limits):
            if get_ident() == observation.get("peer_receiver") and not limits._closed:
                if "peer_released" not in observation:
                    return False
                observation["peer_rechecked"] = True
            return proofs_ready(limits)

        stack.enter_context(patch.object(limits_type, "_wait_for_original_pending_cohort", remember_peer))
        stack.enter_context(patch.object(limits_type, "_provisional_cohort_ready", stagger_debits))

    def _hold_signed_writer(self, stack, observation):
        waiting, resume = Event(), Event()
        observation.update(writer_waiting=waiting, resume_writer=resume)
        original_release = containment._PoolLifetime._release_writer_gate

        def release(lifetime, call, deadline):
            worker = call.authorize.worker
            if worker.child_id == "worker-2":
                self.assertTrue(lifetime.awaiting_writer_release())
                waiting.set()
                self.assertTrue(resume.wait(min(5.0, worker.remaining())), "original writer release was not resumed")
            return original_release(lifetime, call, deadline)

        stack.enter_context(patch.object(containment._PoolLifetime, "_release_writer_gate", release))
        stack.callback(resume.set)

    def _release_signed_ack(self, worker, acknowledgement):
        wire = worker.wire
        self.assertIn("turn/requestAdmission/seal", wire._sent)
        self.assertFalse(wire._original_admission.acknowledged)
        self.assertIsNone(wire.original_receipt_ingress.closed_roster())
        (worker.spool / "sessions" / "fixture-withdrawal-ack").touch()
        acknowledgement.set()

    def _observe_signed_pending_ack(self, coordinator, progress, peer, observation, acknowledgement, mode):
        worker, owner = observation["worker"], observation["owner"]
        stop, wire = worker._ordinary_stop, worker.wire
        decision = stop.decision
        self.assertEqual(owner.cutoff, decision.cutoff)
        if acknowledgement.is_set():
            if mode in ("terminal", "writer") and stop.applied:
                self.assertEqual(wire.terminal_observed_at, observation["terminal_observed_at"])
                self.assertEqual(wire.ordinary_stop_wire_counter["total"], 33)
            return
        self.assertFalse(stop.applied)
        if owner.revoked:
            self.assertIn("turn/requestAdmission/seal", wire._sent)
            self.assertFalse(wire._original_admission.acknowledged)
            self.assertEqual(owner.census.readiness(), mode)
            if mode == "grace-expired" and worker.child_id in coordinator._ordinary_grace:
                return  # The cutoff can revoke the broker between scheduler steps.
            self.assertNotIn(worker.child_id, coordinator._ordinary_grace)
            self.assertEqual(peer.wire.terminal, "completed")
            if mode == "hard-stop":
                self.assertEqual(progress["decision"]["decision"], "interrupt")
                self.assertLess(monotonic_ns(), int(decision.cutoff * 1_000_000_000) + 1)
            observation["polls_at_revocation"] = len(owner.polls)
            acknowledgement.set()
            return
        self.assertIn(worker.child_id, coordinator._ordinary_grace)
        if owner.polls and peer._writer_done and "peer_released" not in observation:
            self.assertIsNone(peer.wire.terminal)
            (peer.spool / "sessions" / "fixture-withdrawal-release").touch()
            observation["peer_released"] = True
        if peer.wire.terminal != "completed":
            return
        if mode == "hard-stop" and "hard_requested" not in observation:
            write_private_artifact(coordinator.control_file, control_request(coordinator.contract, progress["state"]))
            observation["hard_requested"] = True
        if mode in ("terminal", "writer") and "target_released" not in observation:
            if mode == "writer":
                self.assertTrue(worker.containment._writer.awaiting_writer_release())
                observation["resume_writer"].set()
            else:
                (worker.spool / "sessions" / "fixture-withdrawal-release").touch()
            observation["target_released"] = True
        if mode in ("terminal", "writer") and wire.terminal is not None:
            self.assertEqual(wire.terminal, "completed")
            self.assertIsNone(worker._archived)
            self.assertLess(wire.terminal_observed_at, decision.cutoff)
            if mode == "writer":
                self.assertIs(wire._ordinary_refusal.request, wire._pending)
                self.assertTrue(wire._ordinary_refusal.original_pending)
                self.assertFalse(worker._writer_done)
                writer = worker.containment._writer
                self.assertTrue(writer.contained and writer.termination_recorded)
                self.assertFalse(writer.gate_released)
                key = worker.child_id, wire._pending.request_id
                self.assertIs(worker.limits._tools[key], False)
                self.assertNotIn(key, worker.limits._writer_releases)
            observation["terminal_observed_at"] = wire.terminal_observed_at
            self._release_signed_ack(worker, acknowledgement)

    def _queue_signed_withdrawal(self, selection_host, child_id, *, check_peer_unavailable):
        unavailable_children = ("worker-1", "unsigned-worker") if check_peer_unavailable else ("unsigned-worker",)
        for unavailable in unavailable_children:
            with self.assertRaisesRegex(ValueError, "ordinary-withdrawal-child-"):
                selection_host.queue_worker_withdrawal(unavailable)
        path = selection_host.queue_worker_withdrawal(child_id)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ValueError, "ordinary-withdrawal-approval-mismatch"):
            publish_withdrawal(path.parent, pool_id=selection_host._approved.pool_id,
                               approval_sha256="0" * 64, child_id=child_id)
        with self.assertRaisesRegex(PrivateArtifactError, "refusing to overwrite"):
            selection_host.queue_worker_withdrawal(child_id)
        return get_ident(), path

    def _assert_signed_withdrawal(self, report, observation, *, hard_first, preempt_active, pending_ack):
        owner, worker = observation["owner"], observation["worker"]
        self.assertFalse(report["accepted"])
        self.assertTrue(owner.closed)
        if pending_ack not in ("terminal", "writer"):
            self.assertTrue(owner.revoked)
        self.assertNotEqual(observation["submitter"], get_ident())
        self.assertEqual(owner.seals, [] if hard_first else [get_ident()])
        usage = report["ordinary_pool_accounting"]["worker_token_usage"]["workers"]
        target, = (row for row in usage if row["phase"] == "productive" and row["worker_id"] == worker.child_id)
        peer, = (row["usage"] for row in usage if row["phase"] == "productive" and row["worker_id"] != worker.child_id)
        expected = ("drained", 33, None) if pending_ack in ("terminal", "writer") else (
            "incomplete", 21, "hard-stop" if hard_first else pending_ack or "grace-expired",
        )
        if preempt_active:
            expected = "incomplete", 21, "hard-stop"
            self.assertEqual(observation["revocations"], [(child_id, "hard-stop") for child_id in worker.parent.workers])
            self.assertEqual((peer["state"], peer["tokens"]["total"], peer["reason"]), expected)
        elif hard_first or pending_ack:
            self.assertEqual((peer["state"], peer["tokens"]["total"], peer["reason"]), ("complete", 12, None))
        self.assertEqual((target["usage"]["state"], target["usage"]["tokens"]["total"], target["usage"]["reason"]), expected)
        self.assertFalse(observation["coordinator"].run()["accepting"])

    def test_signed_n3_settles_exact_writes_and_shared_accounting(self):
        timings = self._exercise_cohort(3, model="gpt-6.1-terra")
        if "unavailable" not in timings:
            self.assertEqual(timings["omitted_callbacks"], 0)
            self.assertCountEqual([row["worker_id"] for row in timings["callbacks_us"]],
                                  ("worker-1", "worker-2", "worker-3"))
            for row in timings["callbacks_us"]:
                for receipt in ("termination_receipt", "projection_receipt", "login_release_receipt"):
                    calls = ("open", "write_calls", "fchmod", "fsync", "close")
                    fields = [f"{receipt}_file_{call}_us" for call in calls]
                    for field in fields:
                        self.assertIn(field, row)
                        self.assertIs(type(row[field]), int, (field, row))
                    # Ceilings on the five call durations can add at most four microseconds.
                    self.assertLessEqual(sum(row[field] for field in fields),
                                         row[f"{receipt}_file_write_us"] + len(fields) - 1, row)
                    directory_sync = row[f"{receipt}_directory_sync_us"]
                    directory_fsync = row[f"{receipt}_directory_fsync_us"]
                    self.assertIs(type(directory_sync), int, row)
                    self.assertIs(type(directory_fsync), int, row)
                    self.assertLessEqual(directory_fsync, directory_sync, row)
                self.assertLessEqual(row["login_release_receipt_file_write_us"]
                                     + row["login_release_receipt_directory_sync_us"],
                                     row["lease_release_receipt_us"] + 1, row)

    def test_signed_n3_reports_exact_and_incomplete_worker_costs_in_both_phases(self):
        behaviors = {1: "stock-terminal-counters", 2: "terminal-token-counters", 3: "interrupt-after-writer"}
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 3, stack, productive_behaviors=behaviors)
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ""), (raw, errors))
            report = json.loads(raw)
            self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False))
            cost = report["ordinary_pool_accounting"]["worker_token_usage"]
            self.assertEqual((cost["state"], cost["known_total_tokens"]), ("incomplete", 45))
            self.assertEqual(len(cost["workers"]), 6)
            by_phase = {(row["phase"], row["worker_id"]): row for row in cost["workers"]}
            for index, child in enumerate(fixture.scope["children"], 1):
                for phase in ("calibration", "productive"):
                    with self.subTest(index=index, phase=phase):
                        row = by_phase[phase, child["worker_id"]]
                        self.assertEqual(row["archive_state"], "archived")
                        archive = Path(child[phase + "_spool"]) / "archived_sessions"
                        self.assertEqual(len(list(archive.glob(f"*{row['session_id']}.jsonl"))), 1)
                        self._assert_worker_token_row(row["usage"], phase, index)

    def _assert_worker_token_row(self, row, phase, index):
        if phase == "calibration":
            self.assertEqual(row, {"state": "incomplete", "tokens": None, "reason": "cumulative-counter-unobserved"})
        elif index == 3:
            self.assertEqual((row["state"], row["tokens"]["total"], row["reason"]),
                             ("incomplete", 21, "terminal-counter-unobserved"))
        else:
            self.assertEqual((row["state"], row["tokens"]["total"], row["reason"]), ("complete", 12, None))

    def test_signed_n3_settles_simultaneous_existing_file_patches(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 3, stack, patch_slots=(1, 2, 3))
            self._observe_overlapping_patch_staging(fixture, stack)
            report = self._submit_settling_cohort(fixture)
            self._assert_shared_settlement(fixture, 3, report)
            workers = report["validation"]["worker_observations"]
            request_digests = set()
            for slot, child in enumerate(fixture.scope["children"], 1):
                with self.subTest(slot=slot):
                    request_digests.add(self._assert_assigned_patch(fixture, slot, child, workers))
            self.assertEqual(len(request_digests), 3)

    def _observe_overlapping_patch_staging(self, fixture, stack):
        compare = adapter.PoolWorkspaceMonitor.compare
        communicate = containment.PoolWorkerContainment._communicate_staged_patch
        capture_waiting = Event()

        @contextmanager
        def observe_capture(guard):
            if not guard.acquire(blocking=False):
                capture_waiting.set()
                guard.acquire()
            try:
                yield
            finally:
                guard.release()

        def compare_workspaces(monitor, *, contract, phase, child_capture_guards=None):
            guards = {worker_id: observe_capture(guard) for worker_id, guard in (child_capture_guards or {}).items()}
            return compare(monitor, contract=contract, phase=phase, child_capture_guards=guards)

        def confirm_overlap():
            for child in fixture.scope["children"]:
                parent = (Path(child["worktree"]) / child["write_path"]).parent
                self.assertEqual(len(list(parent.glob(".cwo-patch-*"))), 1)
            self.assertTrue(capture_waiting.wait(3), "No workspace capture reached an active patch writer")

        staged = Barrier(len(fixture.patches), action=confirm_overlap, timeout=6)

        def communicate_staged(writer, *args, **kwargs):
            staged.wait()
            return communicate(writer, *args, **kwargs)

        stack.enter_context(patch.object(adapter.PoolWorkspaceMonitor, "compare", compare_workspaces))
        stack.enter_context(patch.object(containment.PoolWorkerContainment, "_communicate_staged_patch", communicate_staged))

    def _assert_assigned_patch(self, fixture, slot, child, workers):
        path, before, after, diff = fixture.patches[slot]
        worker_id = child["worker_id"]
        checkout = Path(child["worktree"])
        self.assertEqual((child["output_mode"], child["write_path"], child["expected_utf8"]),
                         ("unified-diff", path, None))
        self.assertEqual(child["patch_preimage_sha256"], sha256(before).hexdigest())
        host = workers[worker_id]["host"]
        self.assertEqual((host["worker_id"], host["worktree"], host["spool"]),
                         (worker_id, child["worktree"], child["productive_spool"]))
        self.assertTrue(host["cleanup_confirmed"])
        receipt, = [row["observation"] for row in host["observations"] if row["stage"] == "writer-output"]
        self.assertRegex(receipt["request_sha256"], "^[0-9a-f]{64}$")
        self.assertEqual(receipt, {
            "call_id": f"{worker_id}-call", "path": path, "patch_preimage_sha256": sha256(before).hexdigest(),
            "request_sha256": receipt["request_sha256"], "diff_sha256": sha256(diff.encode()).hexdigest(),
            "content_sha256": sha256(after).hexdigest(),
        })
        for peer_slot, (peer_path, original, output, _) in fixture.patches.items():
            self.assertEqual((fixture.project / peer_path).read_bytes(), original)
            self.assertEqual((checkout / peer_path).read_bytes(), output if slot == peer_slot else original)
        self.assertFalse(list(checkout.rglob(".cwo-patch-*")))
        self.assertFalse((checkout / "prohibited-direct-write.txt").exists())
        self.assertEqual({path.name for path in Path(child["login_home"]).iterdir()}, {"auth.json"})
        for phase in ("calibration", "productive"):
            self._assert_login_and_writer_receipts(child, phase)
        return receipt["request_sha256"]

    def test_signed_existing_file_patch_and_fixed_text_settle_together(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,))
            patch_child, text_child = fixture.scope["children"]
            self.assertEqual(patch_child["output_mode"], "unified-diff")
            self.assertEqual(patch_child["write_path"], _PATCH_PATH)
            self.assertIsNone(patch_child["expected_utf8"])
            self.assertEqual(patch_child["patch_preimage_sha256"], sha256(_PATCH_BEFORE).hexdigest())
            self.assertNotIn("output_mode", text_child)
            self.assertNotIn("patch_preimage_sha256", text_child)
            result = self._submit_settling_cohort(fixture)
            self.assertTrue(result["accepted"])
            workers = result["validation"]["worker_observations"]
            rows = workers[patch_child["worker_id"]]["host"]["observations"]
            receipt, = [row["observation"] for row in rows if row["stage"] == "writer-output"]
            self.assertEqual(receipt["patch_preimage_sha256"], patch_child["patch_preimage_sha256"])
            self.assertEqual(receipt["diff_sha256"], sha256(_PATCH_DIFF.encode()).hexdigest())
            self.assertEqual(receipt["content_sha256"], sha256(_PATCH_AFTER).hexdigest())
            self.assertRegex(receipt["request_sha256"], "^[0-9a-f]{64}$")
            self.assertEqual((receipt["path"], receipt["call_id"]), (patch_child["write_path"], "worker-1-call"))
            path = Path(patch_child["worktree"]) / patch_child["write_path"]
            self.assertEqual(path.read_bytes(), _PATCH_AFTER)
            self.assertEqual((fixture.project / patch_child["write_path"]).read_bytes(), _PATCH_BEFORE)
            self.assertEqual((Path(text_child["worktree"]) / _PATCH_PATH).read_bytes(), _PATCH_BEFORE)
            self.assertEqual((Path(text_child["worktree"]) / text_child["write_path"]).read_text(),
                             text_child["expected_utf8"])
            self._assert_login_and_writer_receipts(patch_child, "calibration")
            self._assert_login_and_writer_receipts(patch_child, "productive")
            self._assert_patch_settlement_requires_observation_and_bytes(patch_child, workers, path)

    def test_signed_whole_file_default_settles_at_byte_cap_and_binds_the_host_diff(self):
        replacement = ("Chapter wording for the editor.\n" * 2114)[:MAX_WORKER_PATCH_BYTES - 1] + "\n"
        self.assertEqual(len(replacement.encode()), MAX_WORKER_PATCH_BYTES)
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,), patch_output_mode=None,
                                         replacement_arguments={"content": replacement})
            child = fixture.scope["children"][0]
            expected_diff = (f"--- a/{_PATCH_PATH}\n+++ b/{_PATCH_PATH}\n@@ -1 +1,{replacement.count(chr(10))} @@\n"
                             f"-{_PATCH_BEFORE.decode()}" + "".join("+" + line for line in replacement.splitlines(keepends=True)))
            self.assertNotIn("output_mode", fixture.args["assignments"][0])
            self.assertEqual((child["output_mode"], child["write_path"], child["patch_preimage_sha256"]),
                             ("whole-file", _PATCH_PATH, sha256(_PATCH_BEFORE).hexdigest()))
            report = self._submit_settling_cohort(fixture)
            self.assertTrue(report["accepted"])
            config = (Path(child["productive_spool"]) / "config.toml").read_text(encoding="utf-8")
            self.assertNotIn("project_doc_max_bytes", tomllib.loads(config))
            observations = report["validation"]["worker_observations"][child["worker_id"]]["host"]["observations"]
            receipt, = [row["observation"] for row in observations if row["stage"] == "writer-output"]
            self.assertEqual(receipt["diff_sha256"], sha256(expected_diff.encode()).hexdigest())
            self.assertEqual(receipt["content_sha256"], sha256(replacement.encode()).hexdigest())
            self.assertEqual(receipt["patch_preimage_sha256"], child["patch_preimage_sha256"])
            self.assertEqual((fixture.project / _PATCH_PATH).read_bytes(), _PATCH_BEFORE)
            self.assertEqual((Path(child["worktree"]) / _PATCH_PATH).read_bytes(), replacement.encode())
            phase = fixture.request_path.parent / runtime._ORDINARY_MODE
            candidate = json.loads((phase / "records" / "candidate_manifest.json").read_bytes())
            self.assertEqual(candidate["ordinary_approval_sha256"], canonical_sha256(fixture.scope))
            events = [json.loads(line) for line in (phase / "control" / "run.jsonl").read_text().splitlines()]
            self.assertEqual(events[-1]["details"]["validation_sha256"], canonical_sha256(report["validation"]))

    @unittest.skipUnless(hasattr(sys, "monitoring"), "Callback observation requires sys.monitoring")
    def test_signed_send_overrun_reports_productive_turn_intent_journal_append(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 3, stack)
            worker_id = fixture.scope["children"][1]["worker_id"]
            event_hash = native_pool_transaction._event_hash
            journal_append = native_pool_transaction.TransactionJournal.append.__code__
            intent_append = stage.PoolQualificationRunLimits._append.__code__
            delayed = []

            def slow_turn_intent_hash(row):
                caller = sys._getframe(1)
                if (not delayed and caller.f_code is journal_append
                        and row["event_type"] == "qualification-turn-intent" and row["details"]["child_id"] == worker_id):
                    intent = caller.f_back
                    if intent.f_code is intent_append and not intent.f_locals["self"].calibration_only:
                        delayed.append(worker_id)
                        sleep(0.300)
                return event_hash(row)

            stack.enter_context(patch.object(native_pool_transaction, "_event_hash", slow_turn_intent_hash))
            self._submit_callback_overrun(fixture, "send_input", 275.0)
            self.assertEqual(delayed, [worker_id])
            row, = [sample for sample in fixture.send_timings["callbacks_ms"]
                    if sample["worker_id"] == worker_id and sample["phase"] == "productive"]
            self.assertGreaterEqual(row["turn_intent_journal_append"], 300.0, row)
            self.assertGreaterEqual(row["turn_intent_record"], row["turn_intent_journal_append"], row)
            self.assertGreaterEqual(row["turn_intent"], row["turn_intent_record"], row)
            self.assertIsInstance(row["wire_request"], float, row)
            self.assertIsInstance(row["turn_ack"], float, row)

    @unittest.skipUnless(hasattr(sys, "monitoring"), "Callback observation requires sys.monitoring")
    def test_signed_terminal_check_overrun_reports_result_rollout_boundary(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1, 2), sparse_admission=True)
            worker_id = fixture.scope["children"][0]["worker_id"]
            read_records = native_session_boundary._read_records
            boundary_code = native_session_boundary.capture_boundary.__code__
            rollout_codes = {registered_pool._capture_rollout.__code__, adapter._PoolWorker._capture_active_rollout.__code__}
            result_code = adapter._PoolWorker._verify_result.__code__
            delayed = []

            def slow_terminal_records(raw, session_id, allow_partial_tail):
                boundary = sys._getframe(1)
                if not delayed and boundary.f_code is boundary_code:
                    result = boundary.f_back
                    while result is not None and result.f_code in rollout_codes:
                        result = result.f_back
                    if result is not None and result.f_code is result_code:
                        worker = result.f_locals["self"]
                        if worker.child_id == worker_id and not worker.parent.calibration_only:
                            delayed.append(worker_id)
                            sleep(0.250)
                return read_records(raw, session_id, allow_partial_tail)

            stack.enter_context(patch.object(native_session_boundary, "_read_records", slow_terminal_records))
            receipt = self._submit_callback_overrun(fixture, "check", 200.0)
            self.assertEqual(delayed, [worker_id])
            terminal, = [row for row in receipt["child_terminal_receipts"] if row["child_id"] == worker_id]
            self.assertIn("complete", terminal["control_receipt"]["decisions"])
            row = fixture.check_timings["callbacks_us"][0]
            self.assertEqual((row["worker_id"], row["decision"]), (worker_id, "complete"), row)
            self.assertGreaterEqual(row["result_rollout_boundary_us"], 250_000, row)
            self.assertGreaterEqual(row["result_rollout_us"], row["result_rollout_boundary_us"], row)
            self.assertGreaterEqual(row["result_verification_us"], row["result_rollout_us"], row)

    def _submit_callback_overrun(self, fixture, operation, limit):
        status, raw, errors, failure = fixture.submit_with_callback_timings()
        self.assertEqual((status, errors), (2, ""), failure)
        report = json.loads(raw)
        self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False), failure)
        self.assertNotIn("manual_review_handoff", report, failure)
        receipt = report["launch_result"]["pool_receipt"]
        fault = receipt["first_protected_fault"]
        self.assertEqual((fault["code"], fault["operation"], fault["certified_callback_max_ms"]),
                         (f"callback-overrun:{operation}", operation, limit), failure)
        self.assertGreater(fault["observed_callback_latency_ms"], limit, failure)
        self.assertTrue(all(worker["host"]["cleanup_confirmed"]
                            for worker in report["validation"]["worker_observations"].values()), failure)
        self.assertFalse(list(fixture.login_state.glob("login-*.lock")), failure)
        return receipt

    @unittest.skipUnless(hasattr(sys, "monitoring"), "Callback observation requires sys.monitoring")
    def test_signed_empty_check_overrun_reports_the_worker_and_accounting_custody(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack,
                                         productive_behaviors={1: "mid-request-abort", 2: "mid-request-abort"})
            worker_id = fixture.scope["children"][1]["worker_id"]
            custody = stage._custody_binding
            allowance_code = stage._StageAllowance.check_custody.__code__
            poll_code = adapter._PoolWorker.poll.__code__
            check_code = adapter._WorkerControl.check.__code__
            delayed = []

            def slow_accounting_custody(path):
                caller = sys._getframe(1)
                if not delayed and caller.f_code is allowance_code:
                    poll = caller.f_back
                    while poll is not None and poll.f_code is not poll_code:
                        poll = poll.f_back
                    if poll is not None and poll.f_back.f_code is check_code:
                        worker = poll.f_locals["self"]
                        if worker.child_id == worker_id and not worker.parent.calibration_only:
                            delayed.append(worker.child_id)
                            sleep(0.250)
                return custody(path)

            stack.enter_context(patch.object(stage, "_custody_binding", slow_accounting_custody))
            with self.assertRaisesRegex(AssertionError, '"code": "callback-overrun:check"') as raised:
                self._submit_settling_cohort(fixture)
            self.assertEqual(delayed, [worker_id])
            _, marker, payload = str(raised.exception).partition("\ncheck subphase timings ")
            self.assertTrue(marker, "The signed check overrun lacks subphase timings")
            timings = json.loads(payload.splitlines()[0])
            slowest = timings["callbacks_us"][0]
            self.assertEqual((slowest["worker_id"], slowest["decision"]), (worker_id, "continue"))
            self.assertIsNone(slowest["result_verification_us"])
            self.assertGreaterEqual(slowest["accounting_custody_us"], 250_000)
            self.assertGreaterEqual(slowest["effect_verification_us"], slowest["accounting_custody_us"])
            self.assertGreaterEqual(slowest["total_us"], slowest["effect_verification_us"])

    def test_signed_hard_interrupt_reports_worker_lower_bound_and_keeps_peer_exact(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            peer = _PEER.replace("        if behavior == 'interrupt-after-writer':",
                "        if behavior == 'held-after-writer':\n"
                "            add_counter(18, 3)\n"
                "            wire_counter(thread_scope, 21)\n"
                "            continue\n"
                "        if behavior == 'interrupt-after-writer':")
            stack.enter_context(patch(f"{__name__}._PEER", peer))
            _, interruptions = self._observe_original_provider_sockets(stack)
            fixture = _HostedPoolFixture(scratch, 2, stack, productive_behaviors={
                1: "terminal-token-counters", 2: "held-after-writer",
            })
            step = native_pool.NativePoolCoordinator.step
            requested = False

            def request_hard_stop(coordinator):
                nonlocal requested
                progress = step(coordinator)
                parent = coordinator.pool_callbacks["read_child_evidence"].__self__
                completed, active = parent.workers["worker-1"], parent.workers["worker-2"]
                if not requested and completed.wire.terminal == "completed" and active._wire_tokens is not None:
                    self.assertIsNone(active.wire.terminal)
                    self.assertEqual(active._wire_tokens["total"], 21)
                    request = control_request(coordinator.contract, progress["state"])
                    write_private_artifact(coordinator.control_file, request)
                    requested = True
                return progress

            stack.enter_context(patch.object(native_pool.NativePoolCoordinator, "step", request_hard_stop))
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ""), (raw, errors))
            self.assertTrue(requested)
            self.assertEqual(interruptions, [((True, "completed", True, b"", b""), (True, None, True, b"", b""))])
            report = json.loads(raw)
            self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False))
            rows = report["ordinary_pool_accounting"]["worker_token_usage"]["workers"]
            productive = {row["worker_id"]: row["usage"] for row in rows if row["phase"] == "productive"}
            completed, active = productive["worker-1"], productive["worker-2"]
            self.assertEqual((completed["state"], completed["tokens"]["total"], completed["reason"]), ("complete", 12, None))
            self.assertEqual((active["state"], active["tokens"]["total"], active["reason"]), ("incomplete", 21, "hard-stop"))

    def test_signed_protected_fault_revokes_original_brokers_before_interrupt(self):
        for mode in ("natural", "protected", "revocation-failure"):
            with self.subTest(mode=mode), _pool_test_directory() as scratch, ExitStack() as stack:
                calibration, productive = self._observe_original_provider_sockets(stack)
                protected = mode != "natural"
                fail_revocation = mode == "revocation-failure"
                behaviors = {1: "mid-request-abort", 2: "mid-request-abort"} if protected else {}
                fixture = _HostedPoolFixture(scratch, 2, stack, productive_behaviors=behaviors)
                if protected:
                    self._delay_check_with_both_turns_active(stack, fail_revocation=fail_revocation)
                    receipt = self._submit_callback_overrun(fixture, "check", 200.0)
                    self.assertIs("protected-cohort-revocation-failed" in receipt["reasons"], fail_revocation)
                    self.assertEqual(productive, [((True, None, True, b"", b""),) * 2])
                else:
                    status, raw, errors = fixture.submit()
                    self.assertEqual((status, json.loads(raw)["accepted"], errors), (0, True, ""))
                    self.assertEqual(productive, [])
                self.assertEqual(calibration, [(None, None)] * 2)

    def _observe_original_provider_sockets(self, stack):
        bindings, calibration, productive = {}, [], []
        interrupt_turn = adapter._WorkerWire.interrupt_turn

        def bind_network(lifetime):
            if lifetime.role == "appserver":
                downstream, downstream_peer = (stack.enter_context(stream) for stream in socket.socketpair())
                upstream, upstream_peer = (stack.enter_context(stream) for stream in socket.socketpair())
                broker = ProviderBroker(lambda _observation: None)
                stack.callback(broker.close)
                lifetime.provider_network = broker
                self.assertTrue(broker._connections.start(downstream, lambda client: client.recv(1)))
                self.assertTrue(broker._connections.retain_upstream(downstream, upstream))
                bindings[lifetime] = downstream_peer, upstream_peer
            return ()

        def provider_socket_status(worker):
            def state(stream):
                try:
                    return stream.recv(1, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    return None

            return tuple(state(stream) for stream in bindings[worker.wire.lifetime])

        def observe_interrupt(wire, *args, **kwargs):
            worker = wire.factory
            if worker.parent.calibration_only:
                calibration.append(provider_socket_status(worker))
            elif not productive:
                productive.append(tuple((peer._turn_ready.is_set(), peer.wire.terminal,
                                         peer.limits._closed,
                                         *provider_socket_status(peer)) for peer in worker.parent.workers.values()))
                with self.assertRaisesRegex(registered_pool.PoolQualificationAdapterError, "run-effects-closed"):
                    wire.request("turn/start", {})
            return interrupt_turn(wire, *args, **kwargs)

        fixture = containment_fixture.PoolWorkerContainmentTests
        stack.enter_context(patch.object(fixture, "_inert_network", staticmethod(bind_network)))
        stack.enter_context(patch.object(adapter._WorkerWire, "interrupt_turn", observe_interrupt))
        return calibration, productive

    def _delay_check_with_both_turns_active(self, stack, *, fail_revocation):
        custody = stage._custody_binding
        allowance_code = stage._StageAllowance.check_custody.__code__
        poll_code = adapter._PoolWorker.poll.__code__
        check_code = adapter._WorkerControl.check.__code__
        delayed = []

        def slow_custody(path):
            caller = sys._getframe(1)
            if not delayed and caller.f_code is allowance_code:
                poll = caller.f_back
                while poll is not None and poll.f_code is not poll_code:
                    poll = poll.f_back
                if poll is not None and poll.f_back.f_code is check_code:
                    worker = poll.f_locals["self"]
                    if not worker.parent.calibration_only and all(
                            peer._turn_ready.is_set() and peer.wire.terminal is None
                            for peer in worker.parent.workers.values()):
                        delayed.append(worker.child_id)
                        if fail_revocation:
                            self._fail_first_broker_wake(stack, worker.parent)
                        sleep(0.300)
            return custody(path)

        stack.enter_context(patch.object(stage, "_custody_binding", slow_custody))

    @staticmethod
    def _fail_first_broker_wake(stack, parent):
        first = next(iter(parent.workers.values()))
        connections = first.wire.lifetime.provider_network._connections
        wake = connections._on_revoke
        failed = False

        def fail_once():
            nonlocal failed
            wake()
            if not failed:
                failed = True
                raise KeyboardInterrupt("inert broker wake failure")

        stack.enter_context(patch.object(connections, "_on_revoke", fail_once))

    def test_signed_whole_file_refuses_another_path_and_oversize_bytes(self):
        for invalid in ({"content": "Different approved wording.\n", "path": "different.txt"},
                        {"content": "é" * (MAX_WORKER_PATCH_BYTES // 2 + 1)}):
            with self.subTest(fields=sorted(invalid)), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,), patch_output_mode="whole-file",
                                             replacement_arguments=invalid)
                child = fixture.scope["children"][0]
                status, raw, errors = fixture.submit()
                self.assertEqual((status, errors), (2, ""), (raw, errors))
                report = json.loads(raw)
                self.assertFalse(report["accepted"])
                host = report["validation"]["worker_observations"][child["worker_id"]]["host"]
                self.assertTrue({"tool-contained", "writer-output"}.isdisjoint(row["stage"] for row in host["observations"]))
                self.assertEqual((Path(child["worktree"]) / _PATCH_PATH).read_bytes(), _PATCH_BEFORE)
                self.assertFalse((Path(child["worktree"]) / "different.txt").exists())

    def _assert_patch_settlement_requires_observation_and_bytes(self, scope, workers, path):
        child = producer.OrdinaryPoolChild.from_scope(scope)
        with self.assertRaisesRegex(NativePoolTransactionError, "ordinary-patch-worker-custody-lost"):
            runtime._read_productive_output(child, {})
        host = workers[child.worker_id]["host"]
        observations = [row for row in host["observations"] if row["stage"] != "writer-output"]
        with patch.dict(host, observations=observations), self.assertRaisesRegex(
            NativePoolTransactionError, "ordinary-patch-writer-observation-required"
        ):
            runtime._read_productive_output(child, workers)
        path.write_bytes(b"Different retained output.\n")
        with self.assertRaisesRegex(NativePoolTransactionError, "ordinary-patch-output-digest-drift"):
            runtime._read_productive_output(child, workers)

    def test_signed_patch_preimage_drift_refuses_before_admission(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,), patch_output_mode=None)
            child = fixture.scope["children"][0]
            path = Path(child["worktree"]) / child["write_path"]
            path.write_bytes(b"Different preimage bytes.\n")
            exit_code, raw, errors = fixture.submit()
            self.assertEqual((exit_code, raw), (2, ""), errors)
            self.assertIn("signed worker patch preimage changed", errors)
            self.assertFalse(fixture.database.commands.claim_order)

    def _submit_settling_cohort(self, fixture, *, observe_close=True):
        exit_code, raw, errors, failure = fixture.submit_with_callback_timings(observe_close=observe_close)
        self.assertEqual(exit_code, 0, failure)
        self.assertEqual(errors, "", failure)
        return json.loads(raw)

    def _exercise_cohort(self, size, **settings):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, size, stack, **settings)
            self._assert_settled(fixture, size, self._submit_settling_cohort(fixture))
            return fixture.close_timings

    def test_malformed_patch_retains_original_refusal_through_cleanup(self):
        cases = (("+1 @@", "+1,2 @@", "hunk-count"), ("-Original", "-Changed", "hunk-context"))
        for old, new, reason in cases:
            with self.subTest(reason=reason), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,), patch_drift=(old, new))
                target = fixture.scope["children"][0]
                status, raw, errors = fixture.submit()
                self.assertEqual((status, errors), (2, ""), (raw, errors))
                report = json.loads(raw)
                self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False))
                worker = report["validation"]["worker_observations"][target["worker_id"]]
                self.assertTrue(worker["host"]["cleanup_confirmed"])
                self.assertFalse(worker["task_completed"] or worker["wire_settled"])
                self.assertEqual(report["ordinary_pool_accounting"]["productive"]["state"], "reconciliation-required")
                receipts = Path(target["productive_spool"]).parent / "containment-receipts"
                rows = [json.loads(path.read_bytes()) for path in sorted(receipts.glob("*.json"))]
                stages = {row["stage"]: row["observation"] for row in rows}
                self.assertNotIn("tool-contained", stages)
                self.assertNotIn("writer-output", stages)
                self.assertIn("login-released", stages)
                self.assertEqual(worker["host"]["observations"], rows)
                failure = stages["transport-failed"].copy()
                self.assertTrue(failure.pop("observed_at"))
                self.assertEqual(failure, {"source": "writer-callback", "error_type": "PoolPatchRefused", "reason": reason})
                self.assertEqual((Path(target["worktree"]) / target["write_path"]).read_bytes(), _PATCH_BEFORE)
                self.assertFalse(list(fixture.login_state.glob("login-*.lock")))

    def test_writer_gate_refusal_retains_peer_output_and_full_charge(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            target, peer = fixture.scope["children"]
            open_gate = containment._PoolLifetime._open_gate

            def refuse_selected_writer(lifetime):
                if lifetime.role == "tool" and lifetime.factory.operation_id == target["worker_id"]:
                    raise containment.config.PoolContainmentError("Synthetic local writer gate refusal.")
                return open_gate(lifetime)

            stack.enter_context(patch.object(containment._PoolLifetime, "_open_gate", refuse_selected_writer))
            status, raw, errors = fixture.submit()
            self.assertEqual((status, errors), (2, ""), (raw, errors))
            report = json.loads(raw)
            self._assert_refused_writer(fixture, report, target, peer)

    def _assert_refused_writer(self, fixture, report, target, peer):
        self.assertEqual((report["state"], report["accepted"]), ("CONTAINED", False))
        self.assertFalse((Path(target["worktree"]) / target["write_path"]).exists())
        self.assertEqual((Path(peer["worktree"]) / peer["write_path"]).read_text(encoding="utf-8"), peer["expected_utf8"])
        accounting = report["ordinary_pool_accounting"]
        calibration, productive = accounting["calibration"], accounting["productive"]
        self.assertEqual((calibration["state"], calibration["outcome"]), ("terminal", "completed"))
        self.assertEqual((productive["state"], productive["outcome"]), ("reconciliation-required", None))
        self.assertEqual(accounting["aggregate"]["charged"], {
            key: calibration["charge"][key] + productive["charge"][key] for key in productive["charge"]
        })
        events = [json.loads(line) for line in Path(productive["effect_journal_path"]).read_text().splitlines()]
        observed = {kind: [event for event in events if event["event_type"] == "qualification-" + kind]
                    for kind in ("provisional-turn-proof", "tool-debit", "writer-release", "tool-ack")}
        self.assertEqual([len(rows) for rows in observed.values()], [2, 2, 2, 1])
        self.assertLess(max(event["sequence"] for event in observed["tool-debit"]),
                        min(event["sequence"] for event in observed["writer-release"]))
        self.assertEqual(observed["tool-ack"][0]["details"]["child_id"], peer["worker_id"])
        self.assertTrue(events[-1]["details"]["cleanup_confirmed"])
        self.assertFalse(list(fixture.login_state.glob("login-*.lock")))

    def test_validate_only_and_signed_scope_refusals_precede_productive_effects(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            launch = stack.enter_context(patch.object(containment._PoolLifetime, "launch",
                side_effect=AssertionError("validation or refused scope started a worker")))
            outcome, raw, errors = fixture.submit("--validate-only")
            self.assertEqual((outcome, errors), (0, ""))
            self.assertEqual(json.loads(raw), {"structurally_valid": True, "authority_validated": True,
                                              "model_calls": 0, "dispatch_authorized": False})
            self._assert_no_effects(fixture)

            original = fixture.approval.read_bytes()
            edited = json.loads(original)
            edited["manifest"]["children"][0]["expected_utf8"] = "unsigned changed output"
            fixture.approval.write_bytes(producer.encode(edited))
            outcome, raw, errors = fixture.submit()
            self.assertEqual((outcome, raw), (2, ""))
            self.assertIn("action", errors)
            self._assert_no_effects(fixture)

            fixture.approval.unlink()
            outcome, raw, errors = fixture.submit()
            self.assertEqual((outcome, raw), (2, ""))
            self.assertIn("approval.json", errors)
            self._assert_no_effects(fixture)
            launch.assert_not_called()

    def test_stale_runtime_source_refuses_before_admission(self):
        manifest = prepare._manifest
        previous_factory_sha256 = "50a68d908cf0ddc5bb797df1fde1583895f8679a857f6e983903603ca0fba7e9"

        def prepare_old_binding(*args, **kwargs):
            return {**manifest(*args, **kwargs), "runtime_adapter_sha256": previous_factory_sha256}

        with _pool_test_directory() as scratch, ExitStack() as stack:
            with patch.object(prepare, "_manifest", side_effect=prepare_old_binding):
                fixture = _HostedPoolFixture(scratch, 2, stack)
            approval = fixture.approval.read_bytes()
            with patch.object(producer, "_cohort", side_effect=AssertionError("Beads admission reached")) as cohort:
                exit_code, raw, errors = fixture.submit("--validate-only")
                self.assertEqual((exit_code, errors), (0, ""))
                self.assertTrue(json.loads(raw)["authority_validated"])
                exit_code, raw, errors = fixture.submit()
                self.assertEqual((exit_code, raw), (2, ""))
                self.assertIn("registered-factory-digest-mismatch", errors)
                cohort.assert_not_called()
            self.assertEqual(fixture.approval.read_bytes(), approval)
            self._assert_no_effects(fixture)

    def test_approval_without_current_callback_source_refuses_before_admission(self):
        manifest = prepare._manifest

        def prepare_old_binding(*args, **kwargs):
            scope = manifest(*args, **kwargs)
            scope.pop("callback_implementation_sha256", None)
            return scope

        with _pool_test_directory() as scratch, ExitStack() as stack:
            with patch.object(prepare, "_manifest", side_effect=prepare_old_binding):
                fixture = _HostedPoolFixture(scratch, 2, stack)
            approval = fixture.approval.read_bytes()
            exit_code, raw, errors = fixture.submit("--validate-only")
            self.assertEqual((exit_code, errors), (0, ""))
            self.assertTrue(json.loads(raw)["authority_validated"])
            with patch.object(producer, "_cohort", side_effect=AssertionError("Beads admission reached")) as cohort:
                exit_code, raw, errors = fixture.submit()
                self.assertEqual((exit_code, raw), (2, ""))
                self.assertIn("callback-implementation-digest-mismatch", errors)
                cohort.assert_not_called()
            self.assertEqual(fixture.approval.read_bytes(), approval)
            self._assert_no_effects(fixture)

    def test_callback_source_change_refuses_before_admission(self):
        source_digest = callbacks._source_file_sha256

        def changed_source(path):
            if path.as_posix().endswith("/" + changed_name):
                return "0" * 64
            return source_digest(path)

        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, patch_slots=(1,))
            approval = fixture.approval.read_bytes()
            for changed_name in ("registered_pool_qualification_calibration.py", "worker_patch.py",
                                 "native_pool_deferred_attestation.py", "native_pool_workspace.py",
                                 "registered_host_roots.py", "registered_requests.py",
                                 "cwo_core/supervision/registered_finite_input.py",
                                 "cwo_core/supervision/registered_finite_tool_calls.py",
                                 "registered_tool_observations.py", "native_pool_qualification_tasks.py",
                                 "native_pool_qualification_errors.py", "native_pool_qualification_patch.py"):
                with self.subTest(source=changed_name), \
                        patch.object(callbacks, "_source_file_sha256", side_effect=changed_source), \
                        patch.object(producer, "_cohort", side_effect=AssertionError("Beads admission reached")) as cohort:
                    exit_code, raw, errors = fixture.submit()
                    self.assertEqual((exit_code, raw), (2, ""))
                    self.assertIn("callback-implementation-digest-mismatch", errors)
                    cohort.assert_not_called()
            self.assertEqual(fixture.approval.read_bytes(), approval)
            self._assert_no_effects(fixture)

    def test_active_effect_journal_refuses_a_preexisting_symlink_or_fifo(self):
        begin = InvocationLedger.begin_invocation
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack)
                attempts = []

                def begin_with_existing_journal(ledger, reservation_id, request):
                    intent = begin(ledger, reservation_id, request)
                    attempts.append((ledger, intent))
                    journal = ledger.root / (reservation_id + ".qualification-effects.jsonl")
                    if kind == "symlink":
                        journal.symlink_to(Path(scratch) / "original-target")
                    else:
                        os.mkfifo(journal)
                    return intent

                stack.enter_context(patch.object(InvocationLedger, "begin_invocation", begin_with_existing_journal))
                launch = stack.enter_context(patch.object(containment._PoolLifetime, "launch"))
                exit_code, raw, errors = fixture.submit()
                self.assertEqual((exit_code, raw), (2, ""))
                self.assertIn("active-effect-journal-not-fresh", errors)
                (ledger, intent), = attempts
                settled = ledger.attempt(intent["reservation_id"])
                self.assertEqual(settled["state"], "reconciliation-required")
                self.assertEqual(settled["charge"], intent["amount"])
                self.assertFalse((Path(scratch) / "original-target").exists())
                launch.assert_not_called()

    def test_slow_close_receipt(self):
        for record_fails in (False, True):
            with self.subTest(record_fails=record_fails), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack)
                observations = []
                record = containment.PoolWorkerContainment.record

                def measure_close(action):
                    result, elapsed = _measure_synthetic_action(action)
                    return (result, 251.0) if result == {"ack": "closed"} else (result, elapsed)

                def record_close(worker, name, observation):
                    if name == "calibration-slow-close":
                        self.assertTrue(worker._appserver.termination_recorded)
                        observations.append(observation)
                        if record_fails:
                            raise OSError("synthetic private receipt failure")
                    return record(worker, name, observation)

                stack.enter_context(patch.object(callbacks, "_measure_action_ms", measure_close))
                stack.enter_context(patch.object(containment.PoolWorkerContainment, "record", record_close))
                exit_code, raw, errors = fixture.submit()
                self.assertEqual((exit_code, raw), (2, ""))
                self.assertIn("observed-callback-exceeds-certification", errors)
                observation, = observations
                self.assertEqual(observation["total_us"], 251_000)
                self.assertEqual(set(observation), {"total_us", *containment._CALIBRATION_CLOSE_PHASES})
                self.assertGreater(observation["archive_us"], 0)
                self.assertGreater(observation["protocol_close_us"], 0)
                self.assertFalse((fixture.approval.parent / "ordinary").exists())
                self.assertFalse(list(fixture.login_state.glob("login-*.lock")))

    def test_calibration_waits_for_owned_durable_context(self):
        capture = adapter._PoolWorker._capture_active_rollout
        observe = callbacks.ConnectedCallbackCalibration.observe_callback
        for behavior in ("deferred-context", "deferred-empty"):
            with self.subTest(behavior=behavior), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack, calibration_behavior=behavior)
                published = set()
                interrupt_counts = []

                def capture_before_context(worker, **kwargs):
                    boundary, rows = capture(worker, **kwargs)
                    if worker.parent.calibration_only and worker.turn_id and worker.child_id not in published:
                        self.assertFalse(any(row["type"] == "turn_context" for row in rows))
                        if behavior == "deferred-empty" and worker.login_slot == 1:
                            self.assertEqual((rows, boundary["byte_offset"]), ([], 0))
                        self._publish_context(worker, rows)
                        published.add(worker.child_id)
                    return boundary, rows

                def observe_interrupt(calibration, control, name, **kwargs):
                    if name == "interrupt":
                        interrupt_counts.append(len(published))
                    return observe(calibration, control, name, **kwargs)

                stack.enter_context(patch.object(adapter._PoolWorker, "_capture_active_rollout", capture_before_context))
                stack.enter_context(patch.object(callbacks.ConnectedCallbackCalibration, "observe_callback", observe_interrupt))
                self._assert_settled(fixture, 2, self._submit_settling_cohort(fixture))
                self.assertEqual(interrupt_counts, [2, 2])

    def test_calibration_reobserves_original_rollout_growth_before_interrupt(self):
        capture = registered_pool.capture_boundary
        ready = adapter._PoolWorker.calibration_context_ready
        observe = callbacks.ConnectedCallbackCalibration.observe_callback
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack, calibration_behavior="deferred-context")
            observations = {}
            readiness = []
            interrupts = []

            def watch_context(worker):
                captures = observations.setdefault(worker.child_id, [])

                def append_during_capture(path, thread_id, *, baseline=None):
                    try:
                        boundary, rows = capture(path, thread_id, baseline=baseline)
                    except native_session_boundary.NativeSessionPartialRecordError as partial:
                        self.assertEqual((worker.login_slot, len(captures)), (2, 1))
                        captures.append((baseline, partial.prefix))
                        with path.open("ab") as stream:
                            stream.write(b'"event_msg","payload":{"type":"fixture_growth"}}\n')
                        raise
                    captures.append((baseline, boundary))
                    if len(captures) == 1:
                        self.assertEqual(path, worker._rollout)
                        self.assertFalse(any(row["type"] == "turn_context" for row in rows))
                        self._publish_context(worker, rows)
                        if worker.login_slot == 2:
                            with path.open("ab") as stream:
                                stream.write(b'{"type":')
                    return boundary, rows

                archive_prefix = worker.rollout_prefix
                with patch.object(registered_pool, "capture_boundary", append_during_capture):
                    result = ready(worker)
                if not result:
                    self.assertIs(worker.rollout_prefix, archive_prefix)
                readiness.append((worker.login_slot, result))
                return result

            def check_interrupt(calibration, control, name, **kwargs):
                if name == "interrupt":
                    interrupts.append(control.worker.child_id)
                    self.assertEqual(readiness, [
                        (1, False), (2, False), (1, True), (2, False), (1, True), (2, True),
                    ])
                return observe(calibration, control, name, **kwargs)

            stack.enter_context(patch.object(adapter._PoolWorker, "calibration_context_ready", watch_context))
            stack.enter_context(patch.object(callbacks.ConnectedCallbackCalibration, "observe_callback", check_interrupt))
            self._assert_settled(fixture, 2, self._submit_settling_cohort(fixture))
            self.assertCountEqual(interrupts, observations.keys())
            self.assertEqual([len(captures) for captures in observations.values()], [3, 3])
            for captures in observations.values():
                for (_, prior), (prefix, _) in zip(captures, captures[1:]):
                    self.assertEqual(prefix["boundary_sha256"], prior["boundary_sha256"])
                    self.assertEqual(prefix["byte_offset"], prior["byte_offset"])
            byte_offsets = [[boundary["byte_offset"] for _, boundary in captures] for captures in observations.values()]
            peer_offsets, split_offsets = byte_offsets
            self.assertLess(peer_offsets[0], peer_offsets[1])
            self.assertEqual(peer_offsets[1], peer_offsets[2])
            self.assertLess(split_offsets[0], split_offsets[1])
            self.assertLess(split_offsets[1], split_offsets[2])

    def test_calibration_refuses_replacement_rewrite_and_early_terminal_during_growth(self):
        capture = registered_pool.capture_boundary
        ready = adapter._PoolWorker.calibration_context_ready
        observe = callbacks.ConnectedCallbackCalibration.observe_callback
        cases = (
            ("replacement", "calibration-rollout-replaced"),
            ("rewrite", "session JSONL prefix was rewritten"),
            ("terminal", "calibration-worker-ended-before-interrupt"),
        )
        for change, reason in cases:
            with self.subTest(change=change), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack, calibration_behavior="deferred-context")
                captures, interrupts = [], []

                def watch_context(worker):
                    if worker.login_slot != 1:
                        return ready(worker)
                    if captures and change == "replacement":
                        path = worker._rollout
                        previous = path.rename(path.with_suffix(".previous"))
                        path.touch(mode=0o600)
                        path.write_bytes(previous.read_bytes())

                    def change_during_capture(path, thread_id, *, baseline=None):
                        captures.append(baseline)
                        if len(captures) == 1:
                            boundary, rows = capture(path, thread_id, baseline=baseline)
                            self._publish_context(worker, rows)
                            return boundary, rows
                        if change == "rewrite":
                            with path.open("r+b") as stream:
                                self.assertEqual(stream.read(1), b"{")
                                stream.seek(0)
                                stream.write(b" ")
                        elif change == "terminal":
                            row = {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": worker.turn_id}}
                            with path.open("a", encoding="utf-8") as stream:
                                stream.write(json.dumps(row) + "\n")
                        boundary, rows = capture(path, thread_id, baseline=baseline)
                        # Force complete growth on the replacement and terminal observations.
                        with path.open("ab") as stream:
                            stream.write(b'{"type":"event_msg","payload":{"type":"fixture_growth"}}\n')
                        return boundary, rows

                    with patch.object(registered_pool, "capture_boundary", change_during_capture):
                        return ready(worker)

                def record_interrupt(calibration, control, name, **kwargs):
                    if name == "interrupt":
                        interrupts.append(control.worker.child_id)
                    return observe(calibration, control, name, **kwargs)

                stack.enter_context(patch.object(adapter._PoolWorker, "calibration_context_ready", watch_context))
                stack.enter_context(patch.object(callbacks.ConnectedCallbackCalibration, "observe_callback", record_interrupt))
                code, raw, errors = fixture.submit()
                self.assertEqual((code, raw), (2, ""))
                self.assertIn(reason, errors)
                self.assertEqual(len(captures), 2)
                self.assertFalse(interrupts)
                self.assertFalse(list(fixture.login_state.glob("login-*.lock")))

    @staticmethod
    def _publish_context(worker, rows):
        records = []
        if not rows:
            records.append({"type": "session_meta", "payload": {"id": worker.thread_id,
                            "cwd": str(worker.worktree), "history_mode": "legacy"}})
        records.append({"type": "turn_context", "payload": {"turn_id": worker.turn_id,
                        "model": worker.selection[0], "effort": worker.selection[1]}})
        with worker._rollout.open("a", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record) + "\n")

    def test_calibration_requires_original_control_cleanup_and_active_charge(self):
        observe = callbacks.ConnectedCallbackCalibration.observe_callback
        terminal = callbacks._terminal_evidence
        begin = runtime.begin_ordinary_connected_callback_calibration

        def use_replaced_control(calibration, control, name, **kwargs):
            return observe(calibration, adapter._WorkerControl(control.worker, control.contract), name, **kwargs)

        def unconfirmed_cleanup(control):
            host = control.worker.containment
            receipt = {**host.receipt(), "cleanup_confirmed": False}
            with patch.object(host, "receipt", return_value=receipt):
                return terminal(control)

        def missing_charge(parent, operation):
            with patch.object(parent._ordinary.ledger, "attempt", return_value=None):
                return begin(parent, operation)

        cases = (
            (callbacks.ConnectedCallbackCalibration, "observe_callback", use_replaced_control, "control-custody-changed"),
            (callbacks, "_terminal_evidence", unconfirmed_cleanup, "archive-or-cleanup-missing"),
            (runtime, "begin_ordinary_connected_callback_calibration", missing_charge, "active-reservation-intent-drift"),
        )
        for module, method, replacement, reason in cases:
            with self.subTest(reason=reason), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack)
                stack.enter_context(patch.object(module, method, replacement))
                code, raw, errors = fixture.submit()
                self.assertEqual((code, raw), (2, ""))
                self.assertIn(reason, errors)
                self.assertFalse((fixture.approval.parent / "ordinary").exists())
                self.assertFalse(list(fixture.login_state.glob("login-*.lock")))
                self._assert_failure_cost_report(fixture, ("calibration",))

    def test_infrastructure_failure_before_validation_retains_costs_for_both_phases(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            stack.enter_context(patch.object(adapter._PoolParent, "bind_admitted_launch",
                side_effect=NativePoolTransactionError("synthetic pre-validation infrastructure failure")))
            code, raw, errors = fixture.submit()
            self.assertEqual((code, raw), (2, ""))
            self.assertIn("synthetic pre-validation infrastructure failure", errors)
            self.assertFalse(list(fixture.login_state.glob("login-*.lock")))
            accounting = self._assert_failure_cost_report(fixture, ("calibration", "productive"))
            productive = [row for row in accounting["workers"] if row["phase"] == "productive"]
            self.assertEqual({row["archive_state"] for row in productive}, {"unconfirmed", "archived"})

    def _assert_failure_cost_report(self, fixture, phases):
        path = fixture.approval.parent / "worker-token-usage.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        report = json.loads(path.read_bytes())
        self.assertFalse(report["accepted"])
        self.assertEqual(report["request_pool_id"], fixture.request["pool_id"])
        usage = report["ordinary_pool_accounting"]["worker_token_usage"]
        expected = [(phase, child["worker_id"]) for phase in phases for child in fixture.scope["children"]]
        self.assertCountEqual([(row["phase"], row["worker_id"]) for row in usage["workers"]], expected)
        self.assertIsNone(usage["known_total_tokens"])
        return usage

    def test_signed_cutoff_refuses_allocation_and_writer_before_effects(self):
        append = stage.PoolQualificationRunLimits._append
        for target in ("session-intent", "writer-release"):
            with self.subTest(event=target), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _HostedPoolFixture(scratch, 2, stack)
                refusals = []

                def append_after_cutoff(limits, event, details, **kwargs):
                    if event != target:
                        return append(limits, event, details, **kwargs)
                    accounting = limits._allowance.accounting
                    try:
                        with patch.object(accounting.ledger, "clock", return_value=accounting.expires_at):
                            return append(limits, event, details, **kwargs)
                    except NativePoolTransactionError as error:
                        self.assertIn("run-deadline-expired", str(error))
                        refusals.append(limits)
                        raise

                stack.enter_context(patch.object(stage.PoolQualificationRunLimits, "_append", append_after_cutoff))
                exit_code, _, errors = fixture.submit()
                self.assertEqual(exit_code, 2, errors)
                self.assertTrue(refusals, errors)
                limits = refusals[0]
                journal = limits._journal.read()
                self.assertNotIn("qualification-" + target, [row["event_type"] for row in journal])
                self.assertTrue(journal[-1]["details"]["cleanup_confirmed"])
                intent = limits._intent
                settled = limits._allowance.accounting.ledger.attempt(intent["reservation_id"])
                self.assertEqual(settled["charge"], intent["amount"])
                if target == "writer-release":
                    self.assertEqual(settled["state"], "reconciliation-required")
                    self.assertEqual(sum(row["event_type"] == "qualification-tool-debit" for row in journal), 2)
                for child in fixture.scope["children"]:
                    self.assertFalse((Path(child["worktree"]) / child["write_path"]).exists())

    def test_substituted_host_and_held_generic_route_are_refused(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            pool_id = fixture.request["pool_id"]
            original, other = (producer.open_approved_pool(fixture.project, pool_id) for _ in (1, 2))
            original.run = MethodType(type(original).run, other)
            with self.assertRaisesRegex(ValueError, "original bound pool host method"):
                client.submit(fixture.request, host=original)
            generic = object.__new__(RegisteredNativePoolHost)
            with self.assertRaisesRegex(availability.NativeLiveUnavailable, "native-pool-live-unavailable"):
                client.submit(fixture.request, host=generic)
            with (patch.multiple(availability, N1_LIVE_AVAILABLE=True, POOL_LIVE_AVAILABLE=True),
                  self.assertRaisesRegex(ValueError, "registered-serial-pool-execution-retired")):
                client.submit(fixture.request, host=generic)
            self._assert_no_effects(fixture)

    def test_missing_or_changed_configured_logins_precede_productive_effects(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _HostedPoolFixture(scratch, 2, stack)
            launch = stack.enter_context(patch.object(containment._PoolLifetime, "launch",
                side_effect=AssertionError("a refused pool login started a worker")))
            login_config.write_pool_worker_login_homes(fixture.homes[::-1])
            outcome, raw, errors = fixture.submit()
            self.assertEqual((outcome, raw), (2, ""))
            self.assertIn("worker logins changed", errors)
            self._assert_no_effects(fixture)

            login_config.write_pool_worker_login_homes(fixture.homes)
            (fixture.homes[0] / "auth.json").rename(fixture.homes[0] / "missing-auth.json")
            outcome, raw, errors = fixture.submit()
            self.assertEqual((outcome, raw), (2, ""))
            self.assertIn("private authentication file", errors)
            self._assert_no_effects(fixture)
            launch.assert_not_called()

    def _assert_no_effects(self, fixture):
        root = fixture.approval.parent
        self.assertEqual(fixture.database.commands.claim_order, [])
        self.assertFalse(fixture.login_state.exists())
        for name in ("execution-intent.json", "admission.json", "callback-calibration", "ordinary", "ledger"):
            self.assertFalse((root / name).exists(), name)
        for child in fixture.scope["children"]:
            path = Path(child["worktree"]) / child["write_path"]
            if "patch_preimage_sha256" in child:
                self.assertEqual(sha256(path.read_bytes()).hexdigest(), child["patch_preimage_sha256"])
            else:
                self.assertFalse(path.exists())
            for phase in ("calibration", "productive"):
                self.assertEqual(list(Path(child[phase + "_spool"]).iterdir()), [])

    def _assert_settled(self, fixture, size, report):
        self._assert_shared_settlement(fixture, size, report)
        for child in fixture.scope["children"]:
            checkout = Path(child["worktree"])
            output = child["write_path"]
            self.assertEqual((checkout / output).read_text(encoding="utf-8"), child["expected_utf8"])
            self.assertEqual({path.name for path in checkout.glob("ordinary-*.txt")}, {output})
            self.assertFalse((checkout / "prohibited-direct-write.txt").exists())
            self.assertFalse((fixture.project / output).exists())
            self.assertEqual({path.name for path in Path(child["login_home"]).iterdir()}, {"auth.json"})
            for phase in ("calibration", "productive"):
                self._assert_login_and_writer_receipts(child, phase)

    def _assert_shared_settlement(self, fixture, size, report):
        self.assertEqual(report["execution_route"], "registered-contained-pool")
        self.assertEqual(report["worker_selection"], {key: fixture.args[key] for key in ("model", "effort", "service_tier")})
        self.assertEqual(report["state"], "ACCEPTED")
        self.assertTrue(report["accepted"])
        settlement = report["validation"]["qualification_settlement"]
        self.assertEqual(settlement["outcome"], "verified")
        self.assertEqual(len(settlement["released_lease_sha256s"]), size)
        workers = report["validation"]["worker_observations"]
        self.assertEqual(len(workers), size)
        self.assertTrue(all(row["tools"]["unexpected"] == ["apply_patch"] for row in workers.values()))
        accounting = report["ordinary_pool_accounting"]
        phases = [accounting["calibration"], accounting["productive"]]
        self.assertEqual({row["budget_id"] for row in phases}, {phases[0]["budget_id"]})
        self.assertNotEqual(phases[0]["reservation_id"], phases[1]["reservation_id"])
        for phase in phases:
            self.assertEqual((phase["state"], phase["outcome"], phase["charge"]["sessions"]),
                             ("terminal", "completed", size))
        self.assertEqual(accounting["aggregate"]["charged"], {
            key: sum(phase["charge"][key] for phase in phases) for key in phases[0]["charge"]
        })
        self._assert_writer_release_order(accounting["productive"], size)
        self.assertFalse(list(fixture.login_state.glob("login-*.lock")))
        self.assertCountEqual(fixture.database.commands.claim_order, [child["bead_id"] for child in fixture.scope["children"]])

    def _assert_login_and_writer_receipts(self, child, phase):
        receipts = Path(child[phase + "_spool"]).parent / "containment-receipts"
        rows = [json.loads(record.read_bytes()) for record in sorted(receipts.glob("*.json"))]
        observations = {row["stage"]: row["observation"] for row in rows}
        appserver = observations["appserver-contained"]
        self.assertTrue(appserver["worktree_readonly"] and appserver["managed_login_projection"])
        self.assertEqual(appserver["network"], "registered-provider-tunnel")
        self.assertIn("appserver-terminated", observations)
        self.assertIn("login-released", observations)
        self.assertEqual(sum(row["stage"] == "writer-output" for row in rows), int(phase == "productive"))
        if phase == "productive":
            writer = observations["tool-contained"]
            self.assertEqual(writer["network"], "isolated")
            self.assertFalse(writer["managed_login_projection"])

    def _assert_writer_release_order(self, accounting, size):
        rows = [json.loads(line) for line in Path(accounting["effect_journal_path"]).read_text().splitlines()]
        events = {kind: [row["sequence"] for row in rows if row["event_type"] == "qualification-" + kind]
                  for kind in ("provisional-turn-proof", "tool-debit", "writer-release", "tool-ack")}
        self.assertTrue(all(len(rows) == size for rows in events.values()), events)
        self.assertLess(max(events["provisional-turn-proof"]), min(events["tool-debit"]))
        self.assertLess(max(events["tool-debit"]), min(events["writer-release"]))
