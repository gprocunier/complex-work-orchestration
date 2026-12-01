from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.native_pool_contracts import canonical_sha256  # noqa: E402
from cwo_core.model_identities import resolve_model  # noqa: E402
from cwo_core.native_pool_leases import PoolLeaseRegistry  # noqa: E402
from cwo_core.native_pool_preflight import run_pool_preflight  # noqa: E402
from cwo_core.native_pool_transaction import (  # noqa: E402
    AdmittedPoolLaunch,
    MAINTENANCE_PLAN_SCHEMA,
    MAINTENANCE_PLAN_VERSION,
    NativePoolItemError,
    NativePoolProtectedError,
    NativePoolTransactionError,
    PLAN_SCHEMA,
    PLAN_TYPE,
    TRANSACTION_CALL_GRAPH_SHA256,
    TransactionJournal,
    TransactionRuntime,
    build_readiness_record,
    execute_native_pool_transaction,
    execution_authoritative_bead_projection,
    execution_authoritative_bead_sha256,
    readiness_horizon_errors,
    require_recovery_authority,
    seal_transaction_plan,
    validate_readiness_record,
    validate_transaction_plan,
)
from tests.test_native_pool_admission import _live  # noqa: E402
from tests.test_native_pool_admission_contracts import (  # noqa: E402
    _admitted_artifacts,
    _execution_inputs,
)
from tests.test_native_pool import FakeClock  # noqa: E402


NOW = dt.datetime(2026, 9, 7, 16, 0, tzinfo=dt.timezone.utc)
MODEL = resolve_model("luna")
HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


class MutableUtcClock:
    def __init__(self, value: dt.datetime = NOW) -> None:
        self.value = value

    def __call__(self) -> dt.datetime:
        return self.value

    def advance_ms(self, value: int) -> None:
        self.value += dt.timedelta(milliseconds=value)


def bead(bead_id: str, path: str) -> dict:
    return {
        "id": bead_id,
        "title": f"Task {bead_id}",
        "status": "open",
        "assignee": None,
        "parent": "epic-1",
        "priority": 1,
        "issue_type": "task",
        "acceptance_criteria": f"Validate {path}",
        "labels": ["wave-0", "implementation"],
        "dependencies": [
            {
                "id": "gate-1",
                "status": "closed",
                "dependency_type": "blocks",
                "comments": [{"ignored": True}],
            }
        ],
        "metadata": {
            "cwo_ready_set_admission": {
                "declared_read_paths": [],
                "declared_write_paths": [path],
                "integration_target_paths": [path],
                "isolation_class": "mutable-isolated",
                "topology": "single-host-process-v1",
                "share_boundary": "no-outside-sharing",
                "work_plan": {"bead_id": bead_id, "path": path},
            }
        },
        "comments": [{"body": "provenance only"}],
        "updated_at": "2026-09-07T15:00:00Z",
    }


def adapter_file(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / "runtime_adapter.py"
    path.write_text("# hash-bound test adapter\n", encoding="utf-8")
    return path


def transaction_plan(
    root: Path,
    beads: list[dict],
    *,
    prelude: int = 0,
    cumulative_before: int = 239,
    ceiling: int | None = None,
    reserved: int | None = None,
) -> dict:
    adapter = adapter_file(root)
    children = []
    for index, issue in enumerate(beads):
        path = issue["metadata"]["cwo_ready_set_admission"]["declared_write_paths"][0]
        children.append(
            {
                "child_id": f"child-{index}",
                "bead_id": issue["id"],
                "segment_id": f"segment-{index}",
                "work_unit_id": f"work-unit-{index}",
                "requested_model": MODEL,
                "bead_projection_sha256": execution_authoritative_bead_sha256(issue),
                "worktree_identity_sha256": hashlib.sha256(
                    f"worktree-{index}".encode()
                ).hexdigest(),
                "work_plan_sha256": hashlib.sha256(
                    f"plan-{index}".encode()
                ).hexdigest(),
                "packet_blueprint_sha256": hashlib.sha256(
                    f"packet-{index}".encode()
                ).hexdigest(),
                "write_paths": [path],
            }
        )
    needed = prelude + len(children)
    reserved_sessions = needed if reserved is None else reserved
    limit = cumulative_before + reserved_sessions if ceiling is None else ceiling
    return seal_transaction_plan(
        {
            "plan_type": PLAN_TYPE,
            "version": 1,
            "schema": PLAN_SCHEMA,
            "transaction_id": f"transaction-{len(children)}-{prelude}",
            "phase_id": f"test-n{len(children)}",
            "candidate_manifest_sha256": "a" * 64,
            "controller_overlay_sha256": "b" * 64,
            "authority_sha256": "c" * 64,
            "call_graph_sha256": TRANSACTION_CALL_GRAPH_SHA256,
            "runtime_adapter_path": str(adapter),
            "runtime_adapter_sha256": hashlib.sha256(adapter.read_bytes()).hexdigest(),
            "created_at": "2026-09-07T16:00:00Z",
            "selected_model": MODEL,
            "prelude_session_count": prelude,
            "required_session_count": needed,
            "budget": {
                "cumulative_before": cumulative_before,
                "cumulative_ceiling": limit,
                "reserved_sessions": reserved_sessions,
                "infrastructure_failures_before": 0,
                "maximum_infrastructure_failures": 3,
            },
            "startup_bounds_ms": {
                "pre_allocation_ms": 10,
                "per_allocation_ms": 20,
                "runtime_binding_ms": 10,
                "admission_ms": 10,
                "dispatch_and_first_observation_ms": 20,
                "safety_margin_ms": 30,
            },
            "children": children,
            "plan_sha256": "",
        }
    )


def dependencies(plan: dict, *, issued: dt.datetime = NOW, ttl_ms: int = 10_000) -> list[dict]:
    result = []
    for child in plan["children"]:
        for kind in ("precommit-receipt", "operative-release", "canary-release"):
            result.append(
                {
                    "child_id": child["child_id"],
                    "kind": kind,
                    "evidence_sha256": hashlib.sha256(
                        f"{child['child_id']}:{kind}:{issued.isoformat()}".encode()
                    ).hexdigest(),
                    "issued_at": issued.isoformat().replace("+00:00", "Z"),
                    "expires_at": (issued + dt.timedelta(milliseconds=ttl_ms))
                    .isoformat()
                    .replace("+00:00", "Z"),
                }
            )
    return result


def packet_bindings(plan: dict) -> list[dict]:
    return [
        {
            "child_id": child["child_id"],
            "packet_sha256": hashlib.sha256(
                f"runtime-packet:{child['child_id']}".encode()
            ).hexdigest(),
            "precommit_receipt_sha256": hashlib.sha256(
                f"precommit:{child['child_id']}".encode()
            ).hexdigest(),
            "work_plan_sha256": child["work_plan_sha256"],
        }
        for child in plan["children"]
    ]


class RuntimeHarness:
    def __init__(
        self,
        plan: dict,
        bead_records: list[dict],
        *,
        clock: MutableUtcClock,
        launch: AdmittedPoolLaunch | None = None,
        dependency_ttl_ms: int = 10_000,
    ) -> None:
        self.plan = plan
        self.beads = {item["id"]: item for item in bead_records}
        self.clock = clock
        self.launch = launch
        self.dependency_ttl_ms = dependency_ttl_ms
        self.starts: list[dict] = []
        self.reentrant_states: list[str | None] = []
        self.containments: list[dict] = []
        self.pool_turns: list[str] = []
        self.refreshes = 0
        self.validation = {
            "accepted": True,
            "healthy_evidence_retained": True,
            "atomic_promotion_authorized": True,
        }

    def read_bead(self, bead_id: str) -> dict:
        return copy.deepcopy(self.beads[bead_id])

    def prepare(self, plan: dict) -> dict:
        return {
            "phase_id": plan["phase_id"],
            "candidate_manifest_sha256": plan["candidate_manifest_sha256"],
            "controller_overlay_sha256": plan["controller_overlay_sha256"],
            "authority_sha256": plan["authority_sha256"],
            "runtime_adapter_sha256": plan["runtime_adapter_sha256"],
        }

    def trusted_session_count(self) -> int:
        return self.plan["budget"]["cumulative_before"] + len(self.starts)

    def _allocation(self, call_context: dict, child: dict | None) -> dict:
        intent = call_context["transaction_allocation"]
        session_id = f"session-{len(self.starts)}"
        if child is not None and self.launch is not None:
            session_id = next(
                str(item["session_id"])
                for item in self.launch.contract["children"]
                if item["child_id"] == child["child_id"]
            )
        allocation = {
            "allocation_id": intent["allocation_id"],
            "allocation_class": intent["allocation_class"],
            "child_id": child["child_id"] if child else None,
            "session_id": session_id,
            "requested_model": MODEL,
            "actual_model": MODEL,
            "attestation_source": "trusted-session-jsonl",
            "interrupt_supported": True,
            "close_supported": True,
            "wait_supported": True,
            "workspace_identity_sha256": (
                child["worktree_identity_sha256"] if child else None
            ),
        }
        self.starts.append(allocation)
        return allocation

    def start_prelude(self, _ordinal: int, call_context: dict) -> dict:
        return self._allocation(call_context, None)

    def release_artifacts(self, _plan: dict, _context: dict, _parent: dict | None) -> dict:
        return {
            "packet_bindings": packet_bindings(self.plan),
            "release_dependencies": dependencies(
                self.plan,
                issued=self.clock(),
                ttl_ms=self.dependency_ttl_ms,
            ),
        }

    def refresh(self, _plan: dict, _context: dict, _parent: dict | None) -> dict:
        self.refreshes += 1
        return {
            "packet_bindings": packet_bindings(self.plan),
            "release_dependencies": dependencies(
                self.plan, issued=self.clock(), ttl_ms=10_000
            ),
        }

    def start_worker(self, child: dict, call_context: dict) -> dict:
        journal_path = call_context.get("journal_path")
        if journal_path:
            events = TransactionJournal(
                journal_path, self.plan["transaction_id"]
            ).read()
            self.reentrant_states.append(events[-1]["state"])
        return self._allocation(call_context, child)

    def bind(self, _plan: dict, allocations: list[dict], _context: dict) -> AdmittedPoolLaunch:
        if self.launch is not None:
            return self.launch
        contract = {
            "contract_sha256": "d" * 64,
            "children": [
                {"child_id": item["child_id"], "session_id": item["session_id"]}
                for item in allocations
            ],
        }
        task_inputs = {
            item["child_id"]: f"task:{item['child_id']}" for item in allocations
        }
        child_callbacks = {
            item["child_id"]: {
                "send_input": (
                    lambda _task, child_id=item["child_id"]: self.pool_turns.append(
                        child_id
                    )
                )
            }
            for item in allocations
        }
        return AdmittedPoolLaunch(
            reservation_receipt={"reservation_sha256": "e" * 64},
            admission_capability=object(),
            contract=contract,
            preflight_request={},
            preflight_result={},
            child_contracts={},
            task_inputs=task_inputs,
            child_callbacks=child_callbacks,
            keyword_arguments={},
        )

    def contain(self, started: list[dict], reason: str, _context: dict) -> dict:
        result = {
            "all_contained": True,
            "session_ids": [item.get("session_id") for item in started],
            "reason": reason,
        }
        self.containments.append(result)
        return result

    def validate(self, _launched: dict, _context: dict) -> dict:
        return copy.deepcopy(self.validation)

    def runtime(self, *, journal_path: Path | None = None) -> TransactionRuntime:
        def prepare(plan: dict) -> dict:
            result = dict(self.prepare(plan))
            if journal_path is not None:
                result["journal_path"] = str(journal_path)
            return result

        return TransactionRuntime(
            trusted_session_count=self.trusted_session_count,
            read_bead=self.read_bead,
            prepare=prepare,
            start_prelude_session=self.start_prelude,
            release_artifacts=self.release_artifacts,
            refresh_release_artifacts=self.refresh,
            start_worker_session=self.start_worker,
            bind_admitted_launch=self.bind,
            contain=self.contain,
            validate=self.validate,
        )


class NativePoolTransactionTests(unittest.TestCase):
    @unittest.skipUnless(HAS_JSONSCHEMA, "jsonschema is not installed")
    def test_plan_and_readiness_match_strict_schemas(self) -> None:
        import jsonschema

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            readiness = build_readiness_record(
                plan,
                {issue["id"]: issue},
                packet_bindings(plan),
                dependencies(plan),
                now=NOW,
            )
            plan_schema = json.loads(
                (ROOT / "schemas" / "native-pool-transaction-plan.schema.json").read_text()
            )
            readiness_schema = json.loads(
                (ROOT / "schemas" / "native-pool-transaction-readiness.schema.json").read_text()
            )
            jsonschema.validate(plan, plan_schema)
            jsonschema.validate(readiness, readiness_schema)

    def test_plan_accepts_n1_n2_n3_and_rejects_budget_below_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for size in (1, 2, 3):
                with self.subTest(size=size):
                    issues = [bead(f"bead-{index}", f"file-{index}") for index in range(size)]
                    plan = transaction_plan(root / f"n{size}", issues, prelude=1)
                    self.assertEqual(validate_transaction_plan(plan), [])
                    self.assertEqual(plan["required_session_count"], size + 1)
            issues = [bead("bead-budget", "budget.txt")]
            with self.assertRaisesRegex(
                NativePoolTransactionError,
                "session-reservation-insufficient",
            ):
                transaction_plan(root / "below", issues, prelude=1, reserved=1)
            above = transaction_plan(
                root / "above", issues, prelude=1, reserved=3
            )
            self.assertEqual(validate_transaction_plan(above), [])

    def test_plan_version_refusal_precedes_seal_and_runtime_effects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("child", "child.txt")
            ordinary = transaction_plan(root, [issue])
            harness = RuntimeHarness(ordinary, [issue], clock=MutableUtcClock())
            runtime = harness.runtime()
            require_recovery_authority(ordinary, runtime)
            maintenance = seal_transaction_plan({
                **ordinary,
                "version": MAINTENANCE_PLAN_VERSION,
                "schema": MAINTENANCE_PLAN_SCHEMA,
                "budget": {
                    "mode": "maintenance-unbounded",
                    "cumulative_before": ordinary["budget"]["cumulative_before"],
                    "reserved_sessions": ordinary["budget"]["reserved_sessions"],
                },
            })
            for current in (ordinary, maintenance):
                self.assertEqual(validate_transaction_plan(current), [])
                for version in (0, *range(2, 8), 9, True, 1.0, 8.0, "1", "8"):
                    expected = (
                        "transaction-plan-version-unsupported"
                        if type(version) is int
                        else "transaction-plan-version-must-be-integer"
                    )
                    with self.subTest(current=current["version"], version=version):
                        candidate = {**current, "version": version}
                        self.assertEqual(validate_transaction_plan(candidate), [expected])
                        with self.assertRaisesRegex(NativePoolTransactionError, expected):
                            seal_transaction_plan(candidate)
                        with self.assertRaisesRegex(NativePoolProtectedError, expected):
                            require_recovery_authority(candidate, runtime)
                missing = dict(current)
                del missing["version"]
                self.assertEqual(
                    validate_transaction_plan(missing),
                    ["transaction-plan-version-must-be-integer"],
                )
                with self.assertRaisesRegex(
                    NativePoolProtectedError, "transaction-plan-version-must-be-integer"
                ):
                    require_recovery_authority(missing, runtime)
                stale = {**current, "transaction_id": "altered-id"}
                self.assertEqual(
                    validate_transaction_plan(stale),
                    ["transaction-plan-canonical-hash-mismatch"],
                )

            journal_path = root / "transaction.jsonl"
            with self.assertRaisesRegex(
                NativePoolTransactionError, "transaction-plan-version-unsupported"
            ):
                execute_native_pool_transaction(
                    {**ordinary, "version": 7}, runtime, journal_path=journal_path,
                )
            self.assertFalse(harness.starts)
            self.assertFalse(journal_path.exists())

    def test_plan_accepts_explicit_read_only_child_and_rejects_ambiguous_empty_scope(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-read-only", "unused.txt")
            plan = transaction_plan(root, [issue])

            read_only = copy.deepcopy(plan)
            read_only["children"][0]["write_paths"] = []
            read_only["children"][0]["read_only"] = True
            read_only["plan_sha256"] = canonical_sha256(
                {key: value for key, value in read_only.items() if key != "plan_sha256"}
            )
            self.assertEqual(validate_transaction_plan(read_only), [])

            ambiguous = copy.deepcopy(read_only)
            del ambiguous["children"][0]["read_only"]
            ambiguous["plan_sha256"] = canonical_sha256(
                {key: value for key, value in ambiguous.items() if key != "plan_sha256"}
            )
            self.assertIn(
                "transaction-plan-child-read-only-invalid",
                validate_transaction_plan(ambiguous),
            )

            contradictory = copy.deepcopy(plan)
            contradictory["children"][0]["read_only"] = True
            contradictory["plan_sha256"] = canonical_sha256(
                {key: value for key, value in contradictory.items() if key != "plan_sha256"}
            )
            self.assertIn(
                "transaction-plan-child-read-only-invalid",
                validate_transaction_plan(contradictory),
            )

    def test_plan_rejects_overlapping_write_ownership_and_open_fuse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issues = [bead("bead-a", "same.txt"), bead("bead-b", "other.txt")]
            plan = transaction_plan(root, issues)
            changed = copy.deepcopy(plan)
            changed["children"][1]["write_paths"] = ["same.txt"]
            changed["plan_sha256"] = canonical_sha256(
                {key: value for key, value in changed.items() if key != "plan_sha256"}
            )
            self.assertIn(
                "transaction-plan-child-write-paths-overlap",
                validate_transaction_plan(changed),
            )
            changed = copy.deepcopy(plan)
            changed["budget"]["infrastructure_failures_before"] = 3
            changed["plan_sha256"] = canonical_sha256(
                {key: value for key, value in changed.items() if key != "plan_sha256"}
            )
            self.assertIn(
                "transaction-plan-infrastructure-fuse-open",
                validate_transaction_plan(changed),
            )

    def test_bead_projection_ignores_comments_but_binds_execution_fields(self) -> None:
        issue = bead("bead-a", "a.txt")
        original = execution_authoritative_bead_projection(issue)
        provenance_only = copy.deepcopy(issue)
        provenance_only["comments"].append({"body": "new history"})
        provenance_only["updated_at"] = "2026-09-07T16:01:00Z"
        self.assertEqual(
            execution_authoritative_bead_projection(provenance_only), original
        )
        for mutation in ("status", "assignee", "acceptance_criteria"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(issue)
                changed[mutation] = "changed"
                self.assertNotEqual(
                    execution_authoritative_bead_sha256(changed),
                    execution_authoritative_bead_sha256(issue),
                )
        string_metadata = copy.deepcopy(issue)
        string_metadata["metadata"]["cwo_ready_set_admission"] = json.dumps(
            issue["metadata"]["cwo_ready_set_admission"], sort_keys=True
        )
        self.assertEqual(
            execution_authoritative_bead_projection(string_metadata), original
        )

    def test_horizon_is_inclusive_live_but_requires_remaining_margin(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            expiry = NOW + dt.timedelta(seconds=1)
            deps = dependencies(plan, issued=NOW, ttl_ms=1000)
            record = build_readiness_record(
                plan,
                {issue["id"]: issue},
                packet_bindings(plan),
                deps,
                now=expiry,
            )
            errors = readiness_horizon_errors(
                record,
                plan,
                now=expiry,
                remaining_allocations=0,
            )
            self.assertTrue(
                any("horizon-insufficient" in error for error in errors), errors
            )
            exact_needed = sum(
                plan["startup_bounds_ms"][field]
                for field in (
                    "runtime_binding_ms",
                    "admission_ms",
                    "dispatch_and_first_observation_ms",
                    "safety_margin_ms",
                )
            )
            exact_now = NOW + dt.timedelta(milliseconds=1000 - exact_needed)
            self.assertEqual(
                readiness_horizon_errors(
                    build_readiness_record(
                        plan,
                        {issue["id"]: issue},
                        packet_bindings(plan),
                        deps,
                        now=exact_now,
                    ),
                    plan,
                    now=exact_now,
                    remaining_allocations=0,
                ),
                [],
            )

    def test_readiness_duration_uses_persisted_millisecond_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            current = NOW.replace(microsecond=123456)
            deps = dependencies(
                plan,
                issued=current - dt.timedelta(seconds=1),
                ttl_ms=10_000,
            )
            record = build_readiness_record(
                plan,
                {issue["id"]: issue},
                packet_bindings(plan),
                deps,
                now=current,
            )
            self.assertEqual(validate_readiness_record(record, plan=plan), [])
            created = dt.datetime.fromisoformat(
                record["created_at"].replace("Z", "+00:00")
            )
            earliest = dt.datetime.fromisoformat(
                record["earliest_expires_at"].replace("Z", "+00:00")
            )
            self.assertEqual(
                record["available_lifetime_ms"],
                int((earliest - created).total_seconds() * 1000),
            )

    def test_stale_packet_with_fresh_canary_starts_zero_sessions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            clock = MutableUtcClock()
            harness = RuntimeHarness(plan, [issue], clock=clock)
            stale = dependencies(plan, issued=NOW - dt.timedelta(seconds=2), ttl_ms=1000)
            fresh = dependencies(plan, issued=NOW, ttl_ms=10_000)
            mixed = [
                stale[1] if item["kind"] == "operative-release" else item
                for item in fresh
            ]
            mixed_bundle = {
                "packet_bindings": packet_bindings(plan),
                "release_dependencies": mixed,
            }
            harness.release_artifacts = lambda *_args: mixed_bundle  # type: ignore[method-assign]
            harness.refresh = lambda *_args: mixed_bundle  # type: ignore[method-assign]
            with self.assertRaisesRegex(
                NativePoolTransactionError, "release-dependency-not-live"
            ):
                execute_native_pool_transaction(
                    plan,
                    harness.runtime(),
                    journal_path=root / "journal.jsonl",
                    now_utc=clock,
                    run_pool=lambda *_args, **_kwargs: {},
                )
            self.assertEqual(harness.starts, [])

    def test_horizon_refreshes_between_allocations_without_hidden_session(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issues = [bead(f"bead-{index}", f"file-{index}") for index in range(3)]
            plan = transaction_plan(root, issues)
            clock = MutableUtcClock()
            harness = RuntimeHarness(
                plan,
                issues,
                clock=clock,
                dependency_ttl_ms=200,
            )
            ordinary_start = harness.start_worker

            def delayed_start(child: dict, context: dict) -> dict:
                allocation = ordinary_start(child, context)
                clock.advance_ms(100)
                return allocation

            harness.start_worker = delayed_start  # type: ignore[method-assign]
            result = execute_native_pool_transaction(
                plan,
                harness.runtime(),
                journal_path=root / "journal.jsonl",
                now_utc=clock,
                run_pool=lambda *_args, **_kwargs: {
                    "pool_receipt": {"accepting": True}
                },
            )
            self.assertTrue(result["accepted"])
            self.assertEqual(harness.refreshes, 1)
            self.assertEqual(
                harness.trusted_session_count(),
                plan["budget"]["cumulative_before"] + 3,
            )

    def test_final_horizon_overrun_contains_before_admitted_pool_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            clock = MutableUtcClock()
            harness = RuntimeHarness(
                plan,
                [issue],
                clock=clock,
                dependency_ttl_ms=200,
            )
            ordinary_bind = harness.bind

            def slow_bind(plan_value, allocations, context):
                launch = ordinary_bind(plan_value, allocations, context)
                clock.advance_ms(180)
                return launch

            harness.bind = slow_bind  # type: ignore[method-assign]
            pool_called = False

            def forbidden_pool(*_args, **_kwargs):
                nonlocal pool_called
                pool_called = True
                return {}

            with self.assertRaisesRegex(
                NativePoolTransactionError,
                "final-release-horizon-invalid",
            ):
                execute_native_pool_transaction(
                    plan,
                    harness.runtime(),
                    journal_path=root / "journal.jsonl",
                    now_utc=clock,
                    run_pool=forbidden_pool,
                )
            self.assertFalse(pool_called)
            self.assertEqual(
                TransactionJournal(root / "journal.jsonl", plan["transaction_id"]).current_state,
                "CONTAINED",
            )

    def test_reentrant_observer_sees_intent_before_start(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            journal = root / "journal.jsonl"
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())

            def run_pool(*args, **_kwargs):
                del _kwargs
                task_inputs = args[6]
                child_callbacks = args[7]
                for child_id, callbacks in child_callbacks.items():
                    callbacks["send_input"](task_inputs[child_id])
                return {"pool_receipt": {"accepting": True}}

            result = execute_native_pool_transaction(
                plan,
                harness.runtime(journal_path=journal),
                journal_path=journal,
                now_utc=harness.clock,
                run_pool=run_pool,
            )
            self.assertTrue(result["accepted"])
            self.assertEqual(harness.reentrant_states, ["ALLOCATING"])
            self.assertEqual(harness.pool_turns, ["child-0"])
            events = TransactionJournal(journal, plan["transaction_id"]).read()
            intent_index = next(
                index
                for index, event in enumerate(events)
                if event["event_type"] == "allocation-intent"
            )
            bound_index = next(
                index
                for index, event in enumerate(events)
                if event["event_type"] == "allocation-bound"
            )
            self.assertLess(intent_index, bound_index)

    def test_lost_acknowledgement_is_contained_and_trips_infrastructure_fuse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())

            def lost(_child, context):
                harness._allocation(context, plan["children"][0])
                raise ConnectionError("ack lost")

            harness.start_worker = lost  # type: ignore[method-assign]
            journal_path = root / "journal.jsonl"
            with self.assertRaisesRegex(Exception, "allocation-acknowledgement-lost"):
                execute_native_pool_transaction(
                    plan,
                    harness.runtime(),
                    journal_path=journal_path,
                    now_utc=harness.clock,
                    run_pool=lambda *_args, **_kwargs: {},
                )
            journal = TransactionJournal(journal_path, plan["transaction_id"])
            self.assertEqual(journal.infrastructure_failure_count, 1)
            self.assertEqual(journal.current_state, "CONTAINED")
            self.assertTrue(harness.containments[0]["all_contained"])

    def test_failed_validation_retains_healthy_evidence_without_atomic_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issues = [bead("bead-a", "a.txt"), bead("bead-b", "b.txt")]
            plan = transaction_plan(root, issues)
            harness = RuntimeHarness(plan, issues, clock=MutableUtcClock())
            harness.validation = {
                "accepted": False,
                "healthy_evidence_retained": True,
                "atomic_promotion_authorized": False,
                "reason": "one-item-needs-correction",
            }
            result = execute_native_pool_transaction(
                plan,
                harness.runtime(),
                journal_path=root / "journal.jsonl",
                now_utc=harness.clock,
                run_pool=lambda *_args, **_kwargs: {
                    "pool_receipt": {"accepting": False}
                },
            )
            self.assertEqual(result["state"], "CONTAINED")
            self.assertTrue(result["validation"]["healthy_evidence_retained"])
            self.assertFalse(result["validation"]["atomic_promotion_authorized"])

    def test_typed_item_failure_is_contained_without_spending_infrastructure_fuse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())

            def item_failure(_launched: dict, _context: dict) -> dict:
                raise NativePoolItemError(
                    "focused-validation-failed",
                    evidence={"command": "python -m unittest tests.test_example"},
                )

            harness.validate = item_failure  # type: ignore[method-assign]
            journal_path = root / "journal.jsonl"
            result = execute_native_pool_transaction(
                plan,
                harness.runtime(),
                journal_path=journal_path,
                now_utc=harness.clock,
                run_pool=lambda *_args, **_kwargs: {
                    "pool_receipt": {"accepting": False}
                },
            )
            journal = TransactionJournal(journal_path, plan["transaction_id"])
            events = journal.read()
            self.assertEqual(result["state"], "CONTAINED")
            self.assertEqual(result["failure_class"], "item")
            self.assertEqual(result["validation"]["failure_class"], "item")
            self.assertEqual(journal.infrastructure_failure_count, 0)
            self.assertEqual(
                sum(event["event_type"] == "item-failure" for event in events), 1
            )
            self.assertTrue(harness.containments[0]["all_contained"])

    def test_protected_failure_is_contained_and_never_classified_as_item(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("bead-a", "a.txt")
            plan = transaction_plan(root, [issue])
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())

            def protected(_launched: dict, _context: dict) -> dict:
                raise NativePoolProtectedError(
                    "unexpected-workspace-mutation",
                    evidence={"path": "outside.txt"},
                )

            harness.validate = protected  # type: ignore[method-assign]
            journal_path = root / "journal.jsonl"
            with self.assertRaisesRegex(
                NativePoolProtectedError, "unexpected-workspace-mutation"
            ):
                execute_native_pool_transaction(
                    plan,
                    harness.runtime(),
                    journal_path=journal_path,
                    now_utc=harness.clock,
                    run_pool=lambda *_args, **_kwargs: {
                        "pool_receipt": {"accepting": False}
                    },
                )
            journal = TransactionJournal(journal_path, plan["transaction_id"])
            events = journal.read()
            self.assertEqual(journal.current_state, "CONTAINED")
            self.assertEqual(journal.infrastructure_failure_count, 0)
            self.assertEqual(
                sum(event["event_type"] == "protected-stop" for event in events), 1
            )
            self.assertEqual(
                sum(event["event_type"] == "item-failure" for event in events), 0
            )
            self.assertTrue(harness.containments[0]["all_contained"])

    def test_real_admitted_pool_path_reaches_worker_turn_for_n1_n2_n3(self) -> None:
        for size in (1, 2, 3):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                fixture, reservation, contract, request = _admitted_artifacts(
                    root,
                    size=size,
                    requested_model=MODEL,
                )
                preflight = run_pool_preflight(
                    request, policy_document=fixture.policy_document
                )
                self.assertTrue(preflight["accepted"], preflight["findings"])
                (
                    child_contracts,
                    tasks,
                    child_callbacks,
                    adapters,
                    pool_callbacks,
                    _pool_clock,
                ) = _execution_inputs(fixture, contract)
                for child_adapter in adapters.values():
                    child_adapter.decisions = ["continue", "complete"]
                launch = AdmittedPoolLaunch(
                    reservation,
                    fixture.admission_capability,
                    contract,
                    request,
                    preflight,
                    child_contracts,
                    tasks,
                    child_callbacks,
                    {
                        "claim_adapter": fixture.claim_adapter,
                        "live_revalidate": _live,
                        "pool_callbacks": pool_callbacks,
                        "lease_registry": PoolLeaseRegistry(
                            root / "transaction-leases.json",
                            owner_alive=lambda _owner: True,
                            now=FakeClock.now_utc,
                        ),
                        "capability_receipt": (
                            None if size == 1 else fixture.pool_capability_receipt
                        ),
                        "policy_document": fixture.policy_document,
                    },
                )
                issues = [
                    bead(child["bead_id"], f"path-{index}.txt")
                    for index, child in enumerate(contract["children"])
                ]
                plan = transaction_plan(root / "transaction", issues)
                for planned, admitted in zip(plan["children"], contract["children"]):
                    planned["child_id"] = admitted["child_id"]
                    planned["bead_id"] = admitted["bead_id"]
                    planned["work_unit_id"] = admitted["work_unit_id"]
                plan["plan_sha256"] = canonical_sha256(
                    {key: value for key, value in plan.items() if key != "plan_sha256"}
                )
                issue_by_id = {item["id"]: item for item in issues}
                for child in plan["children"]:
                    child["bead_projection_sha256"] = execution_authoritative_bead_sha256(
                        issue_by_id[child["bead_id"]]
                    )
                plan["plan_sha256"] = canonical_sha256(
                    {key: value for key, value in plan.items() if key != "plan_sha256"}
                )
                harness = RuntimeHarness(
                    plan,
                    issues,
                    clock=MutableUtcClock(),
                    launch=launch,
                )
                result = execute_native_pool_transaction(
                    plan,
                    harness.runtime(),
                    journal_path=root / "transaction-journal.jsonl",
                    now_utc=harness.clock,
                )
                self.assertTrue(result["accepted"], result)
                self.assertTrue(result["launch_result"]["pool_receipt"]["accepting"])
                for child_adapter in adapters.values():
                    self.assertIn("send_input", child_adapter.calls)


class TransactionPreludeTests(unittest.TestCase):
    def test_post_prelude_admission_static_projection_survives_real_transaction_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("prelude-child", "child.txt")
            plan = transaction_plan(root, [issue], prelude=1)
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())
            original_release = harness.release_artifacts
            def persist_then_release(candidate, context, parent):
                admission = harness.beads[issue["id"]]["metadata"]["cwo_ready_set_admission"]
                admission["precommit_receipt"] = {"receipt_sha256": "f" * 64}
                admission["worker_commitment"] = {"receipt_sha256": "e" * 64}
                # Capability/authority/budget are frozen BEFORE prelude; only
                # genuine receipt-derived commitment slots are dynamic.
                self.assertEqual(execution_authoritative_bead_sha256(harness.read_bead(issue["id"])), plan["children"][0]["bead_projection_sha256"])
                return original_release(candidate, context, parent)
            harness.release_artifacts = persist_then_release  # type: ignore[method-assign]
            result = execute_native_pool_transaction(
                plan, harness.runtime(),
                journal_path=root / "transaction.jsonl", now_utc=harness.clock,
                run_pool=lambda *_a, **_k: {"pool_receipt": {"accepting": True}},
            )
            self.assertTrue(result["accepted"])
            self.assertEqual(len(harness.starts), 2)

    def test_post_prelude_scope_mutation_still_stops_before_worker(self) -> None:
        for field, value in (("topology", "changed"), ("isolation_class", "read-only"), ("share_boundary", "outside")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                issue = bead("prelude-child", "child.txt")
                plan = transaction_plan(root, [issue], prelude=1)
                harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())
                original_release = harness.release_artifacts
                def changed_then_release(candidate, context, parent):
                    harness.beads[issue["id"]]["metadata"]["cwo_ready_set_admission"][field] = value
                    return original_release(candidate, context, parent)
                harness.release_artifacts = changed_then_release  # type: ignore[method-assign]
                with self.assertRaisesRegex(NativePoolTransactionError, "readiness-bead-projection-drift"):
                    execute_native_pool_transaction(
                        plan, harness.runtime(),
                        journal_path=root / "transaction.jsonl", now_utc=harness.clock,
                        run_pool=lambda *_a, **_k: {},
                    )
                self.assertEqual(len(harness.starts), 1)
                self.assertTrue(harness.containments[0]["all_contained"])


class TransactionFinalObservationTests(unittest.TestCase):
    def run_case(self, mutate=None, *, clock_drift=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            issue = bead("final-observation", "fixture.txt")
            plan = transaction_plan(root, [issue])
            harness = RuntimeHarness(plan, [issue], clock=MutableUtcClock())
            original = harness.validate
            returned = [False]
            def validate(launched, context):
                value = original(launched, context)
                returned[0] = True
                if mutate is not None and not clock_drift:
                    mutate(harness.beads[issue["id"]])
                return value
            harness.validate = validate
            def clock():
                if returned[0] and clock_drift:
                    mutate(harness.beads[issue["id"]])
                return harness.clock()
            def execute():
                return execute_native_pool_transaction(
                    plan, harness.runtime(), journal_path=root / "transaction.jsonl",
                    now_utc=clock, run_pool=lambda *_a, **_k: {"pool_receipt": {"accepting": True}},
                )
            if mutate is not None:
                with self.assertRaisesRegex(NativePoolTransactionError, "transaction-final-bead-projection-drift"):
                    execute()
                events = TransactionJournal(root / "transaction.jsonl", plan["transaction_id"]).read()
                self.assertEqual(events[-1]["state"], "CONTAINED")
                self.assertFalse(any(e["state"] == "ACCEPTED" for e in events))
                return None, harness
            result = execute()
            return result, harness

    def test_unchanged_callback_remains_accepted(self):
        result, _ = self.run_case()
        self.assertTrue(result["accepted"])

    def test_validation_scope_change_is_nonaccepted_and_contained(self):
        def drift(issue):
            issue["metadata"]["cwo_ready_set_admission"]["declared_write_paths"] = ["unauthorized.txt"]
        result, harness = self.run_case(drift)
        self.assertIsNone(result)
        self.assertTrue(harness.containments[-1]["all_contained"])

    def test_terminal_clock_observer_cannot_change_scope_after_validation(self):
        def drift(issue):
            issue["acceptance_criteria"] = "changed by reentrant clock"
        result, _ = self.run_case(drift, clock_drift=True)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()


class MaintenanceExecutionProjectionTests(unittest.TestCase):
    def test_readiness_evidence_only_persistence_preserves_projection(self):
        from cwo_core.native_pool_transaction import execution_authoritative_bead_sha256
        issue={"id":"fixture-only","labels":[],"dependencies":[],"metadata":{"cwo_ready_set_admission":{"work_plan":{"scope":"frozen"},"hard_budget":{"tool_calls":12},"architecture_authority":"owner"}}}
        original=execution_authoritative_bead_sha256(issue)
        issue["metadata"]["cwo_ready_set_admission"].update(worker_commitment={"synthetic":"nonoperative"},precommit_receipt={"synthetic":"nonoperative"})
        self.assertEqual(original,execution_authoritative_bead_sha256(issue))
    def test_causal_admission_authority_drift_is_observed(self):
        from copy import deepcopy
        from cwo_core.native_pool_transaction import execution_authoritative_bead_sha256
        base={"id":"fixture-only","labels":[],"dependencies":[],"metadata":{"cwo_ready_set_admission":{}}}
        original=execution_authoritative_bead_sha256(base)
        for field in ("architecture_authority","execution_authority","required_tools","tool_policy","tool_surface_id","hard_budget","aggregate_hard_budget","capability_receipt","capability_assessed_at","lease_scope"):
            changed=deepcopy(base);changed["metadata"]["cwo_ready_set_admission"][field]="causal drift"
            self.assertNotEqual(original,execution_authoritative_bead_sha256(changed),field)
