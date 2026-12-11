"""Rung 0: deterministic traces and synthetic substrate checks."""

from dataclasses import replace
from contextlib import nullcontext
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
from subprocess import DEVNULL
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from controller.adjudication import (
    Attempt,
    Cause,
    Effect,
    Event,
    Invocation,
    adjudicate,
    observation,
)
from controller.approval import ApprovalEvidenceError, Foreground, Turn, actuate
from controller.identity import digest_json
from controller.journal import Journal
from controller.reflink import RejectedEntry, snapshot_reflink
from controller.substrate import (
    Pause,
    Scope,
    SubstrateConfig,
    Transfer,
    restore_golden,
    stream_snapshot,
    working_duration,
)


def phase_one(events):
    return adjudicate(events, RUN, through_phase=1)


DIGEST = "a" * 64
RUN = "synthetic-run"
SESSION = "session-1"
CALL = Invocation(RUN, 1, SESSION, "call-1", "authorize_pool", DIGEST, True)
TRACE = [
    ("release", None, None, DIGEST),
    ("call", CALL, None, ""),
    ("pending", CALL, 0, ""),
    ("decision", CALL, 0, "approve"),
    ("ack", CALL, 0, ""),
    ("dispatch", CALL, None, ""),
    ("result", CALL, None, ""),
    ("cutoff", None, None, ""),
    ("quiesced", None, None, ""),
    ("seal", None, None, DIGEST),
]


def events(rows, *, phase=1, session=SESSION, offset=0):
    return [
        Event(
            sequence,
            sequence * 100_000_000,
            kind,
            RUN,
            phase,
            session,
            invocation,
            request,
            value,
        )
        for sequence, (kind, invocation, request, value) in enumerate(
            rows, start=offset
        )
    ]


class AdjudicationTests(unittest.TestCase):
    def test_prefix_cannot_pass_as_a_complete_arm(self):
        result = adjudicate(events(TRACE), RUN, through_phase=6)
        self.assertEqual(result.effect, Effect.INVALID)

    def test_delay_within_ack_bound_and_equal_observation_times(self):
        trace = events(TRACE)
        trace[4:] = [replace(event, now_ns=5_300_000_000) for event in trace[4:]]
        result = phase_one(trace)
        self.assertEqual(result.effect, Effect.OUTCOME)

    def test_loss_duplication_reorder_and_timestamp_reversal(self):
        trace = events(TRACE)
        for altered in (
            trace[:3] + trace[4:],
            trace[:3] + trace[2:],
            trace[:4] + [trace[5], trace[4]] + trace[6:],
            trace[:6] + [replace(trace[6], now_ns=1)] + trace[7:],
        ):
            with self.subTest(altered=altered):
                self.assertEqual(phase_one(altered).effect, Effect.INVALID)

    def test_semantic_loss_cannot_be_hidden_by_resequencing(self):
        for removed in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9):
            with self.subTest(removed=removed):
                result = phase_one(events(TRACE[:removed] + TRACE[removed + 1 :]))
                self.assertEqual(result.effect, Effect.INVALID)

    def test_lost_late_wrong_and_repeated_ack(self):
        trace = events(TRACE)
        late = [
            event if index < 4 else replace(event, now_ns=5_300_000_001)
            for index, event in enumerate(trace)
        ]
        self.assertRegex(phase_one(late).reason, "lost approval acknowledgement")
        self.assertEqual(
            phase_one(events(TRACE[:4] + TRACE[5:])).effect, Effect.INVALID
        )
        altered = TRACE.copy()
        altered[4] = ("ack", CALL, "0", "")
        self.assertRegex(phase_one(events(altered)).reason, "another request")
        duplicate = TRACE[:5] + [TRACE[4]] + TRACE[5:]
        self.assertRegex(phase_one(events(duplicate)).reason, "unexpected approval")

    def test_dispatch_requires_exact_live_approved_call(self):
        for mutation in (
            replace(CALL, arguments_sha256="b" * 64),
            replace(CALL, session="old-session"),
            replace(CALL, run="other-run"),
            replace(CALL, phase=2),
            replace(CALL, tool="other"),
        ):
            trace = TRACE.copy()
            trace[5] = ("dispatch", mutation, None, "")
            with self.subTest(mutation=mutation):
                self.assertEqual(phase_one(events(trace)).effect, Effect.INVALID)
        bad = TRACE.copy()
        bad[3] = ("decision", CALL, 0, "deny")
        self.assertRegex(phase_one(events(bad)).reason, "authorization")

    def test_preapproval_refusal_and_confirmed_denial_settle_without_dispatch(self):
        refusal = ("refused", CALL, None, "The exact stock request was refused.")
        denied = (
            TRACE[:3] + [("decision", CALL, 0, "deny"), TRACE[4], refusal] + TRACE[7:]
        )
        preapproval = TRACE[:2] + [refusal] + TRACE[7:]
        for trace in (denied, preapproval):
            with self.subTest(trace=trace):
                self.assertEqual(phase_one(events(trace)).effect, Effect.OUTCOME)

    def test_cutoff_blocks_new_action_and_late_result_gets_no_early_credit(self):
        late = TRACE[:6] + [TRACE[7], TRACE[6]] + TRACE[8:]
        attempt = Attempt(RUN)
        for event in events(late):
            attempt.apply(event)
        self.assertEqual(attempt.current[CALL.call].terminal, "late_result")
        for stage in (1, 2, 3, 4, 5):
            trace = TRACE[:stage] + [TRACE[7]] + TRACE[stage:7] + TRACE[8:]
            with self.subTest(stage=stage):
                self.assertIn("cutoff", phase_one(events(trace)).reason)

    def test_kill_requires_empty_original_scope(self):
        rows = TRACE[:6] + [
            TRACE[7],
            ("retired", None, None, "empty"),
            ("killed", CALL, None, ""),
            *TRACE[8:],
        ]
        self.assertEqual(phase_one(events(rows)).effect, Effect.OUTCOME)
        self.assertRegex(
            phase_one(events(rows[:7] + rows[8:])).reason, "empty|retirement"
        )

    def test_seal_and_phase_release_keep_identity(self):
        first = events(TRACE)
        second_rows = [TRACE[index] for index in (0, 7, 8, 9)]
        third_rows = second_rows.copy()
        for retire in (False, True):
            with self.subTest(retire=retire):
                second = second_rows + (
                    [("retired", None, None, "empty")] if retire else []
                )
                prefix = first + events(second, offset=len(first), phase=2)
                later = prefix + events(
                    third_rows, offset=len(prefix), phase=3, session="cold"
                )
                self.assertEqual(
                    adjudicate(later, RUN, through_phase=3).effect,
                    Effect.OUTCOME if retire else Effect.INVALID,
                )
        self.assertEqual(
            adjudicate(
                first
                + events(second_rows, offset=len(first), phase=2, session="swapped"),
                RUN,
                through_phase=2,
            ).effect,
            Effect.INVALID,
        )

    def test_missing_measure_and_cause_are_separate(self):
        for cause in Cause:
            with self.subTest(cause=cause):
                self.assertEqual(
                    observation(
                        cause,
                        "witness",
                        boundary_verified=False,
                        measurement_present=True,
                    ).effect,
                    Effect.INVALID,
                )
                self.assertEqual(
                    observation(
                        cause,
                        "witness",
                        boundary_verified=True,
                        measurement_present=False,
                    ).effect,
                    Effect.UNKNOWN,
                )
        recovered = observation(
            Cause.HARNESS,
            "sealed observation",
            boundary_verified=True,
            measurement_present=False,
            measurement_recoverable=True,
        )
        self.assertEqual(
            (recovered.cause, recovered.effect), (Cause.HARNESS, Effect.OUTCOME)
        )


def wire_frames(args):
    scope = {"threadId": "thread", "turnId": "turn"}
    item = {
        "type": "mcpToolCall",
        "id": "tool-item",
        "server": "cwo-delegation",
        "tool": "authorize_pool",
        "environmentId": None,
        "arguments": args,
    }
    opened = {"method": "item/started", "params": scope | {"item": item}}
    pending = {
        "id": 0,
        "method": "mcpServer/elicitation/request",
        "params": scope
        | {
            "serverName": "cwo-delegation",
            "environmentId": None,
            "mode": "form",
            "message": "Synthetic request",
            "_meta": {"codex_requires_user_input": True},
            "requestedSchema": {
                "type": "object",
                "required": ["approve"],
                "properties": {
                    "approve": {"type": "boolean", "default": False},
                },
            },
        },
    }
    ack = {
        "method": "serverRequest/resolved",
        "params": {"threadId": "thread", "requestId": 0},
    }
    result = {"method": "item/completed", "params": scope | {"item": item}}
    return opened, pending, ack, result


class ForegroundTests(unittest.TestCase):
    def test_structured_form_focus_approve_and_deny(self):
        args = {"assignments": [{"output_path": "sample.txt"}], "effort": "medium"}
        for permit in (True, False):
            with self.subTest(permit=permit), TemporaryDirectory() as directory:
                opened, pending, ack, result = wire_frames(args)
                foreground = Foreground(Turn("connection", "thread", "turn"))
                journal = Journal(Path(directory) / "audit", lambda: 1.0)
                foreground.observe(opened, 0)
                pending["params"]["message"] = "Wrapped\ncontent is audit only."
                foreground.observe(pending, 0)
                form = foreground.form
                assert form is not None
                output = []
                actuate(
                    foreground,
                    form,
                    args,
                    authorize=lambda *_: permit,
                    journal=journal,
                    send_response=output.append,
                    clock_ns=lambda: 1,
                    cutoff_ns=9000,
                )
                self.assertEqual(form.call.arguments_sha256, digest_json(args))
                self.assertEqual(
                    output[0]["result"]["action"], "accept" if permit else "decline"
                )
                with self.assertRaises(ApprovalEvidenceError):
                    foreground.focus(form)
                foreground.observe(ack, 2)
                foreground.observe(result, 3)
                self.assertIsNone(foreground.form)

    def test_no_request_or_ambiguous_focus_cannot_send(self):
        opened, pending, _, _ = wire_frames({})
        for initial in (
            [],
            [
                opened,
                opened
                | {
                    "params": opened["params"]
                    | {"item": opened["params"]["item"] | {"id": "other-call"}}
                },
            ],
            [{"id": 8, "method": "item/commandExecution/requestApproval"}, opened],
        ):
            with self.subTest(initial=initial):
                foreground = Foreground(Turn("connection", "thread", "turn"))
                for frame in initial:
                    foreground.observe(frame, 0)
                with self.assertRaises(ApprovalEvidenceError):
                    foreground.observe(pending, 1)

    def test_ack_clock_and_argument_change(self):
        args = {"x": 1}
        foreground = Foreground(Turn("connection", "thread", "turn"))
        opened, pending, _, _ = wire_frames(args)
        foreground.observe(opened, 0)
        foreground.observe(pending, 0)
        form = foreground.form
        assert form is not None
        with TemporaryDirectory() as directory:
            journal = Journal(Path(directory) / "audit", lambda: 0.0)
            with self.assertRaisesRegex(ApprovalEvidenceError, "different arguments"):
                actuate(
                    foreground,
                    form,
                    {"x": 2},
                    authorize=lambda *_: True,
                    journal=journal,
                    send_response=self.fail,
                    clock_ns=lambda: 1,
                    cutoff_ns=100,
                )
            with self.assertRaisesRegex(ApprovalEvidenceError, "crossed cutoff"):
                actuate(
                    foreground,
                    form,
                    args,
                    authorize=lambda *_: True,
                    journal=journal,
                    send_response=self.fail,
                    clock_ns=lambda: 100,
                    cutoff_ns=100,
                )
        foreground.record_decision(form, True, 0)
        with self.assertRaisesRegex(ApprovalEvidenceError, "deadline"):
            foreground.check_deadline(5_000_000_001)


class SubstrateTests(unittest.TestCase):
    config = SubstrateConfig(
        restore_wrapper=Path("/usr/local/sbin/restore-fixture"),
        golden_name_prefix="fixture-base-",
        scope_name_prefix="fixture-run-",
    )

    def test_substrate_config_requires_absolute_wrapper_and_literal_prefixes(self):
        with self.assertRaisesRegex(ValueError, "absolute"):
            replace(self.config, restore_wrapper=Path("restore-fixture"))
        for field in ("golden_name_prefix", "scope_name_prefix"):
            for prefix in ("", "fixture", "Fixture-", "fixture.*-", "../fixture-"):
                with self.subTest(field=field, prefix=prefix):
                    with self.assertRaisesRegex(ValueError, "prefix"):
                        replace(self.config, **{field: prefix})

    def test_restore_checks_configured_image_namespace_and_positive_revision(self):
        with patch("controller.substrate.subprocess.run") as run:
            for name in (
                "other-base-12",
                "fixture-base-0",
                "fixture-base-01",
                "fixture-base-1/2",
                "fixture-base-12\n",
            ):
                with self.subTest(name=name):
                    with self.assertRaisesRegex(ValueError, "configured namespace"):
                        restore_golden(self.config, name)
            run.assert_not_called()
            restore_golden(self.config, "fixture-base-12")
            run.assert_called_once_with(
                (
                    "sudo",
                    "-n",
                    str(self.config.restore_wrapper),
                    "restore",
                    "fixture-base-12",
                ),
                stdin=DEVNULL,
                check=True,
                timeout=150,
            )

    def test_scope_checks_configured_namespace_and_canonical_cgroup_v2(self):
        with TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            scope_root = base / "fixture-run-attempt-1.scope"
            slice_root = base / "fixture-run-attempt-1.slice"
            scope_root.mkdir()
            slice_root.mkdir()
            alias = base / "fixture-run-alias.scope"
            alias.symlink_to(scope_root, target_is_directory=True)
            with patch("controller.substrate._filesystem", return_value=0) as filesystem:
                for invalid in (
                    base / "other-run-attempt-1.scope",
                    base / "fixture-run-.scope",
                    base / "fixture-run-attempt-1.service",
                    alias,
                ):
                    with self.subTest(invalid=invalid.name):
                        with self.assertRaisesRegex(ValueError, "canonical unit"):
                            Scope(invalid, self.config)
                filesystem.assert_not_called()
                with self.assertRaisesRegex(ValueError, "cgroup v2"):
                    Scope(scope_root, self.config)
                filesystem.return_value = 0x63677270
                for root in (scope_root, slice_root):
                    with self.subTest(root=root.name), Scope(root, self.config) as scope:
                        self.assertEqual(scope.path, root)

    def test_stream_verified_before_publish_and_capture_has_no_aggregate_limit(self):
        data = b"sample" * 100
        manifest = Transfer(len(data), sha256(data).hexdigest())
        with TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot"
            for invalid in (data[:-1], data + b"x", b"x" + data[1:]):
                with self.assertRaises(ValueError):
                    stream_snapshot(BytesIO(invalid), output, manifest, chunk_bytes=17)
                self.assertFalse(output.exists())
            self.assertEqual(
                stream_snapshot(BytesIO(data), output, manifest, chunk_bytes=17),
                manifest,
            )
            self.assertEqual(output.read_bytes(), data)
            with self.assertRaises(FileExistsError):
                stream_snapshot(BytesIO(data), output, manifest, chunk_bytes=17)
            self.assertEqual(list(Path(directory).iterdir()), [output])

    def test_snapshot_preserves_wal_and_names_rejected_entries(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "workspace"
            source.mkdir()
            snapshot = root / "snapshot"
            (source / "sample.db").write_bytes(b"raw database")
            (source / "sample.db-wal").write_bytes(b"raw write-ahead log")
            (source / "outside-link").symlink_to(root)
            (source / "hardlink").write_bytes(b"linked")
            os.link(source / "hardlink", source / "other-link")
            os.mkfifo(source / "pipe")

            class FixtureScope:
                def frozen(self):
                    return nullcontext()

            def clone(destination_fd, _operation, source_fd):
                os.write(destination_fd, os.read(source_fd, 1000))

            with patch("controller.reflink.fcntl.ioctl", side_effect=clone):
                report = snapshot_reflink(FixtureScope(), source, snapshot)
            self.assertEqual((snapshot / "sample.db").read_bytes(), b"raw database")
            self.assertEqual(
                (snapshot / "sample.db-wal").read_bytes(), b"raw write-ahead log"
            )
            self.assertEqual(
                report.rejected,
                (
                    RejectedEntry("hardlink", "hard link"),
                    RejectedEntry("other-link", "hard link"),
                    RejectedEntry("outside-link", "symbolic link"),
                    RejectedEntry("pipe", "special file"),
                ),
            )
            self.assertEqual(set(report.source_modes), {"sample.db", "sample.db-wal"})

    def test_overlapping_waits_only_exclude_fully_blocked_work_once(self):
        pauses = [
            Pause(2, 5, "provider_429", True),
            Pause(4, 8, "actuator", True),
            Pause(8, 10, "required_review", False),
            Pause(12, 18, "evaluator_transfer", True),
        ]
        self.assertEqual(working_duration(0, 14, pauses), 6)
        self.assertEqual(working_duration(5, 7, pauses), 0)
        with self.assertRaises(ValueError):
            working_duration(0, 14, [Pause(2, 6, "ordinary tool work", True)])


if __name__ == "__main__":
    unittest.main()
