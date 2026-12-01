"""Exercise explicit source ranges on the ordinary contained patch route."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.native_pool_qualification_patch import (
    apply_pool_patch, parse_patch_source_range, read_pool_patch_source, require_patch_preimage,
)
from cwo_core.outbound_screen import OutboundRefused
from cwo_core.supervision.registered_pool_approval import APPROVAL_MAX_BYTES
from cwo_core.worker_patch import (
    MAX_WORKER_PATCH_BYTES, MAX_WORKER_PATCH_SOURCE_BYTES, UNIFIED_DIFF_OUTPUT, WorkerPatchError,
    build_host_worker_diff,
)
from registered_contained_pool_preparation import _assignment_output, _bind_output
from registered_delegation_foreground import _patch_approval_rows
from tests.ordinary_pool_test_helpers import _pool_test_directory
from tests.test_ordinary_pool_hosted_e2e import _HostedPoolFixture, _LAUNCHER


_FILE = "module.py"
_HEADERS = f"--- a/{_FILE}\n+++ b/{_FILE}\n"
_PREFIX = b"# ordinary preface\n" * 500
_SUFFIX = b"# undisclosed suffix\n"


class _RangedPoolFixture(_HostedPoolFixture):
    def _assignments(self, size, model):
        path, before, excerpt_replacement, diff = self.patches[1]
        self.patches[1] = path, _PREFIX + before + _SUFFIX, excerpt_replacement, diff
        args, items = super()._assignments(size, model)
        args["assignments"][0]["source_range"] = {"start_line": 501, "end_line": 501}
        return args, items


class _MaximumExcerptPoolFixture(_HostedPoolFixture):
    def _assignments(self, size, model):
        for slot, (path, _, after, diff) in self.patches.items():
            self.patches[slot] = path, b"undisclosed lead-in\n" + b"\n" * MAX_WORKER_PATCH_SOURCE_BYTES, after, diff
        args, items = super()._assignments(size, model)
        for row in args["assignments"]:
            row["source_range"] = {"start_line": 2, "end_line": MAX_WORKER_PATCH_SOURCE_BYTES + 1}
        return args, items


class PoolPatchSourceRangeTests(unittest.TestCase):
    def setUp(self):
        self.worktree = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.worktree / _FILE

    def prepare(self, source, start=501, end=501):
        self.file.write_bytes(source)
        return _bind_output(self.worktree, {
            "write_path": _FILE,
            "output_mode": UNIFIED_DIFF_OUTPUT,
            "source_range": {"start_line": start, "end_line": end},
            "task": "Update the item count.",
        }, "DONE")

    def test_first_edit_grows_source_and_follow_up_only_discloses_selected_line(self):
        before = b"count = 0\n"
        initial_replacement = _PREFIX + b"count = 1\r\n" + _SUFFIX
        growth_diff = build_host_worker_diff(_FILE, before, initial_replacement.decode())
        source = apply_pool_patch(growth_diff, _FILE, before, host_generated=True, source_range=None)
        self.assertGreater(len(source), MAX_WORKER_PATCH_SOURCE_BYTES)

        prepared = self.prepare(source)
        self.assertEqual(prepared["patch_preimage_sha256"], sha256(source).hexdigest())
        self.assertIn("1 | count = 1\r\n", prepared["prompt"])
        self.assertNotIn("ordinary preface", prepared["prompt"])
        self.assertNotIn("undisclosed suffix", prepared["prompt"])
        change = _HEADERS + "@@ -1 +1 @@\n-count = 1\r\n+count = 2\r\n"
        result = apply_pool_patch(change, _FILE, source, host_generated=False, source_range=(501, 501))
        self.assertEqual(result, _PREFIX + b"count = 2\r\n" + _SUFFIX)

    def test_same_length_drift_outside_excerpt_refuses_dispatch(self):
        source = _PREFIX + b"count = 1\n" + _SUFFIX
        row = self.prepare(source)
        row["source_range"] = parse_patch_source_range(row["source_range"])
        child = SimpleNamespace(worktree=self.worktree, completion_marker="DONE", **row)
        require_patch_preimage(child)

        changed = source.replace(b"undisclosed", b"overwritten")
        self.assertEqual(len(source), len(changed))
        self.file.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "patch preimage changed"):
            require_patch_preimage(child)

    def test_source_caps_count_raw_utf8_bytes(self):
        exact = b"\n" + ("é" * (MAX_WORKER_PATCH_SOURCE_BYTES // 2)).encode()
        self.file.write_bytes(exact)
        excerpt, full_digest = read_pool_patch_source(self.worktree, _FILE, (2, 2))
        self.assertEqual(len(excerpt), MAX_WORKER_PATCH_SOURCE_BYTES)
        self.assertEqual(full_digest, sha256(exact).hexdigest())
        self.file.write_bytes(exact + b"x")
        with self.assertRaisesRegex(ValueError, "8,192-byte disclosure limit"):
            read_pool_patch_source(self.worktree, _FILE, (2, 2))

        full = b"x" * (MAX_WORKER_PATCH_BYTES - 1) + b"\n"
        self.file.write_bytes(b"\n" + full[:-1])
        self.assertEqual(read_pool_patch_source(self.worktree, _FILE, (1, 1))[0], b"\n")
        self.file.write_bytes(b"\n" + full)
        with self.assertRaisesRegex(ValueError, "65,536-byte read limit"):
            read_pool_patch_source(self.worktree, _FILE, (1, 1))

    def test_reconstructed_result_respects_full_file_cap(self):
        source = b"x\n" + b"y" * (MAX_WORKER_PATCH_BYTES - 3)
        change = _HEADERS + "@@ -1 +1 @@\n-x\n+xx\n"
        exact = apply_pool_patch(change, _FILE, source, host_generated=False, source_range=(1, 1))
        self.assertEqual(len(exact), MAX_WORKER_PATCH_BYTES)
        with self.assertRaisesRegex(WorkerPatchError, "patched file exceeds"):
            apply_pool_patch(change.replace("+xx", "+xxx"), _FILE, source,
                             host_generated=False, source_range=(1, 1))

    def test_selected_lines_pass_the_existing_outbound_screen(self):
        private = b"Authorization: Bearer example-secret-value\n"
        source = private + b"count = 1\n"
        with patch("cwo_core.native_pool_qualification_patch.read_pool_patch_file", return_value=source):
            self.assertNotIn(private.decode(), self.prepare(b"fixture file\n", 2, 2)["prompt"])
            with self.assertRaisesRegex(OutboundRefused, "registered pool patch source"):
                self.prepare(b"fixture file\n", 1, 1)

    def test_scope_refuses_neighbor_hunks_wrong_paths_and_joining_untouched_lines(self):
        valid_change = _HEADERS + "@@ -1 +1 @@\n-count = 1\n+count = 2\n"
        invalid = (
            (valid_change.replace(_FILE, "other.py"), "headers must match"),
            (_HEADERS + "@@ -2 +2 @@\n-# undisclosed suffix\n+# changed suffix\n", "ranges overlap or exceed"),
            (valid_change + "\\ No newline at end of file\n", "unterminated excerpt"),
        )
        source = _PREFIX + b"count = 1\n" + _SUFFIX
        for diff, reason in invalid:
            with self.subTest(reason=reason), self.assertRaisesRegex(WorkerPatchError, reason):
                apply_pool_patch(diff, _FILE, source, host_generated=False, source_range=(501, 501))

    def test_insertions_at_both_boundaries_remain_inside_the_signed_scope(self):
        source = _PREFIX + b"count = 1\n" + _SUFFIX
        change = _HEADERS + "@@ -0,0 +1 @@\n+before = 0\n@@ -1,0 +3 @@\n+after = 2\n"
        result = apply_pool_patch(change, _FILE, source, host_generated=False, source_range=(501, 501))
        self.assertEqual(result, _PREFIX + b"before = 0\ncount = 1\nafter = 2\n" + _SUFFIX)

    def test_range_refuses_invalid_bounds_and_incompatible_assignments(self):
        proposal = {"output_path": _FILE, "output_mode": UNIFIED_DIFF_OUTPUT,
                    "source_range": {"start_line": 1, "end_line": 1}}
        invalid = ({"source_range": {"start_line": True, "end_line": 2}},
                   {"source_range": {"start_line": 2, "end_line": 1}},
                   {"output_mode": "whole-file"}, {"output_mode": "findings-report"}, {"new_output": True})
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "patch source"):
                _assignment_output({**proposal, **changes}, "Update the item count.", self.worktree)
        with self.assertRaisesRegex(ValueError, "range exceeds the file line count"):
            self.prepare(b"one line\n", 2, 2)


@unittest.skipUnless(_LAUNCHER.is_file(), "Bubblewrap is required for the registered hosted pool witness")
class HostedPoolPatchSourceRangeTests(unittest.TestCase):
    def test_three_maximum_excerpts_fit_the_original_approval_envelope(self):
        with _pool_test_directory() as scratch, ExitStack() as stack:
            fixture = _MaximumExcerptPoolFixture(scratch, 3, stack, patch_slots=(1, 2, 3))
            self.assertLessEqual(fixture.approval.stat().st_size, APPROVAL_MAX_BYTES)
            for child in fixture.scope["children"]:
                self.assertIn(f"{MAX_WORKER_PATCH_SOURCE_BYTES} excerpt UTF-8 bytes", child["prompt"])
                self.assertNotIn("undisclosed lead-in", child["prompt"])
            status, raw, errors = fixture.submit("--validate-only")
            self.assertEqual((status, errors), (0, ""), (raw, errors))
            self.assertEqual(json.loads(raw), {"structurally_valid": True, "authority_validated": True,
                                              "model_calls": 0, "dispatch_authorized": False})

    def test_ranges_settle_in_single_worker_and_concurrent_cohorts(self):
        for size in (1, 2):
            with self.subTest(size=size), _pool_test_directory() as scratch, ExitStack() as stack:
                fixture = _RangedPoolFixture(scratch, size, stack, patch_slots=(1,), sparse_admission=True)
                child = fixture.scope["children"][0]
                approval, digest = _patch_approval_rows(child, child["patch_preimage_sha256"])
                self.assertIn('Edit lines 501 through 501 of "src/result.txt"', approval)
                self.assertIn("Signed full file preimage SHA-256", digest)
                status, raw, errors = fixture.submit()
                self.assertEqual((status, errors), (0, ""), (raw, errors))
                report = json.loads(raw)
                self.assertTrue(report["accepted"])
                worker = report["validation"]["worker_observations"][child["worker_id"]]
                receipt, = [row["observation"] for row in worker["host"]["observations"]
                            if row["stage"] == "writer-output"]
                path, before, replacement, _ = fixture.patches[1]
                expected = _PREFIX + replacement + _SUFFIX
                self.assertEqual((Path(child["worktree"]) / path).read_bytes(), expected)
                self.assertEqual((fixture.project / path).read_bytes(), before)
                self.assertEqual(receipt["content_sha256"], sha256(expected).hexdigest())
                self.assertEqual(receipt["patch_preimage_sha256"], sha256(before).hexdigest())
                self.assertTrue(worker["host"]["cleanup_confirmed"])
