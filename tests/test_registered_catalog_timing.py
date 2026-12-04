from __future__ import annotations

from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from cwo_core import model_identities
from cwo_core.model_role_overlay import update_role
from cwo_core.supervision import registered_pool_approval
import registered_contained_pool_preparation as preparation
import registered_delegation_foreground as foreground
import registered_worker_selection as selection


_MODEL = "gpt-10-terra"
_EFFORT = "medium"
_CATALOG = {"data": [{"id": _MODEL, "model": _MODEL, "hidden": False,
                     "supportedReasoningEfforts": [{"reasoningEffort": _EFFORT}]}], "nextCursor": None}


class RegisteredCatalogTimingTests(unittest.TestCase):
    def setUp(self) -> None:
        config = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"XDG_CONFIG_HOME": config}))
        self.addCleanup(model_identities.configure_model_catalog, None)

    def test_pool_proposal_uses_operator_catalog_when_the_worker_login_is_missing(self) -> None:
        update_role("terra", {"model": _MODEL})
        proposal = {"epic_id": "epic", "assignments": [{"output_path": "one.py"}, {"output_path": "two.py"}]}
        with (patch("model_catalog_startup.query_cli_model_catalog", return_value=_CATALOG) as query,
              patch.object(selection, "read_worker_login_home") as worker_home):
            self.assertEqual(preparation._proposal(proposal)[1], (_MODEL, _EFFORT, "default"))
        query.assert_called_once_with(codex_home=None)
        worker_home.assert_not_called()

    def test_new_foreground_assignment_does_not_query_the_dedicated_login(self) -> None:
        update_role("terra", {"model": _MODEL})
        proposal = foreground.Proposal("Task", "baseline.json", (), "one.py", "result", None, None, None, None)
        with (patch.object(foreground.everyday, "_baseline", return_value=(None, None, {"bead_id": "example"})),
              patch.object(foreground.manual_delivery, "project_beads", return_value=("database", Mock())),
              patch.object(foreground.everyday, "_open_task"),
              patch.object(foreground.entry, "open_foreground_assignment", side_effect=foreground.entry.StandingApprovalMissing),
              patch("registered_delegation_preparation.prepare", side_effect=ValueError("stop at preparation")),
              patch("model_catalog_startup.query_cli_model_catalog", return_value=_CATALOG) as query,
              patch.object(selection, "read_worker_login_home") as worker_home):
            with self.assertRaisesRegex(ValueError, "stop at preparation"):
                foreground._pending_assignment(Path("/example/project"), proposal)
        query.assert_called_once_with(codex_home=None)
        worker_home.assert_not_called()

    def test_pool_dispatch_checks_the_exact_selection_on_each_signed_login(self) -> None:
        update_role("terra", {"model": _MODEL})
        homes = (Path("/example/worker-one"), Path("/example/worker-two"))
        with patch.object(selection, "query_cli_model_catalog", return_value=_CATALOG) as query:
            verify = selection.pool_worker_catalog_verifier(homes, _MODEL, _EFFORT)
            self.assertIsNotNone(verify)
            query.assert_not_called()
            verify()
        self.assertEqual(query.call_args_list, [call(codex_home=home) for home in homes])

    def test_changed_follow_up_stops_before_the_dedicated_catalog_and_execution_intent(self) -> None:
        scope = {"children": [{"findings_follow_up": {"original_review_sha256": "a" * 64, "attempt": 1}}]}
        store = SimpleNamespace(_guarded_state=Mock(return_value=nullcontext((1, 2))), limits=Mock())
        approved = SimpleNamespace(_scope=scope, _store=store, binding_sha256="b" * 64)
        directory = Mock()
        verify_selection = Mock()
        review = Mock(side_effect=ValueError("The source review changed."))
        with patch.object(registered_pool_approval.host_records, "read_verified_host_audit", return_value=[]):
            with self.assertRaisesRegex(ValueError, "source review changed"):
                registered_pool_approval.record_execution_intent(approved, directory, ["example"], review,
                                                                verify_selection=verify_selection)
        verify_selection.assert_not_called()
        directory.write.assert_not_called()

    def test_follow_up_rechecks_review_under_lock_after_unlocked_catalog_query(self) -> None:
        scope = {"children": [{"findings_follow_up": {"original_review_sha256": "a" * 64, "attempt": 1}}]}
        locked = False
        history = []

        @contextmanager
        def guard(*, create):
            nonlocal locked
            self.assertTrue(create)
            self.assertFalse(locked)
            locked = True
            try:
                yield 1, 2
            finally:
                locked = False

        def review(events):
            self.assertTrue(locked)
            history.append("review")
            if events:
                raise ValueError("The source review changed after verification.")

        def verify_selection():
            self.assertFalse(locked)
            history.append("catalog")

        store = SimpleNamespace(_guarded_state=guard, limits=Mock())
        approved = SimpleNamespace(_scope=scope, _store=store, binding_sha256="b" * 64, require_current=Mock())
        directory = Mock()
        with patch.object(registered_pool_approval.host_records, "read_verified_host_audit", side_effect=[[], [{}]]):
            with self.assertRaisesRegex(ValueError, "source review changed after verification"):
                registered_pool_approval.record_execution_intent(approved, directory, ["example"], review,
                                                                verify_selection=verify_selection)
        self.assertEqual(history, ["review", "catalog", "review"])
        directory.write.assert_not_called()
