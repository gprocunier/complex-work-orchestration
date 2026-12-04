"""Model selection provenance on registered worker and manual review records."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import dispatch_work
from cwo_core.errors import CWOPolicyError
from cwo_core.host_acceptance import HostAcceptancePipeline, HostAdjudicationDecision, host_evaluation_inputs, require_acceptance
from cwo_core.host_records import HostRecordStore, using_test_store
from cwo_core.host_return_intake import record_received_return
from cwo_core.peer_review import pending_evaluation_sha256
from cwo_core.peer_review_identity import registered_review_model, validate_separation
from cwo_core.policy import CLAUDE_CRITIC_EXECUTOR, bundled_claude_critic, configured_claude_critic, load_bundled_model_roles
from cwo_core.returns import make_acceptance_decision
from cwo_core.supervision.model_selection import capture_worker_selection
from cwo_core.supervision.registered_n1 import RegisteredN1Factory


class ModelSelectionAuditTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.root)}))
        self.enterContext(patch("cwo_core.model_role_overlay._startup_model_roles", None))
        self.enterContext(patch("cwo_core.model_identities._startup_catalog", None))

    def _write_overlay(self, entries):
        directory = self.root / "cwo"
        directory.mkdir(mode=0o700)
        path = directory / "model-roles.yaml"
        data = json.dumps(entries).encode()
        path.write_bytes(data)
        path.chmod(0o600)
        return hashlib.sha256(data).hexdigest()

    def test_worker_selection_records_effective_source_and_verification(self):
        default = capture_worker_selection("gpt-6.1-terra", "medium")
        self.assertEqual(default, {"role": "terra", "model": "gpt-6.1-terra", "effort": "medium",
                                   "source": "default", "verification_status": "unchecked"})
        model = "gpt-6.9-terra"
        digest = self._write_overlay({"terra": {"model": model, "effort": "medium"}})
        catalog = {model: {"id": model, "model": model, "hidden": False,
                           "supportedReasoningEfforts": [{"reasoningEffort": "medium"}]}}
        with patch("cwo_core.model_identities._startup_catalog", catalog):
            self.assertEqual(capture_worker_selection(model, "medium"), {
                "role": "terra", "model": model, "effort": "medium", "source": "overlay",
                "verification_status": "listed", "overlay_sha256": digest,
            })
            with self.assertRaisesRegex(ValueError, "no longer match"):
                capture_worker_selection(default["model"], "medium")

    def _record_claude(self, dispatch_id):
        transport = configured_claude_critic()
        route = {"recommended_executor": CLAUDE_CRITIC_EXECUTOR, "selected_executor": {
            "dispatch_mode": "manual_ui", "provider_key": "anthropic_manual", "transport": transport,
        }}
        dispatch_work.record_route_preparation(argparse.Namespace(audit=True, bead="review"), route,
                                               "review source", dispatch_id, "manual review prompt", None,
                                               manual_phase=True)

    def test_claude_preparation_retains_model_selection_with_unobserved_identity(self):
        store = HostRecordStore.for_tests(self.root / "host")
        bundled = bundled_claude_critic()
        with using_test_store(store):
            self._record_claude("review-default")
            digest = self._write_overlay({"claude": {"model": "claude-opus-9-9", "effort": "medium"}})
            self._record_claude("review-overlay")
        default, overridden = [store.require_dispatch(f"review-{suffix}") for suffix in ("default", "overlay")]
        self.assertEqual(default["evaluation_metadata"]["model_selection"], {
            "role": "claude", "model": bundled["model"], "effort": bundled["effort"],
            "source": "default", "verification_status": "manual-unverified",
        })
        self.assertEqual(overridden["evaluation_metadata"]["model_selection"], {
            "role": "claude", "model": "claude-opus-9-9", "effort": "medium",
            "source": "overlay", "verification_status": "manual-unverified", "overlay_sha256": digest,
        })
        self.assertIsNone(overridden["model_id"])
        self.assertIsNone(overridden["session_id"])
        self.assertIsNone(registered_review_model("anthropic", bundled["model"]))
        self.assertEqual(registered_review_model("anthropic", bundled["model"], historical=True)["model_family"], "claude")
        packet = {"executor": CLAUDE_CRITIC_EXECUTOR, "executor_transport": configured_claude_critic()}
        self.assertEqual(dispatch_work.packet_model_metadata(packet), {
            "model_selection": overridden["evaluation_metadata"]["model_selection"],
        })
        with self.assertRaisesRegex(SystemExit, "prepared Claude model or effort has changed"):
            dispatch_work.claude_dispatch_model_metadata(CLAUDE_CRITIC_EXECUTOR, bundled)

    def test_bundled_codex_reviewer_remains_available_for_historical_records(self):
        bundled = load_bundled_model_roles()["roles"]["sol"]
        model = "gpt-6.9-sol"
        self._write_overlay({"sol": {"model": model}})
        catalog = {model: {"id": model, "model": model, "hidden": False}}
        with patch("cwo_core.model_identities._startup_catalog", catalog):
            self.assertIsNone(registered_review_model("openai", bundled["current"]))
            self.assertEqual(registered_review_model("openai", bundled["current"], historical=True), {
                "model_family": "gpt", "reviewer_rank": bundled["reviewer_rank"],
            })

    def test_invalid_live_overlay_does_not_block_bundled_historical_models(self):
        self._write_overlay({"invalid-role": {"model": "unknown"}})
        bundled = load_bundled_model_roles()["roles"]
        self.assertEqual(registered_review_model("openai", bundled["sol"]["current"], historical=True)["model_family"], "gpt")
        self.assertEqual(registered_review_model("anthropic", bundled_claude_critic()["model"], historical=True)["model_family"], "claude")

    def test_historical_claude_overlay_requires_an_observed_dispatch_bound_to_original_selection(self):
        model, effort = "claude-sonnet-9-9", "medium"
        self._write_overlay({"claude": {"model": model, "effort": effort}})
        store = HostRecordStore.for_tests(self.root / "host")
        with using_test_store(store):
            self._record_claude("review-overlay")
        prepared = store.require_dispatch("review-overlay")
        claude = {"dispatch_id": "review-overlay", "provider": "anthropic", "model_family": "claude",
                  "model_id": model, "reasoning_effort": effort}
        astra = load_bundled_model_roles()["roles"]["astra"]["current"]
        reviewer = {"dispatch_id": "independent-review", "provider": "openai", "model_family": "gpt",
                    "model_id": astra, "reasoning_effort": "high"}
        separation = {"level": "cross-family", "executor_identity": claude,
                      "executor_session_id": "claude-session", "reviewer_session_id": "astra-session",
                      "executor_dispatch_sha256": prepared["_record_sha256"], "reviewer_dispatch_sha256": "a" * 64}
        with self.assertRaisesRegex(CWOPolicyError, "model family is not registered"):
            validate_separation(reviewer, separation, read_dispatch=store.get)
        actual = {key: value for key, value in claude.items() if key != "dispatch_id"}
        unbound_id = store.write_dispatch(dispatch_id="review-unbound", dispatch_role="executor", provider="anthropic",
            model_family=None, model_id=None, reasoning_effort=None, session_id=None, request_sha256="e" * 64,
            executor=CLAUDE_CRITIC_EXECUTOR, provider_key="anthropic_manual", evaluation_metadata={"dispatch_mode": "manual_ui"})
        unbound_observation = store.write_observed_dispatch("review-unbound", prepared_record_sha256=unbound_id,
            observation_sha256="f" * 64, session_id="claude-session", **actual,
            evaluation_metadata={"model_selection": prepared["evaluation_metadata"]["model_selection"]})
        with self.assertRaisesRegex(CWOPolicyError, "model family is not registered"):
            validate_separation(reviewer, {**separation, "executor_identity": {**claude, "dispatch_id": "review-unbound"},
                "executor_dispatch_sha256": unbound_observation}, read_dispatch=store.get)
        observed_digest = store.write_observed_dispatch("review-overlay", prepared_record_sha256=prepared["_record_sha256"],
            observation_sha256="b" * 64, session_id="claude-session", **actual)
        (self.root / "cwo" / "model-roles.yaml").unlink()
        separation["executor_dispatch_sha256"] = observed_digest
        self.assertEqual(validate_separation(reviewer, separation, read_dispatch=store.get), separation)
        record = {"record_type": "cwo-peer-review", "version": 2, "decision": "passed", "reviewer_identity": reviewer,
                  "return_sha256": "c" * 64, "evaluation_sha256": "d" * 64}
        event = store.record_audit_event({"event_type": "return_evaluated", "peer_review_status": "passed",
            "peer_review_reviewer": reviewer, "peer_review_record": record, "peer_review_separation": separation})
        self.assertEqual(event["peer_review_separation"], separation)
        tail = store.record_audit_event({"event_type": "return_evaluated"})
        self.assertEqual(store.audit_events()[-2:], [event, tail])

    def test_n1_refuses_unusable_selection_before_opening_an_attempt(self):
        factory = object.__new__(RegisteredN1Factory)
        factory._claim_run = Mock(return_value=True)
        factory.guard = Mock()
        factory._production_live = True
        factory.spec = {"model": "gpt-6.1-terra", "effort": "medium"}
        factory.server = factory.adapter = None
        factory._retire_managed_login = Mock()
        with patch("cwo_core.supervision.registered_n1.capture_worker_selection", side_effect=ValueError("selection changed")), \
                patch("cwo_core.supervision.registered_n1.admission.invoke_offline") as invoke:
            with self.assertRaisesRegex(ValueError, "selection changed"):
                factory.run()
            invoke.assert_not_called()

    def test_n1_confirmation_requires_trusted_terminal_and_exact_identity(self):
        factory = object.__new__(RegisteredN1Factory)
        factory._model_selection = capture_worker_selection("gpt-6.1-terra", "medium")
        factory.dispatch_id = "dispatch"
        factory.dispatch_record_sha256 = "a" * 64
        factory.record = Mock()
        for status, exact in (("completed", False), ("failed", True), ("interrupted", True)):
            factory._record_model_completion({"turn_status": status, "model_exact": exact}, b"return")
        factory.record.assert_not_called()
        factory._record_model_completion({"turn_status": "completed", "model_exact": True}, b"return")
        factory.record.assert_called_once_with("model-selection-confirmed", {
            "dispatch_id": "dispatch", "dispatch_record_sha256": "a" * 64,
            "return_sha256": hashlib.sha256(b"return").hexdigest(),
            "model_selection": {**factory._model_selection, "verification_status": "confirmed"},
        })
        self.assertEqual(factory._model_selection["verification_status"], "unchecked")

    def _record_ranked_worker_completion(self, store, model, raw):
        factory = object.__new__(RegisteredN1Factory)
        factory._model_selection = capture_worker_selection(model, "medium", escalation_reason="Independent controlled fixture")
        factory.host_records = store
        factory.spec = {"provider": "openai"}
        factory.dispatch_id = "n1-overlay"
        factory.dispatch_record_sha256 = store.write_dispatch(dispatch_id=factory.dispatch_id, dispatch_role="executor",
            provider="openai", model_family="gpt", model_id=model, reasoning_effort="medium", session_id="n1-session",
            bead_id="review", executor="internal_worker_sol", provider_key="internal_codex", request_sha256="1" * 64,
            evaluation_metadata={"dispatch_mode": "registered-native-n1", "peer_review_required": True,
                                 "model_selection": factory._model_selection})
        summary = {"turn_status": "completed", "model_exact": True, "reroute_count": 0, "thread_id": "n1-session",
                   "turn_id": "n1-turn", "session_boundary": {"attested_models": [model],
                       "attested_efforts": ["medium"], "boundary_sha256": "2" * 64}}
        factory._observe_worker_completion(summary, raw)
        observed = factory.dispatch_record_sha256
        factory._observe_worker_completion(summary, raw)
        self.assertEqual(observed, factory.dispatch_record_sha256)
        record_received_return(store, factory.dispatch_id, raw)
        return store.require_dispatch(factory.dispatch_id)

    def _record_independent_review(self, store, text, dispatch):
        inputs = host_evaluation_inputs(dispatch, dispatch["bead_id"], dispatch["dispatch_id"])
        pending = make_acceptance_decision(text, peer_review_status="pending", **inputs)
        target = {"dispatch_id": dispatch["dispatch_id"], "return_sha256": hashlib.sha256(text.encode()).hexdigest(),
                  "evaluation_sha256": pending_evaluation_sha256(pending)}
        astra = load_bundled_model_roles()["roles"]["astra"]["current"]
        reviewer = {"dispatch_id": "astra-review", "provider": "openai", "model_family": "gpt",
                    "model_id": astra, "reasoning_effort": "high"}
        store.write_dispatch(**reviewer, dispatch_role="peer-review", session_id="astra-session", request_sha256="3" * 64,
                             review_target=target)
        record = {"record_type": "cwo-peer-review", "version": 2, "decision": "passed", "reviewer_identity": reviewer,
                  "return_sha256": target["return_sha256"], "evaluation_sha256": target["evaluation_sha256"]}
        record_received_return(store, reviewer["dispatch_id"], json.dumps(record).encode())
        return record

    def test_ranked_registered_worker_review_replays_after_overlay_reset(self):
        model = "gpt-6.9-sol"
        self._write_overlay({"sol": {"model": model}})
        catalog = {model: {"id": model, "model": model, "hidden": False,
                           "supportedReasoningEfforts": [{"reasoningEffort": effort} for effort in ("medium", "high")]}}
        text = (Path(__file__).resolve().parents[1] / "examples/sample-contractor-return.md").read_text(encoding="utf-8")
        text = text.replace("not required for this sample return", "independent review required before use")
        store = HostRecordStore.for_tests(self.root / "host")
        database = self.root / "database"
        database.mkdir(mode=0o700)
        database_identity = store.setup_database_identity(database)
        pipeline = HostAcceptancePipeline(lambda _: HostAdjudicationDecision("accepted", "Fixture accepted", "control"), store=store)
        with using_test_store(store), patch("cwo_core.model_identities._startup_catalog", catalog):
            dispatch = self._record_ranked_worker_completion(store, model, text.encode())
            review = self._record_independent_review(store, text, dispatch)
            acceptance_id = pipeline.accept(text, bead_id="review", dispatch_id=dispatch["dispatch_id"],
                                           database_identity=database_identity, peer_review_record=review)
            (self.root / "cwo" / "model-roles.yaml").unlink()
            accepted = store.get(acceptance_id)
            with self.assertRaisesRegex(CWOPolicyError, "model family is not registered"):
                pipeline.accept(text, bead_id="review", dispatch_id=dispatch["dispatch_id"],
                                database_identity=database_identity, peer_review_record=review)
            self.assertEqual(require_acceptance(store, acceptance_record=acceptance_id, bead_id="review",
                database_identity=database_identity, return_sha256=accepted["return_sha256"],
                evaluation_sha256=accepted["evaluation_sha256"]), accepted)
