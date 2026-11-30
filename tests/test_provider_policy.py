from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.routing import classify_work  # noqa: E402
from cwo_core.policy import (  # noqa: E402
    executor_config,
    executor_key_allowed,
    load_policy,
    resolve_executor_key,
    validate_peer_review_controls,
)
from cwo_core.returns import executor_default_synthesis_use, return_provenance  # noqa: E402


class ProviderPolicyTests(unittest.TestCase):
    def test_frontier_provider_conflict_forces_peer_review(self) -> None:
        route = classify_work(
            "Review a Claude Mythos eval harness for a frontier model provider competitor.",
            external_ok=True,
            share_boundary="redacted-packet",
            requested_roles=["general-reasoning"],
        )
        self.assertTrue(route["provider_conflict_detected"])
        self.assertIn("frontier-ai-development", route["provider_conflict_domains"])
        self.assertTrue(route["peer_review_required"])
        self.assertGreaterEqual(route["peer_review_count"], 1)
        self.assertIn("provider_key", route["selected_executor"])

    def test_provider_policy_intervention_terms_force_peer_review(self) -> None:
        route = classify_work(
            "Review a model policy hidden filter that may use prompt modification or a safety layer.",
            external_ok=True,
            share_boundary="redacted-packet",
            requested_roles=["general-reasoning"],
        )

        self.assertTrue(route["provider_conflict_detected"])
        self.assertIn("provider-policy-intervention", route["provider_conflict_domains"])
        self.assertTrue(route["peer_review_required"])
        self.assertGreaterEqual(route["peer_review_count"], 1)

    def test_external_frontier_providers_carry_policy_intervention_risk_domain(self) -> None:
        providers = load_policy("provider-registry")["providers"]
        for provider_key in ["openai_manual", "anthropic_manual", "google_gemini_manual"]:
            with self.subTest(provider_key=provider_key):
                self.assertIn(
                    "provider-policy-intervention",
                    providers[provider_key]["conflict_risk_domains"],
                )

    def test_peer_review_controls_enforce_count_and_provider_diversity(self) -> None:
        result = validate_peer_review_controls(
            primary_provider_family="openai",
            peer_reviews=[{"status": "passed", "provider_family": "openai"}],
            minimum_peer_reviews=1,
            provider_diversity_required=True,
        )
        self.assertFalse(result["valid"])
        self.assertIn("provider diversity not satisfied", result["errors"])

        result = validate_peer_review_controls(
            primary_provider_family="openai",
            peer_reviews=[{"status": "passed", "provider_family": "anthropic"}],
            minimum_peer_reviews=1,
            provider_diversity_required=True,
        )
        self.assertTrue(result["valid"])

    def test_peer_review_controls_require_minimum_passed_reviews(self) -> None:
        result = validate_peer_review_controls(
            primary_provider_family="openai",
            peer_reviews=[{"status": "pending", "provider_family": "anthropic"}],
            minimum_peer_reviews=1,
            provider_diversity_required=False,
        )
        self.assertFalse(result["valid"])
        self.assertIn("minimum peer reviews not satisfied: required=1 passed=0", result["errors"])

    def test_local_secure_reviewer_is_repo_read_only_and_not_codex_pickup(self) -> None:
        executor = load_policy("executor-registry")["executors"]["local_secure_review_worker"]
        self.assertEqual(executor["dispatch_mode"], "local_secure_review")
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertFalse(executor["supports_shell"])
        self.assertFalse(executor["supports_web"])
        self.assertEqual(executor["provider_key"], "local_inference")

    def test_local_secure_reviewer_can_handle_high_risk_local_security_review(self) -> None:
        route = classify_work(
            "Security review local repo auth handling without outside sharing.",
            local_ok=True,
            prefer_local=True,
            share_boundary="no-outside-sharing",
            requested_roles=["security"],
        )
        self.assertEqual(route["route"], "local-worker")
        self.assertEqual(route["recommended_executor"], "local_secure_review_worker")
        self.assertEqual(route["selected_executor"]["dispatch_mode"], "local_secure_review")

    def test_gemini_manual_executor_is_registered_as_external_contractor(self) -> None:
        providers = load_policy("provider-registry")["providers"]
        executors = load_policy("executor-registry")["executors"]
        controls = load_policy("contracting-controls")

        provider = providers["google_gemini_manual"]
        executor = executors["gemini_manual_reviewer"]
        self.assertTrue(provider["external"])
        self.assertEqual(provider["family"], "google")
        self.assertEqual(executor["provider_key"], "google_gemini_manual")
        self.assertTrue(executor["external"])
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertIn("gemini_manual_reviewer", controls["allowed_external_executors"])

    def test_gemini_agy_architecture_critic_is_registered_as_external_contractor(self) -> None:
        providers = load_policy("provider-registry")["providers"]
        executors = load_policy("executor-registry")["executors"]
        controls = load_policy("contracting-controls")

        provider = providers["google_gemini_manual"]
        executor = executors["gemini_architecture_critic"]
        self.assertTrue(provider["external"])
        self.assertEqual(executor["provider_key"], "google_gemini_manual")
        self.assertTrue(executor["external"])
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "architect-design-second-opinion")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertIn("architecture-review", executor["allowed_task_classes"])
        self.assertEqual(executor["transport"]["previous"], "gemini-4-hydrogen-high")
        self.assertEqual(executor["transport"]["gemini_critic_variants"], {
            "high-risk": {"model": "gemini-4-neon-xhigh", "effort": "xhigh"},
        })
        self.assertNotIn("default_command", executor["transport"])
        self.assertIn("gemini_architecture_critic", controls["allowed_external_executors"])

    def test_claude_opus_architecture_critic_is_registered_as_external_contractor(self) -> None:
        providers = load_policy("provider-registry")["providers"]
        executors = load_policy("executor-registry")["executors"]
        controls = load_policy("contracting-controls")

        provider = providers["anthropic_manual"]
        executor = executor_config("claude_architecture_critic")
        self.assertTrue(provider["external"])
        self.assertEqual(provider["family"], "anthropic")
        self.assertEqual(executor["provider_key"], "anthropic_manual")
        self.assertTrue(executor["external"])
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "architect-design-second-opinion")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertIn("architecture-review", executor["allowed_task_classes"])
        self.assertEqual(executor["transport"]["model"], "claude-opus-5-5")
        self.assertEqual(executor["transport"]["effort"], "high")
        self.assertEqual(executor["transport"]["default_command"], "claude --model claude-opus-5-5 --effort high -p")
        self.assertNotIn("default_command", executors["claude_architecture_critic"]["transport"])
        self.assertIn("claude_architecture_critic", controls["allowed_external_executors"])

    def test_scripts_contain_no_claude_or_gemini_model_literals(self) -> None:
        model_id = re.compile(r"\b(?:claude-(?:[0-9]|(?:opus|sonnet|haiku)-[0-9])|gemini-[0-9])", re.IGNORECASE)
        matches = [
            str(path.relative_to(ROOT))
            for path in (ROOT / "scripts").rglob("*")
            if path.suffix in {".py", ".sh", ".bash"} and model_id.search(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(matches, [])

    def test_chatgpt_pro_browser_reviewer_is_registered_as_external_contractor(self) -> None:
        providers = load_policy("provider-registry")["providers"]
        executors = load_policy("executor-registry")["executors"]
        controls = load_policy("contracting-controls")

        provider = providers["openai_manual"]
        executor = executors["chatgpt_pro_browser_master_reviewer"]
        self.assertTrue(provider["external"])
        self.assertEqual(provider["family"], "openai")
        self.assertEqual(executor["provider_key"], "openai_manual")
        self.assertTrue(executor["external"])
        self.assertEqual(executor["dispatch_mode"], "browser_automation")
        self.assertFalse(executor["manual_dispatch_required"])
        self.assertTrue(executor["explicit_opt_in_required"])
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "master-plan-review")
        self.assertFalse(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertIn("master-plan-review", executor["allowed_task_classes"])
        self.assertIn("chatgpt_pro_browser_master_reviewer", controls["allowed_external_executors"])

    def test_chatgpt_browser_review_is_eligible_unattended_with_opt_in(self) -> None:
        text = "Use ChatGPT Pro as a master plan reviewer for the final execution plan."
        for allowed in (False, True):
            with self.subTest(allowed=allowed):
                route = classify_work(text, external_ok=allowed, share_boundary="redacted-packet", unattended=True)
                self.assertIs(route["blocking_review_active"], allowed)
                if allowed:
                    self.assertEqual(route["recommended_executor"], "chatgpt_pro_browser_master_reviewer")
                    self.assertTrue(route["peer_review_required"])

    def test_executor_aliases_resolve_historical_keys_to_role_keys(self) -> None:
        registry = load_policy("executor-registry")

        self.assertEqual(
            resolve_executor_key("chatgpt_pro_5_5_extended_reasoning_browser", registry),
            "chatgpt_pro_browser_master_reviewer",
        )
        executor = executor_config("chatgpt_pro_5_5_extended_reasoning_browser", registry)
        self.assertEqual(executor["canonical_key"], "chatgpt_pro_browser_master_reviewer")
        self.assertEqual(executor["requested_key"], "chatgpt_pro_5_5_extended_reasoning_browser")
        self.assertEqual(executor["dispatch_mode"], "browser_automation")

        self.assertEqual(
            resolve_executor_key("codex_5_6_sol_architect", registry),
            "frontier_architect",
        )
        self.assertEqual(
            resolve_executor_key("codex_5_6_sol_architecture_critic", registry),
            "codex_architecture_critic",
        )
        self.assertEqual(
            resolve_executor_key("codex_5_5_xhigh_architecture_critic", registry),
            "codex_architecture_critic",
        )
        self.assertEqual(
            resolve_executor_key("codex_5_3_spark_workerbee", registry),
            "internal_worker",
        )
        architect = executor_config("codex_5_6_sol_architect", registry)
        self.assertEqual(architect["canonical_key"], "frontier_architect")
        self.assertEqual(architect["model_label"], "codex-5.6-sol")
        worker = executor_config("codex_5_3_spark_workerbee", registry)
        self.assertEqual(worker["canonical_key"], "internal_worker")
        self.assertEqual(worker["model_label"], "gpt-5.3-codex-spark")
        self.assertEqual(worker["model_role"], "operative-worker")

    def test_executor_alias_matching_accepts_alias_or_canonical_key(self) -> None:
        registry = load_policy("executor-registry")

        self.assertTrue(
            executor_key_allowed(
                "chatgpt_pro_5_5_extended_reasoning_browser",
                ["chatgpt_pro_browser_master_reviewer"],
                registry,
            )
        )
        self.assertTrue(
            executor_key_allowed(
                "chatgpt_pro_browser_master_reviewer",
                ["chatgpt_pro_5_5_extended_reasoning_browser"],
                registry,
            )
        )

    def test_return_provenance_resolves_historical_executor_alias(self) -> None:
        provenance = return_provenance(executor="chatgpt_pro_5_5_extended_reasoning_browser")

        self.assertEqual(provenance["provider_key"], "openai_manual")
        self.assertEqual(provenance["dispatch_mode"], "browser_automation")
        self.assertEqual(provenance["provenance_class"], "external-contractor")
        self.assertEqual(provenance["provenance_warnings"], [])

    def test_historical_gemini_alias_has_no_provider_wide_salvage_default(self) -> None:
        alias = "gemini_3_1_pro_preview_agy"
        self.assertEqual(return_provenance(executor=alias)["provider_key"], "google_gemini_manual")
        self.assertIsNone(executor_default_synthesis_use(alias))

    def test_internal_executor_metadata_contract_variants(self) -> None:
        variants = (
            ('test_frontier_architect_is_codex_sol_primary_architect',
             'frontier_architect',
             'Codex 5.6 Sol main architect',
             'codex-5.6-sol',
             'primary-architect',
             'main_thread'),
            ('test_internal_worker_is_codex_spark_operative_worker',
             'internal_worker',
             'Codex 5.3 Spark workerbee',
             'gpt-5.3-codex-spark',
             'operative-worker',
             'codex_worker'),
        )
        for original, executor_key, display_name, model_label, model_role, dispatch_mode in variants:
            with self.subTest(original=original):
                executor = load_policy("executor-registry")["executors"][executor_key]

                self.assertEqual(executor["display_name"], display_name)
                self.assertEqual(executor["model_label"], model_label)
                self.assertEqual(executor["model_role"], model_role)
                self.assertEqual(executor["provider_key"], "internal_codex")
                self.assertEqual(executor["dispatch_mode"], dispatch_mode)


    def test_glm_bf16_architecture_critic_is_registered_as_local_reviewer(self) -> None:
        executors = load_policy("executor-registry")["executors"]
        executor = executors["rhoai_glm_architecture_critic"]

        self.assertFalse(executor["external"])
        self.assertEqual(executor["provider_key"], "openshift_ai_vllm")
        self.assertEqual(executor["dispatch_mode"], "local_secure_review")
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "architect-design-second-opinion")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertFalse(executor["supports_shell"])
        self.assertFalse(executor["supports_web"])
        self.assertIn("architecture-review", executor["allowed_task_classes"])
        self.assertEqual(executor["model_profile"], "rhoai-architect-glm-5-2-bf16-thinking")
        self.assertEqual(executor["transport"]["default_model"], "glm-5.2-bf16-128k")
        self.assertEqual(
            executor["transport"]["request_options"],
            {"chat_template_kwargs": {"enable_thinking": True}, "max_tokens": 4096},
        )
        self.assertEqual(executor["transport"]["thinking_parser"], "glm-think-tags")

    def test_glm53_compact_critic_is_exact_no_auth_and_evidence_only(self) -> None:
        executor = load_policy("executor-registry")["executors"]["rhoai_glm_compact_architecture_critic"]

        self.assertFalse(executor["external"])
        self.assertEqual(executor["provider_key"], "openshift_ai_vllm")
        self.assertEqual(executor["dispatch_mode"], "local_secure_review")
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertFalse(executor["supports_shell"])
        self.assertFalse(executor["supports_web"])
        transport = executor["transport"]
        self.assertEqual(transport["api_key_env"], "")
        self.assertEqual(transport["auth_mode"], "none")
        self.assertEqual(transport["required_model"], "glm-5.3-bf16")
        self.assertTrue(transport["model_preflight_required"])
        self.assertTrue(transport["response_model_required"])
        self.assertEqual(transport["required_finish_reason"], "stop")
        self.assertEqual(transport["required_reasoning_effort"], "low")
        self.assertEqual(transport["response_contract"], "cwo-glm-critic-v2")
        self.assertEqual(
            transport["request_options"],
            {"reasoning_effort": "low", "include_reasoning": True, "max_tokens": 8192},
        )
        self.assertEqual(transport["max_output_tokens"], 8192)
        self.assertEqual(transport["max_final_chars"], 6000)
        self.assertEqual(
            transport["allowed_request_options"],
            ["reasoning_effort", "include_reasoning", "max_tokens"],
        )
        self.assertTrue(transport["quarantine_unusable_content"])
        self.assertEqual(
            transport["server_structured_outputs_status"],
            "disabled-current-host-enforcement-failed",
        )
        self.assertEqual(
            transport["forbidden_request_options"],
            [
                "response_format",
                "structured_outputs",
                "guided_json",
                "guided_regex",
                "guided_grammar",
                "guided_choice",
                "guided_decoding_backend",
                "guided_whitespace_pattern",
            ],
        )

    def test_explicit_glm53_architecture_critic_routes_to_exact_generation(self) -> None:
        route = classify_work(
            "Use GLM-5.3 BF16 as an independent architecture critic second opinion.",
            local_ok=True,
            local_profile="openshift-ai-glm-5-3-direct",
            requested_roles=["architecture"],
        )

        self.assertEqual(route["route"], "local-worker")
        self.assertEqual(route["recommended_executor"], "rhoai_glm_compact_architecture_critic")
        self.assertEqual(route["access_profile"], "rhoai-glm-5-3-direct")
        self.assertEqual(route["selected_executor"]["transport"]["required_model"], "glm-5.3-bf16")
        self.assertEqual(
            route["requested_architecture_critic_executors"],
            ["rhoai_glm_compact_architecture_critic"],
        )

    def test_glm_bf16_primary_architect_is_read_only_local_architect(self) -> None:
        executors = load_policy("executor-registry")["executors"]
        executor = executors["rhoai_glm_primary_architect"]

        self.assertFalse(executor["external"])
        self.assertEqual(executor["provider_key"], "openshift_ai_vllm")
        self.assertEqual(executor["dispatch_mode"], "local_secure_review")
        self.assertEqual(executor["role"], "local-primary-architect")
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "primary-architect")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertFalse(executor["supports_shell"])
        self.assertFalse(executor["supports_web"])
        self.assertEqual(executor["model_profile"], "rhoai-architect-glm-5-2-bf16-thinking")
        self.assertEqual(
            executor["transport"]["request_options"],
            {"chat_template_kwargs": {"enable_thinking": True}, "max_tokens": 4096},
        )

    def test_codex_sol_counter_review_is_internal_read_only_review_lane(self) -> None:
        executors = load_policy("executor-registry")["executors"]
        executor = executors["codex_architecture_critic"]

        self.assertFalse(executor["external"])
        self.assertEqual(executor["provider_key"], "internal_codex")
        self.assertEqual(executor["dispatch_mode"], "main_thread_review")
        self.assertEqual(executor["role"], "architecture-critic")
        self.assertEqual(executor["display_name"], "Codex 5.6 Sol architecture critic")
        self.assertEqual(executor["model_label"], "codex-5.6-sol")
        self.assertEqual(executor["model_role"], "architecture-counter-review")
        self.assertEqual(executor["codex_pickup"], "forbidden")
        self.assertEqual(executor["critique_mode"], "architect-design-second-opinion")
        self.assertTrue(executor["supports_repo_read"])
        self.assertFalse(executor["supports_repo_write"])
        self.assertFalse(executor["supports_shell"])
        self.assertFalse(executor["supports_web"])

    def test_explicit_hardened_glm_architecture_critic_routes_to_local_executor(self) -> None:
        route = classify_work(
            "Use GLM-5.2 BF16 256K thinking as an independent architecture critic second opinion.",
            local_ok=True,
            local_profile="openshift-ai-glm-256k",
            requested_roles=["architecture"],
        )

        self.assertEqual(route["route"], "local-worker")
        self.assertEqual(route["recommended_executor"], "rhoai_glm_hardened_architecture_critic")
        self.assertEqual(route["access_profile"], "rhoai-glm-bf16-256k")
        self.assertEqual(route["selected_executor"]["access_profile_details"]["status"], "offline")
        self.assertEqual(route["selected_executor"]["model_profile"], "rhoai-architect-glm-5-2-bf16-256k-thinking")
        self.assertEqual(
            route["selected_executor"]["transport"]["base_url_env"],
            "CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_BASE_URL",
        )
        self.assertEqual(route["selected_executor"]["transport"]["required_model"], "glm-5.2-bf16-256k")
        self.assertEqual(route["selected_executor"]["transport"]["model_preflight_endpoint_path"], "/v1/models")
        self.assertEqual(route["selected_executor"]["transport"]["endpoint_path"], "/v1/chat/completions")
        self.assertIn(
            "rhoai_glm_hardened_architecture_critic",
            route["requested_architecture_critic_executors"],
        )


if __name__ == "__main__":
    unittest.main()
