from __future__ import annotations

import json
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.harness import (  # noqa: E402
    build_harness_dispatch,
    execution_environment_registry,
    harness_registry,
    model_profile_registry,
    validate_execution_environment_registry,
    validate_harness_dispatch_envelope,
    validate_model_profile_registry,
)
from cwo_core.model_identities import resolve_model  # noqa: E402
from tests.test_policy_schema import malformed_policy  # noqa: E402


class ExecutionEnvironmentTests(unittest.TestCase):
    def test_connected_worker_resolves_only_the_configured_model_for_its_role(self) -> None:
        def model_change(document):
            document["roles"]["terra"]["current"] = "gpt-9.9-terra"

        with malformed_policy("model-roles", model_change):
            dispatch = {"task": "Implement a bounded packet", "dispatch_id": "placeholder-model",
                        "environment_key": "connected-codex", "role": "worker"}
            current = resolve_model("terra")
            self.assertEqual(build_harness_dispatch(**dispatch)["model"], current)
            self.assertEqual(build_harness_dispatch(**dispatch, model=current)["model"], current)
            for invalid in ("gpt-9.8-terra", resolve_model("luna")):
                with self.subTest(model=invalid), self.assertRaisesRegex(SystemExit, "configured Codex model"):
                    build_harness_dispatch(**dispatch, model=invalid)

    def test_hidden_codex_ids_are_refused_by_both_harnesses(self) -> None:
        for environment in ("connected-codex", "connected-opencode-exemplar"):
            for model in ("gpt-reserve", "codex-auto-review"):
                with self.subTest(environment=environment, model=model), self.assertRaisesRegex(SystemExit, "hidden Codex model"):
                    build_harness_dispatch(task="Review the packet", dispatch_id="hidden-model",
                                           environment_key=environment, role="worker", model=model)

    def test_model_profile_registry_is_consistent(self) -> None:
        self.assertEqual(validate_model_profile_registry(), [])
        registry = model_profile_registry()
        self.assertIn("role_substitution_matrix", registry)
        self.assertIn("rhoai-architect-mistral-small-4-119b-nvfp4", registry["profiles"])
        self.assertIn("rhoai-architect-nemotron-3-ultra-550b-a55b-fp8", registry["profiles"])
        self.assertIn("rhoai-architect-glm-5-2-fp8", registry["profiles"])
        self.assertIn("rhoai-architect-glm-5-2-bf16-thinking", registry["profiles"])
        architect_row = next(row for row in registry["role_substitution_matrix"] if row["cwo_role"] == "architect")
        self.assertEqual(architect_row["connected_default"], "Sol for architecture. Astra at max effort for unresolved architecture.")
        self.assertEqual(
            architect_row["enterprise_profiles"],
            [
                "rhoai-architect-nemotron-3-ultra-550b-a55b-fp8",
                "rhoai-architect-glm-5-2-bf16-256k-thinking",
                "rhoai-architect-glm-5-2-bf16-thinking",
                "rhoai-architect-glm-5-2-fp8",
            ],
        )
        self.assertIn("benchmark_gate", registry["profiles"]["rhoai-architect-nemotron-3-ultra-550b-a55b-fp8"])

    def test_model_profile_diagnostics_precede_ordered_matrix_references(self) -> None:
        profile_key = "rhoai-architect-mistral-small-4-119b-nvfp4"

        def change_model_profiles(document):
            document["profiles"][profile_key].update(
                provider_key="missing-provider", vllm_compatible=False, source_url="https://example.invalid/model",
            )
            document["role_substitution_matrix"][0].update(
                cwo_role="other-role", airgapped_profile="missing-profile",
                enterprise_profiles=["missing-enterprise-b", profile_key, "missing-enterprise-a", "missing-enterprise-b"],
            )

        with malformed_policy("model-profiles", change_model_profiles):
            self.assertEqual(validate_model_profile_registry(), [
                f"model profile {profile_key!r} references unknown provider_key 'missing-provider'",
                f"model profile {profile_key!r} must be vLLM compatible",
                f"model profile {profile_key!r} source_url must be a Hugging Face URL",
                "role_substitution_matrix[0] references unknown profile 'missing-profile'",
                "role_substitution_matrix[0] references unknown enterprise profile 'missing-enterprise-b'",
                "role_substitution_matrix[0] references unknown enterprise profile 'missing-enterprise-a'",
                "role_substitution_matrix[0] references unknown enterprise profile 'missing-enterprise-b'",
                "role_substitution_matrix missing role 'architect'",
            ])

    def test_environment_diagnostics_preserve_allowlist_constraint_and_binding_order(self) -> None:
        profile_key = "rhoai-secure-review-qwen3-6-35b-a3b-nvfp4"

        def change_environment(document):
            profile = document["profiles"]["connected-codex"]
            profile.update(
                mode="airgapped", default_harness="missing-default",
                allowed_harnesses=["missing-harness", "codex_cli", "missing-harness"],
                allowed_providers=["missing-provider"],
                role_bindings={
                    "unknown": {
                        "harness": "missing-binding-harness", "executor": "missing-executor",
                        "model_profile": "missing-model-profile", "access_profile": "missing-access-profile",
                    },
                    "incompatible": {"harness": "codex_cli", "model_profile": profile_key},
                    "unresolved": {"harness": "codex_cli", "executor": None, "model_profile": None},
                },
            )
            profile["constraints"].update(
                beads_required=False, execution_lifecycle_owner="other",
                concurrent_bead_execution="enabled", external_contracting="enabled",
            )

        context = "execution environment 'connected-codex'"
        with malformed_policy("execution-environments", change_environment):
            self.assertEqual(validate_execution_environment_registry(), [
                f"{context} references unknown default_harness 'missing-default'",
                f"{context} allows unknown harness 'missing-harness'",
                f"{context} allows unknown harness 'missing-harness'",
                f"{context} default_harness must be in allowed_harnesses",
                f"{context} allows unknown provider 'missing-provider'",
                f"{context} must require Beads",
                f"{context} must set execution_lifecycle_owner=CWO",
                f"{context} must disable concurrent Bead execution by default",
                f"airgapped {context} must disable external contracting",
                f"{context} role 'unknown' references unknown harness 'missing-binding-harness'",
                f"{context} role 'unknown' references unknown executor 'missing-executor'",
                f"{context} role 'unknown' references unknown model_profile 'missing-model-profile'",
                f"{context} role 'unknown' references unknown access profile 'missing-access-profile'",
                f"{context} role 'incompatible' model_profile {profile_key!r} uses provider 'openshift_ai_vllm' not allowed by environment",
                f"{context} role 'incompatible' model_profile {profile_key!r} requires a local OpenAI-compatible harness",
                f"{context} role 'incompatible' harness 'codex_cli' is not allowed by access profile 'rhoai-vllm'",
                f"{context} role 'unresolved' does not resolve to an access profile",
            ])

    def test_role_model_profiles_resolve_to_allowed_local_providers(self) -> None:
        profiles = model_profile_registry()["profiles"]
        environments = execution_environment_registry()["profiles"]
        for env_key in [
            "connected-opencode-exemplar",
            "restricted-opencode-rhoai",
            "airgapped-rhoai",
            "airgapped-rhoai-h200-nemotron",
            "airgapped-rhoai-h200-glm",
        ]:
            environment = environments[env_key]
            for role in ["architect", "project_manager", "worker", "review_worker", "local_worker", "synthesis_input"]:
                with self.subTest(environment=env_key, role=role):
                    profile_key = environment["role_bindings"][role]["model_profile"]
                    profile = profiles[profile_key]
                    self.assertIn(profile["provider_key"], environment["allowed_providers"])
                    self.assertEqual(profile["provider_key"], "openshift_ai_vllm")

    def test_sample_execution_environment_documents_airgap_boundary(self) -> None:
        sample = json.loads((ROOT / "examples" / "sample-execution-environment.json").read_text(encoding="utf-8"))
        self.assertEqual(sample["environment"], "airgapped-rhoai")
        self.assertEqual(sample["default_harness"], "opencode")
        profiles = model_profile_registry()["profiles"]
        for binding in sample["role_bindings"].values():
            profile_key = binding.get("model_profile")
            if profile_key:
                self.assertIn(profile_key, profiles)
        self.assertIn("Codex CLI is not assumed available", sample["operator_note"])

    def test_opencode_dispatch_is_secret_free_and_not_executed(self) -> None:
        envelope = build_harness_dispatch(
            task="Review docs for execution environment wording.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            harness_key="opencode",
            bead_id="cwo-test",
            epic_id="cwo-epic",
            agent="cwo-review",
            model="rhoai/local-model",
            variant="high",
        )
        self.assertEqual(envelope["envelope_type"], "harness-dispatch")
        self.assertEqual(envelope["envelope_version"], "1.0")
        self.assertEqual(envelope["lifecycle_state"], "rendered")
        self.assertFalse(envelope["execution_enabled"])
        self.assertIn("timeout_seconds", envelope)
        self.assertFalse(envelope["capability_requirements"]["supports_repo_write"])
        self.assertIn("opencode run", envelope["suggested_command"])
        self.assertIn("--format json", envelope["suggested_command"])
        self.assertIn("--agent cwo-review", envelope["suggested_command"])
        self.assertIn("rhoai/local-model", envelope["suggested_command"])
        self.assertIsNone(envelope["model_profile"])
        self.assertIsNone(envelope["model_profile_details"])
        self.assertEqual(envelope["access_profile"], "rhoai-vllm")
        self.assertEqual(envelope["access_profile_details"]["provider_keys"], ["openshift_ai_vllm"])
        self.assertIn("CWO_OPENSHIFT_AI_VLLM_API_KEY", json.dumps(envelope))
        self.assertNotIn("secret-token", json.dumps(envelope))
        self.assertNotIn("token", json.dumps(envelope).lower())
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_opencode_dispatch_resolves_bound_model_profile(self) -> None:
        envelope = build_harness_dispatch(
            task="Review docs for execution environment wording.",
            dispatch_id="dispatch-test",
            environment_key="airgapped-rhoai",
            role="architect",
            bead_id="cwo-test",
            epic_id="cwo-epic",
        )
        self.assertEqual(envelope["harness"], "opencode")
        self.assertEqual(envelope["model_profile"], "rhoai-architect-mistral-small-4-119b-nvfp4")
        self.assertEqual(envelope["model"], "rhoai/architect")
        self.assertEqual(envelope["variant"], "reasoning-high")
        self.assertTrue(envelope["capability_requirements"]["supports_local_openai_compatible"])
        self.assertEqual(envelope["model_profile_details"]["provider_key"], "openshift_ai_vllm")
        self.assertEqual(envelope["access_profile"], "rhoai-vllm")
        self.assertEqual(envelope["access_profile_details"]["status"], "available")
        self.assertIn("Model profile: rhoai-architect-mistral-small-4-119b-nvfp4", envelope["prompt"])
        self.assertIn("Access profile: rhoai-vllm", envelope["prompt"])
        self.assertIn("--model rhoai/architect", envelope["suggested_command"])
        self.assertIn("--variant reasoning-high", envelope["suggested_command"])
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_connected_codex_default_architect_resolves_sol_model(self) -> None:
        environment = execution_environment_registry()["profiles"]["connected-codex"]
        binding = environment["role_bindings"]["architect"]

        self.assertEqual(binding["executor"], "frontier_architect")
        self.assertEqual(binding["model_role"], "sol")
        self.assertEqual(binding["variant"], "sol")

        envelope = build_harness_dispatch(
            task="Review the connected architecture plan.",
            dispatch_id="dispatch-test",
            environment_key="connected-codex",
            role="architect",
            bead_id="cwo-test",
        )
        self.assertEqual(envelope["harness"], "codex_cli")
        self.assertEqual(envelope["model"], resolve_model("sol"))
        self.assertEqual(envelope["variant"], "sol")
        self.assertIsNone(envelope["model_profile"])
        self.assertEqual(envelope["access_profile"], "codex-connected-shell")
        self.assertIn("Codex conversation", envelope["suggested_command"])
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_connected_codex_worker_resolves_terra_for_the_manual_code_binding(self) -> None:
        environment = execution_environment_registry()["profiles"]["connected-codex"]
        binding = environment["role_bindings"]["worker"]

        self.assertEqual(binding["executor"], "internal_worker_terra")
        self.assertEqual(binding["model_role"], "terra")
        self.assertEqual(binding["variant"], "terra")

        envelope = build_harness_dispatch(
            task="Implement the bounded operative packet.",
            dispatch_id="dispatch-terra-test",
            environment_key="connected-codex",
            role="worker",
            bead_id="cwo-terra-test",
        )
        self.assertEqual(envelope["harness"], "codex_cli")
        self.assertEqual(envelope["model"], resolve_model("terra"))
        self.assertEqual(envelope["variant"], "terra")
        self.assertEqual(envelope["access_profile"], "codex-connected-shell")
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_h200_nemotron_environment_resolves_deep_reasoning_profile(self) -> None:
        envelope = build_harness_dispatch(
            task="Review the enterprise execution plan.",
            dispatch_id="dispatch-test",
            environment_key="airgapped-rhoai-h200-nemotron",
            role="architect",
            bead_id="cwo-test",
        )
        self.assertEqual(envelope["model_profile"], "rhoai-architect-nemotron-3-ultra-550b-a55b-fp8")
        self.assertEqual(envelope["model"], "rhoai/architect-nemotron-ultra")
        self.assertEqual(envelope["variant"], "reasoning-xhigh")
        self.assertEqual(envelope["model_profile_details"]["deployment_tier"], "h200-enterprise-candidate")
        self.assertEqual(envelope["model_profile_details"]["promotion_status"], "candidate")
        self.assertIn("NCCL all_reduce_perf 8-GPU and 16-GPU", envelope["model_profile_details"]["benchmark_gate"])
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_h200_glm_environment_resolves_bf16_thinking_profile(self) -> None:
        envelope = build_harness_dispatch(
            task="Review a Beads-heavy architecture packet.",
            dispatch_id="dispatch-test",
            environment_key="airgapped-rhoai-h200-glm",
            role="synthesis_input",
            bead_id="cwo-test",
        )
        self.assertEqual(envelope["model_profile"], "rhoai-architect-glm-5-2-bf16-thinking")
        self.assertEqual(envelope["model"], "glm-5.2-bf16-128k")
        self.assertEqual(envelope["access_profile"], "rhoai-glm-bf16")
        self.assertEqual(envelope["access_profile_details"]["status"], "offline")
        self.assertEqual(envelope["variant"], "reasoning-thinking")
        self.assertEqual(envelope["model_profile_details"]["deployment_tier"], "h200-enterprise-candidate")
        self.assertEqual(envelope["model_profile_details"]["precision"], "BF16")
        self.assertTrue(envelope["model_profile_details"]["thinking_enabled"])
        self.assertEqual(
            envelope["model_profile_details"]["request_options"],
            {"chat_template_kwargs": {"enable_thinking": True}},
        )
        self.assertIn("CWO synthesis packet", envelope["model_profile_details"]["benchmark_gate"])
        self.assertEqual(validate_harness_dispatch_envelope(envelope), [])

    def test_connected_glm_primary_environment_splits_pm_architect_and_counter_review(self) -> None:
        environment = execution_environment_registry()["profiles"]["connected-codex-glm-primary"]
        bindings = environment["role_bindings"]

        self.assertEqual(bindings["project_manager"]["executor"], "codex_project_manager")
        self.assertEqual(bindings["architect"]["executor"], "rhoai_glm_primary_architect")
        self.assertEqual(bindings["architecture_counter_review"]["executor"], "codex_architecture_critic")

        architect = build_harness_dispatch(
            task="Review a GLM-primary architecture plan.",
            dispatch_id="dispatch-test",
            environment_key="connected-codex-glm-primary",
            role="architect",
            bead_id="cwo-test",
        )
        self.assertEqual(architect["harness"], "manual_operator")
        self.assertEqual(architect["model_profile"], "rhoai-architect-glm-5-2-bf16-thinking")
        self.assertEqual(architect["model"], "glm-5.2-bf16-128k")
        self.assertEqual(architect["access_profile"], "rhoai-glm-bf16")
        self.assertEqual(architect["access_profile_details"]["status"], "offline")
        self.assertTrue(architect["model_profile_details"]["thinking_enabled"])
        self.assertFalse(architect["execution_enabled"])
        self.assertEqual(validate_harness_dispatch_envelope(architect), [])

        pm = build_harness_dispatch(
            task="Coordinate the same run.",
            dispatch_id="dispatch-test-pm",
            environment_key="connected-codex-glm-primary",
            role="project_manager",
            bead_id="cwo-test",
        )
        self.assertEqual(pm["harness"], "codex_cli")
        self.assertIsNone(pm["model_profile"])
        self.assertEqual(pm["access_profile"], "codex-connected-shell")
        self.assertIn("Codex conversation", pm["suggested_command"])
        self.assertEqual(validate_harness_dispatch_envelope(pm), [])

    def test_explicit_model_profile_can_select_workerbee_model(self) -> None:
        envelope = build_harness_dispatch(
            task="Review command examples.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            model_profile_key="rhoai-worker-qwen2-5-coder-32b-fp8",
        )
        self.assertEqual(envelope["agent"], "cwo-review")
        self.assertEqual(envelope["model_profile"], "rhoai-worker-qwen2-5-coder-32b-fp8")
        self.assertEqual(envelope["model"], "rhoai/workerbee")
        self.assertIn("--agent cwo-review", envelope["suggested_command"])

    def test_explicit_model_overrides_bound_profile(self) -> None:
        envelope = build_harness_dispatch(
            task="Review command examples.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            model="rhoai/custom-worker",
        )
        self.assertEqual(envelope["model"], "rhoai/custom-worker")
        self.assertIsNone(envelope["model_profile"])
        self.assertIsNone(envelope["model_profile_details"])

    def test_model_and_profile_are_mutually_exclusive(self) -> None:
        with self.assertRaises(SystemExit):
            build_harness_dispatch(
                task="Review command examples.",
                dispatch_id="dispatch-test",
                environment_key="connected-opencode-exemplar",
                role="worker",
                model="rhoai/custom-worker",
                model_profile_key="rhoai-worker-qwen2-5-coder-32b-fp8",
            )

    def test_unbound_role_fails_closed(self) -> None:
        with self.assertRaises(SystemExit):
            build_harness_dispatch(
                task="Review docs.",
                dispatch_id="dispatch-test",
                environment_key="airgapped-rhoai",
                role="master_review",
            )

    def test_capability_requirements_fail_closed(self) -> None:
        with self.assertRaises(SystemExit):
            build_harness_dispatch(
                task="Review docs.",
                dispatch_id="dispatch-test",
                environment_key="connected-opencode-exemplar",
                role="worker",
                harness_key="aider",
                capability_requirements={"supports_mcp": True},
            )

    def test_unknown_environment_and_harness_fail_closed(self) -> None:
        with self.assertRaises(SystemExit):
            build_harness_dispatch(
                task="Review docs.",
                dispatch_id="dispatch-test",
                environment_key="missing-env",
                role="worker",
            )
        with self.assertRaises(SystemExit):
            build_harness_dispatch(
                task="Review docs.",
                dispatch_id="dispatch-test",
                environment_key="connected-opencode-exemplar",
                role="worker",
                harness_key="missing-harness",
            )

    def test_unsupported_envelope_versions_fail_validation(self) -> None:
        envelope = build_harness_dispatch(
            task="Review docs.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            harness_key="opencode",
        )
        envelope["envelope_version"] = "2.0"
        self.assertTrue(any("unsupported" in error for error in validate_harness_dispatch_envelope(envelope)))


    def test_opencode_suggested_command_quotes_model_fields(self) -> None:
        envelope = build_harness_dispatch(
            task="Review docs.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            harness_key="opencode",
            agent="review; echo agent",
            model="model; echo model",
            variant="high && echo variant",
        )
        command = envelope["suggested_command"]
        self.assertIn("--agent 'review; echo agent'", command)
        self.assertIn("--model 'model; echo model'", command)
        self.assertIn("--variant 'high && echo variant'", command)

    def test_airgapped_profile_has_no_codex_or_external_contracting(self) -> None:
        profile = execution_environment_registry()["profiles"]["airgapped-rhoai"]
        self.assertNotIn("codex_cli", profile["allowed_harnesses"])
        self.assertEqual(profile["constraints"]["external_contracting"], "disabled")
        self.assertEqual(profile["default_harness"], "opencode")
        self.assertEqual(profile["constraints"]["execution_lifecycle_owner"], "CWO")

    def test_opencode_is_exemplar_not_only_harness(self) -> None:
        harnesses = harness_registry()["harnesses"]
        self.assertEqual(harnesses["opencode"]["status"], "v2-exemplar")
        self.assertIn("manual_operator", harnesses)
        self.assertIn("codex_cli", harnesses)

    def test_render_path_has_no_execution_side_effect_imports(self) -> None:
        blocked_imports = {"subprocess", "urllib", "requests", "playwright"}
        for relative in ["scripts/render_harness_dispatch.py", "scripts/cwo_core/harness.py"]:
            tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
            imports: set[str] = set()
            calls: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".", 1)[0])
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute):
                        calls.add(node.func.attr)
                    elif isinstance(node.func, ast.Name):
                        calls.add(node.func.id)
            self.assertFalse(imports & blocked_imports, relative)
            self.assertFalse({"system", "popen", "run", "call"} & calls, relative)

    def test_harness_dispatch_rejects_prompt_hash_mismatch(self) -> None:
        envelope = build_harness_dispatch(
            task="Review docs.",
            dispatch_id="dispatch-test",
            environment_key="connected-opencode-exemplar",
            role="worker",
            harness_key="opencode",
        )
        envelope["prompt"] = "substituted prompt"
        self.assertIn(
            "harness dispatch envelope prompt_sha256 does not match prompt",
            validate_harness_dispatch_envelope(envelope),
        )


if __name__ == "__main__":
    unittest.main()
