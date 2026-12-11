from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core import model_identities, policy
from cwo_core.model_role_overlay import (
    ModelRoleOverlayError, overlay_path, read_overlay, update_overlay, update_role,
)
from model_catalog_startup import configure_cli_model_catalog


def catalog(*models: str, efforts: tuple[str, ...] | None = None) -> dict:
    entries = [{"id": model, "model": model, "hidden": False} for model in models]
    if efforts is not None:
        for entry in entries:
            entry["supportedReasoningEfforts"] = [{"reasoningEffort": effort} for effort in efforts]
    return {"data": entries, "nextCursor": None}


class ModelRoleOverlayTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"XDG_CONFIG_HOME": directory}))
        self.addCleanup(model_identities.configure_model_catalog, None)
        self.path = overlay_path()

    def write(self, content: bytes) -> None:
        self.path.parent.mkdir(mode=0o700, exist_ok=True)
        self.path.write_bytes(content)
        self.path.chmod(0o600)

    def test_absent_overlay_keeps_defaults_without_creating_a_directory(self):
        model_identities.configure_model_catalog(None)
        bundled = policy.load_bundled_model_roles()
        self.assertEqual(policy.load_policy("model-roles"), bundled)
        self.assertEqual(policy.configured_claude_critic(), policy.bundled_claude_critic())
        self.assertFalse(model_identities.requires_model_catalog())
        with patch("cwo_core.model_role_overlay.os.open", side_effect=AssertionError("absent overlay opened a path")):
            self.assertIsNone(read_overlay().digest)
        self.assertFalse(self.path.parent.exists())

    def test_overlay_presence_probe_diagnoses_permission_failures(self):
        with patch.object(Path, "lstat", side_effect=PermissionError("permission denied on overlay")):
            with self.assertRaisesRegex(ModelRoleOverlayError, "model-roles.yaml.*permission denied on overlay"):
                read_overlay(self.path)

    def test_missing_overlay_in_existing_public_directory_preserves_defaults(self):
        self.path.parent.mkdir()
        self.path.parent.chmod(0o755)
        with patch("cwo_core.model_role_overlay.read_host_audit_bytes") as read:
            self.assertEqual(policy.load_policy("model-roles"), policy.load_bundled_model_roles())
            self.assertIsNone(read_overlay().digest)
            self.write(b'{"sol":{"model":"gpt-10-sol"}}')
            with self.assertRaisesRegex(ModelRoleOverlayError, "model-roles.yaml.*mode 0700"):
                read_overlay()
            read.assert_not_called()
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o755)

    def test_default_home_alias_resolves_but_configuration_directory_aliases_are_refused(self):
        base = self.path.parent.parent
        real_parent = base / "var-home"
        real_home = real_parent / "operator"
        real_home.mkdir(parents=True)
        alias = base / "home"
        alias.symlink_to(real_parent, target_is_directory=True)
        with patch.dict(os.environ, HOME=str(alias / "operator"), XDG_CONFIG_HOME=""):
            self.assertEqual(overlay_path(), real_home / ".config/cwo/model-roles.yaml")
            self.assertIsNone(read_overlay().digest)
            chosen = update_role("sol", {"model": "gpt-10-sol"})
            self.assertEqual(read_overlay(), chosen)
            with patch.dict(os.environ, XDG_CONFIG_HOME=str(alias / "operator/.config")):
                self.assertEqual(read_overlay(), chosen)
            actual_config = real_home / ".config"
            redirected = actual_config.rename(real_home / "redirected")
            actual_config.symlink_to(redirected, target_is_directory=True)
            with self.assertRaisesRegex(ModelRoleOverlayError, "cannot open private configuration directory"):
                read_overlay()

    def test_custom_configuration_root_refuses_aliases_and_parent_components(self):
        base = self.path.parent.parent
        self.write(b"{}")
        alias = base / "custom"
        alias.symlink_to(base, target_is_directory=True)
        with patch.dict(os.environ, XDG_CONFIG_HOME=str(alias)):
            with self.assertRaisesRegex(ModelRoleOverlayError, "cannot open private configuration directory"):
                read_overlay()
        with patch.dict(os.environ, XDG_CONFIG_HOME=str(alias / "..")):
            with self.assertRaisesRegex(ValueError, "parent-directory component"):
                read_overlay()

    def test_overlay_updates_are_private_and_merge_current_entries(self):
        update_role("luna", {"model": "gpt-10-luna"})
        update_role("terra", {"model": "gpt-10-terra", "effort": "medium"})
        with ThreadPoolExecutor(max_workers=2) as executor:
            sol = executor.submit(update_role, "sol", {"model": "gpt-10-sol"})
            astra = executor.submit(update_role, "astra", {"model": "gpt-10-astra"})
            sol.result()
            astra.result()
        snapshot = read_overlay()
        self.assertEqual(set(snapshot.entries), {"luna", "terra", "sol", "astra"})
        self.assertEqual(snapshot.digest, sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)

    def test_transform_can_edit_nested_role_and_is_atomic_on_rejection(self):
        update_role("sol", {"model": "gpt-10-sol", "effort": "high"})
        original = self.path.read_bytes()

        def transform(entries):
            entries["sol"]["effort"] = "medium"
            return entries

        def reject(_snapshot):
            raise ValueError("test rejection")

        with self.assertRaisesRegex(ValueError, "test rejection"):
            update_overlay(transform, validate=reject)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(update_overlay(transform).entries["sol"]["effort"], "medium")

    def test_invalid_fields_and_independence_are_refused_at_policy_load(self):
        for role, entry, field in (
            ("unknown", {"model": "gpt-10-sol"}, "role"),
            ("evaluator", {"model": "claude-opus-5-5"}, "role"),
            ("cyber_fallback", {"model": "gpt-10-sol"}, "role"),
            ("sol", {"purpose": "rewrite authority"}, "purpose"),
            ("luna", {"model": "gpt-10-terra"}, "model"),
            ("terra", {"effort": "high"}, "effort"),
            ("astra", {"model": "gpt-10-sol"}, "model"),
            ("astra", {"effort": "medium"}, "effort"),
            ("claude", {"model": "gpt-10-sol"}, "model"),
            ("claude", {"provider": "openai"}, "provider"),
            ("claude", {"shell": "alternate"}, "shell"),
        ):
            with self.subTest(role=role, entry=entry):
                self.write(json.dumps({role: entry}).encode())
                with self.assertRaisesRegex(ModelRoleOverlayError, f"model-roles.yaml: role '{role}' field '{field}'"):
                    policy.load_policy("model-roles", fresh=True)

    def test_reads_reject_duplicate_keys_aliases_and_nonprivate_files(self):
        self.write(b'{"sol": {"effort": "high", "effort": "xhigh"}}')
        with self.assertRaisesRegex(ModelRoleOverlayError, "model-roles.yaml: invalid JSON-compatible YAML: duplicate"):
            read_overlay()
        self.write(b"{}")
        self.path.chmod(0o644)
        with self.assertRaisesRegex(ModelRoleOverlayError, "mode 0600"):
            read_overlay()
        private = self.path.with_name("private")
        self.path.rename(private)
        private.chmod(0o600)
        self.path.symlink_to(private)
        with self.assertRaisesRegex(ModelRoleOverlayError, "mode 0600"):
            read_overlay()
        self.path.unlink()
        os.link(private, self.path)
        with self.assertRaisesRegex(ModelRoleOverlayError, "mode 0600"):
            read_overlay()

    def test_reset_can_remove_invalid_role_and_removes_an_empty_overlay(self):
        self.write(b'{"sol":{"effort":"wrong"}, "luna":{"model":"gpt-10-luna"}}')
        self.assertEqual(update_role("sol", None).entries, {"luna": {"model": "gpt-10-luna"}})
        self.assertIsNone(update_role("luna", None).digest)
        self.assertFalse(self.path.exists())

    def test_model_override_replaces_shipped_pin_and_only_changes_selected_fields(self):
        base = policy.load_bundled_model_roles()
        base["roles"]["sol"].update(selection="latest-in-family", pin="gpt-7-sol")
        overlay = update_role("sol", {"model": "gpt-10-sol", "effort": "medium"})
        effective = policy.effective_model_roles(bundled=base, overlay=overlay)
        self.assertEqual(effective["roles"]["sol"]["selection"], "explicit")
        self.assertNotIn("pin", effective["roles"]["sol"])
        self.assertEqual(base["roles"]["sol"]["pin"], "gpt-7-sol")
        self.assertEqual(model_identities.role_effort("sol", config=effective), "medium")
        self.assertEqual(model_identities.worker_efforts("sol", config=effective), ("medium", "high"))
        with self.assertRaisesRegex(ModelRoleOverlayError, "public Codex catalog before use"):
            model_identities.resolve_model("sol", config=effective)
        self.assertEqual(model_identities.resolve_model("sol", config=effective, catalog=catalog("gpt-10-sol")),
                         "gpt-10-sol")
        previous = base["roles"]["sol"]["previous"]
        self.assertEqual(model_identities.role_for_model(previous, config=effective, include_previous=True), "sol")

    def test_missing_explicit_model_never_selects_another_family_member(self):
        overlay = update_role("terra", {"model": "gpt-10-terra"})
        replacement_only = catalog("gpt-11-terra")
        with self.assertRaisesRegex(ModelRoleOverlayError, "terra.*field 'model'.*no longer listed.*cwo models set terra"):
            model_identities.resolve_model("terra", catalog=replacement_only)
        row, = policy.model_role_rows(overlay=overlay, catalog=replacement_only, roles=("terra",))
        self.assertEqual((row["model"], row["verification_status"]), ("gpt-10-terra", "unavailable"))

    def test_catalog_checks_the_selected_pin_and_effort(self):
        update_role("astra", {"selection": "latest-in-family", "pin": "gpt-6.2-astra", "effort": "xhigh"})
        options = catalog("gpt-6.2-astra", "gpt-6.3-astra", efforts=("high",))
        with self.assertRaisesRegex(ModelRoleOverlayError, "astra.*field 'effort'.*'xhigh'"):
            model_identities.resolve_model("astra", catalog=options)
        options = catalog("gpt-6.2-astra", "gpt-6.3-astra", efforts=("high", "xhigh"))
        self.assertEqual(model_identities.resolve_model("astra", catalog=options), "gpt-6.2-astra")
        self.assertEqual(model_identities.role_effort("astra"), "xhigh")

    def test_worker_escalation_retains_the_reason_and_advertised_effort_requirements(self):
        update_role("terra", {"model": "gpt-10-terra"})
        model_identities.configure_model_catalog(catalog("gpt-10-terra", efforts=("medium",)))
        with self.assertRaisesRegex(ValueError, "recorded escalation reason"):
            model_identities.select_worker_effort("terra", "high")
        with self.assertRaisesRegex(ModelRoleOverlayError, "terra.*field 'effort'.*'high'"):
            model_identities.select_worker_effort("terra", "high", escalation_reason="approved review")

    def test_startup_fixes_overlay_even_for_fresh_policy_loads(self):
        overlay = update_role("luna", {"model": "gpt-10-luna"})
        with patch("model_catalog_startup.query_cli_model_catalog", return_value=catalog("gpt-10-luna")) as query:
            configure_cli_model_catalog(("luna",), codex_home=Path("/example/dedicated-login"))
        query.assert_called_once_with(codex_home=Path("/example/dedicated-login"))
        update_role("luna", {"model": "gpt-11-luna"})
        model_identities.configure_model_catalog(catalog("gpt-10-luna", "gpt-11-luna"))
        effective = policy.load_policy("model-roles", fresh=True)
        model = model_identities.resolve_model("luna", config=effective)
        self.assertEqual(model, "gpt-10-luna")
        record = policy.model_selection_provenance("luna", model, "high", config=effective)
        self.assertEqual((record["overlay_sha256"], record["source"], record["verification_status"]),
                         (overlay.digest, "overlay", "listed"))
        self.assertEqual(read_overlay().entries["luna"]["model"], "gpt-11-luna")
        invalid_policy = policy.load_bundled_model_roles()
        invalid_policy["roles"]["luna"]["selection"] = "unknown"
        with TemporaryDirectory() as directory, patch.object(policy, "POLICY_DIR", Path(directory)):
            (Path(directory) / "model-roles.yaml").write_text(json.dumps(invalid_policy), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, r"roles\.luna\.selection"):
                policy.load_policy("model-roles", fresh=True)

    def test_claude_review_uses_the_model_effort_and_existing_transport(self):
        update_role("claude", {"model": "claude-sonnet-5-7", "effort": "max"})
        transport = policy.configured_claude_critic()
        self.assertEqual(transport["kind"], policy.bundled_claude_critic()["kind"])
        self.assertEqual(policy.claude_critic_argv(), ["claude", "--model", "claude-sonnet-5-7", "--effort", "max", "-p"])
        projected = policy.executor_config(policy.CLAUDE_CRITIC_EXECUTOR)
        self.assertEqual(projected["transport"]["model"], "claude-sonnet-5-7")
        row, = policy.model_role_rows(roles=("claude",))
        self.assertEqual(row["verification_status"], "manual-unverified")


if __name__ == "__main__":
    unittest.main()
