"""Exercise model-role setup and migration without a provider invocation."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import model_roles_cli
from model_roles_migration import MAX_STOCK_BYTES
from check_installed_skill import installed_status, record_check_status, write_install_manifest
from cwo_core.model_role_overlay import ROLE_EFFORTS, read_overlay, update_role


BUNDLE = Path("policy/model-roles.yaml")
STOCK = (ROOT / BUNDLE).read_bytes()


def catalog(*, extra: str | None = None) -> dict:
    roles = json.loads(STOCK)["roles"]
    models = [(role, entry["current"]) for role, entry in roles.items() if role in ROLE_EFFORTS]
    if extra:
        models.append(("sol", extra))
    return {"data": [
        {"id": model, "model": model, "hidden": False, "supportedReasoningEfforts": [
            {"reasoningEffort": effort, "description": effort} for effort in ROLE_EFFORTS[role]
        ]}
        for role, model in models
    ], "nextCursor": None}


class ModelRolesCLITests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "user home"
        self.home.mkdir()
        self.config = self.home / "config"
        self.overlay = self.config / "cwo/model-roles.yaml"
        environment = patch.dict(os.environ, HOME=str(self.home), XDG_CONFIG_HOME=str(self.config))
        environment.start()
        self.addCleanup(environment.stop)

    def cli(self, *args: str) -> tuple[int, str, str]:
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = model_roles_cli.main(list(args))
        return code, output.getvalue(), errors.getvalue()

    def assert_cli_success(self, *args: str) -> str:
        code, output, errors = self.cli(*args)
        self.assertEqual(code, 0, output + errors)
        return output

    def test_list_show_check_and_set_use_catalog_without_model_invocation(self) -> None:
        model = "gpt-6.3-sol"
        with patch.object(model_roles_cli, "query_cli_model_catalog", return_value=catalog(extra=model)):
            output = self.assert_cli_success("list")
            self.assertIn("gpt-6.2-sol", output)
            self.assertIn("listed", output)
            self.assertIn("manual-unverified", output)
            self.assert_cli_success("check")
            self.assert_cli_success("set", "sol", model, "--effort", "xhigh")
            output = self.assert_cli_success("show", "sol")
            self.assertIn(model, output)
            self.assertIn("overlay", output)
            self.assertIn("xhigh", output)
            self.assert_cli_success("reset", "sol")
            self.assertFalse(self.overlay.exists())
            self.assertIn("default", self.assert_cli_success("show", "sol"))

    def test_check_reports_retired_override_and_reset_still_works(self) -> None:
        model = "gpt-6.3-sol"
        update_role("sol", {"model": model})
        with patch.object(model_roles_cli, "query_cli_model_catalog", return_value=catalog()):
            code, output, errors = self.cli("check")
            self.assertEqual(code, 1, output + errors)
            self.assertIn(model, output)
            self.assertIn("unavailable", output)
            self.assertIn("cwo models reset sol", output)
            self.assert_cli_success("reset", "sol")
            self.assert_cli_success("check")

    def test_unlisted_model_refused_and_claude_uses_manual_verification(self) -> None:
        with patch.object(model_roles_cli, "query_cli_model_catalog", return_value=catalog()) as query:
            code, output, errors = self.cli("set", "sol", "gpt-6.3-sol")
            self.assertEqual(code, 1, output + errors)
            self.assertIn("no longer listed", errors)
            self.assertFalse(self.overlay.exists())
            self.assert_cli_success("set", "claude", "claude-sonnet-4-6")
            self.assertIn("manual-unverified", self.assert_cli_success("show", "claude"))
            query.assert_called_once()

    def test_setup_can_choose_defaults_skip_or_print_commands(self) -> None:
        for choice in ("1", "2", ""):
            with (
                self.subTest(choice=choice),
                patch.object(sys.stdin, "isatty", return_value=True),
                patch("builtins.input", return_value=choice) as prompt,
            ):
                output = self.assert_cli_success("setup")
                self.assertIn("Use CWO defaults", prompt.call_args.args[0])
                self.assertIn("Choose models", prompt.call_args.args[0])
                self.assertEqual("models set claude MODEL" in output, choice == "2")
                self.assertFalse(self.overlay.exists())
        self.assertIn("models set terra MODEL", self.assert_cli_success("setup", "--choose"))

    def recorded_install(self) -> tuple[Path, Path]:
        source, installed = self.root / "source", self.root / "installed"
        (source / "policy").mkdir(parents=True)
        (source / "VERSION").write_text("1.56.1\n", encoding="utf-8")
        (source / BUNDLE).write_bytes(STOCK)
        (source / "policy/other.yaml").write_text('{"setting": true}\n', encoding="utf-8")
        projection = {"version": 1, "description": "Disposable projection", "skill_name": "complex-work-orchestration",
                      "entries": [{"path": "VERSION", "kind": "file"}, {"path": "policy", "kind": "directory"}],
                      "excluded": []}
        (source / "policy/install-projection.yaml").write_text(json.dumps(projection), encoding="utf-8")
        shutil.copytree(source, installed)
        status = installed_status(source, installed)
        self.assertEqual(status["status"], "current")
        write_install_manifest(installed, status)
        location = patch.object(model_roles_cli, "REPO_ROOT", installed)
        location.start()
        self.addCleanup(location.stop)
        return installed, source / BUNDLE

    def edit_bundle(self, root: Path, *, unsupported: bool = False) -> bytes:
        local = json.loads(STOCK)
        local["roles"]["sol"]["current"] = "gpt-6.3-sol"
        local["roles"]["sol"]["reasoning_effort"] = "xhigh"
        if unsupported:
            local["findings_quality"]["backed_facts_target_percent"] = 91
        edited = json.dumps(local).encode("utf-8")
        (root / BUNDLE).write_bytes(edited)
        return edited

    def test_migrate_previews_then_restores_exact_verified_stock_and_merges_other_role(self) -> None:
        root, stock = self.recorded_install()
        self.assertIn("matches", self.assert_cli_success("migrate"))
        edited = self.edit_bundle(root)
        update_role("claude", {"model": "claude-sonnet-4-6"})
        overlay_before = self.overlay.read_bytes()
        with patch.object(sys.stdin, "isatty", return_value=False):
            preview = self.assert_cli_success("migrate", "--stock-file", str(stock))
        self.assertIn("gpt-6.3-sol", preview)
        self.assertIn("--yes", preview)
        self.assertEqual(self.overlay.read_bytes(), overlay_before)
        self.assertEqual((root / BUNDLE).read_bytes(), edited)
        with patch.object(model_roles_cli, "REPO_ROOT", ROOT):
            self.assert_cli_success("migrate", "--installed-dir", str(root), "--stock-file", str(stock), "--yes")
        self.assertEqual((root / BUNDLE).read_bytes(), STOCK)
        self.assertEqual(record_check_status(root)["status"], "record-consistent")
        entries = read_overlay().entries
        self.assertEqual(entries["sol"]["model"], "gpt-6.3-sol")
        self.assertEqual(entries["sol"]["effort"], "xhigh")
        self.assertEqual(entries["claude"], {"model": "claude-sonnet-4-6"})
        self.assertIn("matches", self.assert_cli_success("migrate"))

    def test_migrate_rejects_wrong_stock_and_other_projection_drift(self) -> None:
        root, stock = self.recorded_install()
        edited = self.edit_bundle(root)
        wrong = self.root / "not-stock.yaml"
        wrong.write_bytes(STOCK + b"\n")
        for candidate in (wrong, stock):
            if candidate == stock:
                (root / "policy/other.yaml").write_text("{}", encoding="utf-8")
            code, output, errors = self.cli("migrate", "--stock-file", str(candidate), "--yes")
            self.assertEqual(code, 1, output + errors)
            self.assertIn("retained projection", errors)
            self.assertFalse(self.overlay.exists())
            self.assertEqual((root / BUNDLE).read_bytes(), edited)

    def test_migrate_rejects_oversized_stock(self) -> None:
        root, stock = self.recorded_install()
        edited = self.edit_bundle(root)
        with stock.open("wb") as handle:
            handle.truncate(MAX_STOCK_BYTES + 1)
        code, output, errors = self.cli("migrate", "--stock-file", str(stock), "--yes")
        self.assertEqual(code, 1, output + errors)
        self.assertIn("maximum stock policy size", errors)
        self.assertFalse(self.overlay.exists())
        self.assertEqual((root / BUNDLE).read_bytes(), edited)

    def test_migrate_rejects_conflicts_and_unsupported_edits_without_changes(self) -> None:
        root, stock = self.recorded_install()
        update_role("sol", {"model": "gpt-6.4-sol"})
        overlay_before = self.overlay.read_bytes()
        for unsupported, message in ((False, "conflicts"), (True, "outside the user model-role settings")):
            with self.subTest(unsupported=unsupported):
                edited = self.edit_bundle(root, unsupported=unsupported)
                code, output, errors = self.cli("migrate", "--stock-file", str(stock), "--yes")
                self.assertEqual(code, 1, output + errors)
                self.assertIn(message, errors)
                self.assertEqual(self.overlay.read_bytes(), overlay_before)
                self.assertEqual((root / BUNDLE).read_bytes(), edited)

    def test_install_then_upgrade_preserves_overlay_bytes(self) -> None:
        install = [str(ROOT / "scripts/install.sh"), "--yes", "--skills-dir", str(self.root / "skills")]
        env = {**os.environ, "CODEX_HOME": str(self.home / "codex"),
               "SKILL_VALIDATOR": str(self.home / "no-validator.py")}
        for upgrade in (False, True):
            with self.subTest(upgrade=upgrade):
                if upgrade:
                    self.overlay.parent.mkdir(mode=0o700, parents=True)
                    overlay_bytes = b'{ "sol": { "model": "gpt-6.3-sol" } }\n'
                    self.overlay.write_bytes(overlay_bytes)
                    self.overlay.chmod(0o600)
                command = subprocess.run(install, cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
                self.assertEqual(command.returncode, 0, command.stdout + command.stderr)
                if upgrade:
                    self.assertEqual(self.overlay.read_bytes(), overlay_bytes)
                else:
                    self.assertFalse(self.overlay.exists())
                self.assertIn("models list", command.stdout)


if __name__ == "__main__":
    unittest.main()
