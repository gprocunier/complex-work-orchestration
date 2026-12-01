from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.native_activation_ledger import (  # noqa: E402
    NativeActivationLedgerError,
    NativeActivationLedgerStore,
    read_private_json,
    validate_activation_ledger,
    write_exclusive_private_json,
)
from cwo_core.native_live_allocation_ledger import (  # noqa: E402
    validate_live_allocation_ledger,
)


LEDGER_FIXTURE = ROOT / "tests/fixtures/historical-activation-ledger-v1.json"

HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


class NativeActivationLedgerTests(unittest.TestCase):
    def test_readback_preserves_the_pinned_activation_ledger(self) -> None:
        original = LEDGER_FIXTURE.read_bytes()
        ledger = json.loads(original)
        self.assertEqual(validate_activation_ledger(ledger), [])

        if HAS_JSONSCHEMA:
            from jsonschema import Draft202012Validator

            schema = json.loads((ROOT / ledger["schema"]).read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(ledger)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            directory.chmod(0o700)
            path = directory / "ledger.json"
            path.write_bytes(original)
            path.chmod(0o600)
            store = NativeActivationLedgerStore(directory)
            self.assertEqual(store.load(), ledger)
            self.assertEqual(store.summary(), {
                "phase": "claimed",
                "pending_allocation": False,
                "pending_turn": False,
                "terminal": False,
            })
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(directory.iterdir()), [path])

            ledger["head_entry_sha256"] = "0" * 64
            path.write_text(json.dumps(ledger), encoding="utf-8")
            with self.assertRaisesRegex(
                NativeActivationLedgerError, "activation-ledger-head-invalid",
            ):
                store.load()

    def test_activation_and_historical_ledgers_are_bidirectionally_strict(self) -> None:
        activation = json.loads(LEDGER_FIXTURE.read_bytes())
        self.assertTrue(validate_live_allocation_ledger(activation))
        historical_header = {
            "ledger_type": "cwo-native-live-allocation-ledger:v2",
            "version": 2,
            "schema": "schemas/native-live-allocation-ledger-v2.schema.json",
        }
        self.assertTrue(validate_activation_ledger(historical_header))

    def test_private_json_rejects_hardlinks_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            private = root / "private.json"
            write_exclusive_private_json(
                private,
                {"value": "fixed"},
                label="private-test",
            )
            os.link(private, root / "second-link.json")
            with self.assertRaisesRegex(
                NativeActivationLedgerError,
                "private-test-file-invalid",
            ):
                read_private_json(private, label="private-test")

            symlink = root / "symlink.json"
            symlink.symlink_to(private)
            with self.assertRaisesRegex(
                NativeActivationLedgerError,
                "activation-symlink-component-forbidden",
            ):
                read_private_json(symlink, label="private-test")


if __name__ == "__main__":
    unittest.main()
