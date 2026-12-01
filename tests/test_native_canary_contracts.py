from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest
import uuid
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwo_core.native_canary_contracts import MATERIALIZATION_EVIDENCE_SCHEMA  # noqa: E402


CANONICAL_UUID_TEXT = "123e4567-e89b-12d3-a456-426614174000"
UUID_TEXT_ALIASES = (
    CANONICAL_UUID_TEXT.upper(),
    "{" + CANONICAL_UUID_TEXT + "}",
    uuid.UUID(CANONICAL_UUID_TEXT).hex,
    "urn:uuid:" + CANONICAL_UUID_TEXT,
    " " + CANONICAL_UUID_TEXT,
    CANONICAL_UUID_TEXT + " ",
    CANONICAL_UUID_TEXT + "\n",
)


class CanarySchemaRow(NamedTuple):
    original_id: str
    contract: str


class NativeCanaryContractTests(unittest.TestCase):
    @unittest.skipUnless(
        importlib.util.find_spec("jsonschema") is not None,
        "jsonschema not installed",
    )
    def test_uuid_schema_nodes_require_exact_canonical_text(self) -> None:
        import jsonschema

        schema_paths = (
            "schemas/full-auto-run-authorization-v12.schema.json",
            "schemas/native-canary-authorization-state-v2.schema.json",
            "schemas/native-live-allocation-ledger.schema.json",
            "schemas/native-live-allocation-ledger-v2.schema.json",
            "schemas/native-live-campaign-cause-evidence.schema.json",
            "schemas/native-live-campaign-manifest-v8.schema.json",
            "schemas/native-session-materialization-evidence.schema.json",
            "schemas/native-steering-receipt.schema.json",
            "schemas/native-steering-receipt-v2.schema.json",
        )
        for relative in schema_paths:
            schema = json.loads((ROOT / relative).read_text(encoding="utf-8"))
            pending = [schema]
            uuid_nodes = []
            while pending:
                node = pending.pop()
                if isinstance(node, dict):
                    if node.get("format") == "uuid":
                        uuid_nodes.append(node)
                    pending.extend(node.values())
                elif isinstance(node, list):
                    pending.extend(node)
            self.assertTrue(uuid_nodes, relative)
            for node in uuid_nodes:
                validator = jsonschema.Draft202012Validator(node)
                self.assertTrue(validator.is_valid(CANONICAL_UUID_TEXT), relative)
                for alias in UUID_TEXT_ALIASES:
                    with self.subTest(schema=relative, alias=repr(alias)):
                        self.assertFalse(validator.is_valid(alias))

    def test_canary_schema_oracle_family(self) -> None:
        rows = (
            CanarySchemaRow("tests.test_native_canary_contracts.NativeCanaryContractTests.test_schemas_are_json_and_strict", "strict"),
            CanarySchemaRow("tests.test_native_canary_contracts.NativeCanaryContractTests.test_materialization_schema_matches_both_trusted_command_sources", "command-sources"),
        )
        for relative in (
            "schemas/native-steering-receipt.schema.json",
            "schemas/native-steering-receipt-v2.schema.json",
            MATERIALIZATION_EVIDENCE_SCHEMA,
            "schemas/native-canary-authorization-state.schema.json",
            "schemas/native-canary-authorization-state-v2.schema.json",
        ):
            schema = json.loads((ROOT / relative).read_text(encoding="utf-8"))
            for row in rows:
                if row.contract == "strict" or relative == MATERIALIZATION_EVIDENCE_SCHEMA:
                    with self.subTest(original_id=row.original_id, schema=relative):
                        if row.contract == "strict":
                            self.assertFalse(schema["additionalProperties"])
                        else:
                            self.assertEqual(schema["$defs"]["observation"]["properties"]["command_source"],
                                             {"enum": ["unifiedExecStartup", "namespacedExecStartup"]})


if __name__ == "__main__":
    unittest.main()
