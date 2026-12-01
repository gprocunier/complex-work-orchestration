import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

STARTER = Path(__file__).resolve().parents[1]


def event(event_id: str, **changes: str | int) -> dict[str, str | int]:
    record = {
        "schema_version": 1,
        "event_id": event_id,
        "resource_id": f"vm-{event_id}",
        "platform": "platform-a",
        "pool_id": "east-gold",
        "owner_key": "équipe",
        "service_class": "gold",
        "start": "2027-02-03T10:00:00Z",
        "end": "2027-02-03T11:00:00Z",
        "cpu_mcpu": 3000,
        "memory_mib": 10240,
    }
    record.update(changes)
    return record


class BaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "allocations #1.db"
        self.source = Path(temp.name) / "allocations.jsonl"

    def command(self, verb: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "platform_reporter", verb, "--db", str(self.database), *args],
            cwd=STARTER,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def load(self, *records: dict[str, str | int]) -> subprocess.CompletedProcess[str]:
        lines = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
        self.source.write_text(lines, encoding="utf-8")
        return self.command("import", "--input", str(self.source))

    def listed(self) -> list[dict[str, str | int]]:
        result = self.command("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_import_writes_canonical_sqlite_and_list_sorts_full_records(self) -> None:
        first = event("alloc-01")
        second = event("alloc-02")

        result = self.load(second, first)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (1,))
            schema = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE name = 'allocations'"
            ).fetchone()
            self.assertEqual(
                schema,
                ("CREATE TABLE allocations (event_id TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL)",),
            )
            rows = connection.execute("SELECT event_id, payload FROM allocations ORDER BY event_id")
            self.assertEqual(
                [(event_id, json.loads(payload)) for event_id, payload in rows],
                [(first["event_id"], first), (second["event_id"], second)],
            )
        self.assertEqual(self.listed(), [first, second])

    def test_identical_event_replay_and_conflict_rollback(self) -> None:
        record = event("alloc-01")
        self.assertEqual(self.load(record).returncode, 0)
        self.assertEqual(self.load(dict(reversed(list(record.items())))).returncode, 0)
        self.assertEqual(self.listed(), [record])

        result = self.load(event("alloc-02"), event("alloc-01", cpu_mcpu=100))

        self.assertEqual(result.returncode, 2)
        self.assertIn("line 2", result.stderr)
        self.assertIn("alloc-01", result.stderr)
        self.assertEqual(self.listed(), [record])

    def test_invalid_values_have_a_line_and_field_diagnostic(self) -> None:
        invalid = [
            (event("bad", memory_mib=-1), "memory_mib"),
            (event("bad", cpu_mcpu=False), "cpu_mcpu"),
            (event("bad", start="2027-02-30T10:00:00Z"), "start"),
            (event("bad", end="2027-02-03T10:00:00Z"), "end"),
        ]
        for record, field in invalid:
            with self.subTest(field=field):
                result = self.load(event("valid"), record)
                self.assertEqual(result.returncode, 2)
                self.assertIn("line 2", result.stderr)
                self.assertIn(field, result.stderr)
                self.assertFalse(self.database.exists())

    def test_invalid_json_leaves_existing_rows_usable(self) -> None:
        record = event("alloc-01")
        self.assertEqual(self.load(record).returncode, 0)
        self.source.write_text(json.dumps(event("alloc-02")) + "\n{invalid}\n", encoding="utf-8")

        result = self.command("import", "--input", str(self.source))

        self.assertEqual(result.returncode, 2)
        self.assertIn("line 2: invalid JSON", result.stderr)
        self.assertEqual(self.listed(), [record])

    def test_list_does_not_create_a_missing_database(self) -> None:
        self.assertEqual(self.command("list").returncode, 1)
        self.assertFalse(self.database.exists())


if __name__ == "__main__":
    unittest.main()
