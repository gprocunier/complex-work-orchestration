"""Create, write, and read the canonical v1 SQLite store."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .validation import Allocation, ValidationError

SCHEMA = "CREATE TABLE allocations (event_id TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL)"


def _schema_version(connection: sqlite3.Connection) -> int:
    return connection.execute("PRAGMA user_version").fetchone()[0]


def store_allocations(database: Path, records: list[tuple[int, Allocation]]) -> None:
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        version = _schema_version(connection)
        if version == 0:
            connection.execute(SCHEMA)
            connection.execute("PRAGMA user_version = 1")
        elif version != 1:
            raise sqlite3.DatabaseError(f"unsupported database schema version: {version}")

        for line, record in records:
            event_id = record["event_id"]
            row = connection.execute(
                "SELECT payload FROM allocations WHERE event_id = ?", (event_id,)
            ).fetchone()
            if row is not None:
                if json.loads(row[0]) != record:
                    raise ValidationError(f"line {line}: conflicting event_id {event_id!r}")
                continue
            payload = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            connection.execute(
                "INSERT INTO allocations (event_id, payload) VALUES (?, ?)", (event_id, payload)
            )


def list_allocations(database: Path) -> list[Allocation]:
    source = f"{database.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(source, uri=True)) as connection:
        version = _schema_version(connection)
        if version != 1:
            raise sqlite3.DatabaseError(f"unsupported database schema version: {version}")
        rows = connection.execute("SELECT payload FROM allocations ORDER BY event_id")
        return [json.loads(payload) for (payload,) in rows]
