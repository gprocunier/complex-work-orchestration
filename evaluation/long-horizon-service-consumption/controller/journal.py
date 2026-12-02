"""Append the evaluator's run events and retain the attempt outcome."""

import os
from collections.abc import Callable
from pathlib import Path

from .identity import canonical_json, write_json


class Journal:
    def __init__(self, directory: Path, clock: Callable[[], float]) -> None:
        directory.mkdir(mode=0o700)
        self.directory = directory
        self.clock = clock
        self.started_at = clock()
        self.sequence = 0
        self.elapsed = 0.0
        self.events = directory / "events.jsonl"
        os.close(os.open(self.events, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))

    def append(self, kind: str, **details: object) -> None:
        elapsed = self.clock() - self.started_at
        if elapsed < self.elapsed:
            raise ValueError("controller clock moved backwards")
        event = {
            "sequence": self.sequence,
            "kind": kind,
            "elapsed_seconds": elapsed,
            "details": details,
        }
        with self.events.open("ab") as stream:
            stream.write(canonical_json(event) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        self.sequence += 1
        self.elapsed = elapsed

    def result(self, result: object) -> None:
        write_json(self.directory / "result.json", result)
