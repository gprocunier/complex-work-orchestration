"""Finite EXAMPLE profile/input adapter for the original cooperative offline host.

This supplies no production transport or OS containment qualification. The only
process is a fixed cooperative stdio fixture, launched inside the offline runner.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import offline_admitted_n1 as admitted
from cwo_core.supervision import offline_profile_adapter as _adapter

InputError, OfflineProfileAdapter = _adapter.InputError, _adapter.OfflineProfileAdapter
require_original_adapter = _adapter.require_original_adapter
_CAPABILITIES, _PROFILE_VALIDATOR = _adapter._CAPABILITIES, _adapter._PROFILE_VALIDATOR
_encode, _need, _profile_start = _adapter._encode, _adapter._need, _adapter._profile_start
_FALSE = dict.fromkeys(("effect_authority", "production_ready", "qualified", "accepted_for_use"), False)

_CHILD = """import hashlib,json,sys
raw=sys.stdin.buffer.read(65537)
assert len(raw)<=65536
record=json.loads(raw)
chars=record['chars'].encode('utf-8')
print(json.dumps({'input_sha256':hashlib.sha256(chars).hexdigest(),
 'context':record['context'],'output':'EXAMPLE cooperative input output\\n'}))
"""


class ExampleInputProcess:
    """One fixed cooperative child, not a command executor or isolation backend."""

    def __init__(self, worker: str | os.PathLike[str]) -> None:
        self.worker = admitted.native._path(worker)
        self.exchanges = []

    def _exchange(self, chars: bytes, context: Mapping[str, Any], worker: Path) -> dict[str, Any]:
        _need(os.environ.get("CWO_PY") in ("312", "314"), "The fixed offline runner is required.")
        _need(not self.exchanges, "The EXAMPLE input process is one-shot; retry is forbidden.")
        record = {"chars": chars, "context": json.loads(_encode(context))}
        payload = _encode({"chars": chars.decode("utf-8"), "context": record["context"]})
        self.exchanges.append(record)
        child = subprocess.Popen([sys.executable, "-I", "-S", "-c", _CHILD], cwd=worker,
            env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            output, error = child.communicate(payload, timeout=5)
        except BaseException:
            child.kill()
            child.wait()
            raise
        _need(child.returncode == 0 and not error and len(output) <= 65536,
              "The cooperative EXAMPLE child failed; no retry is permitted.")
        observed = json.loads(output)
        _need(observed["context"] == context
              and observed["input_sha256"] == hashlib.sha256(chars).hexdigest(),
              "The actual EXAMPLE child input observation differs.")
        return {**observed, "output": observed["output"].encode("utf-8"), **_FALSE}


_EXCHANGE = ExampleInputProcess._exchange
