"""Read operator-enabled AI evaluator acceptance decisions from protected host state."""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from typing import Any

from . import host_records
from .private_artifact import artifact_path
from .process_identity import ProcAdapter, observe_identity

LABEL = "AI evaluator acceptance"
_POLICY = "evaluation-acceptance.json"
_DECISIONS = "evaluation-decisions"
_MAX_POLICY_BYTES = 64 * 1024
_MAX_DECISION_BYTES = 8 * 1024
_DISABLED = f"{LABEL} is disabled for this project and Beads database"
_PROJECT_FIELDS = {"project", "database_sha256", "delivering_family", "evaluators"}
_DECISION_SCOPE_FIELDS = ("bead_id", "candidate_sha256", "baseline_sha256")
_DECISION_FIELDS = {*_DECISION_SCOPE_FIELDS, "project", "database_sha256", "delivery_event", "decision",
                    "review_note", "reviewer_model", "reviewer_family", "reviewed_at"}
_WRAPPER_FAMILY = {"codex": "openai", "claude": "anthropic"}
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}")
_FAMILY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                        r"(?:[.,][0-9]{1,6})?(?:Z|[+-][0-9]{2}:?[0-5][0-9])")


def _need(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _identity(value: Any, pattern: re.Pattern[str], field: str) -> str:
    _need(type(value) is str and pattern.fullmatch(value) is not None, f"invalid {field} for {LABEL}")
    return value


def _project_path(value: Any) -> Path:
    _need(type(value) is str and value.isprintable(), "evaluator policy requires a canonical project path")
    path = Path(value)
    try:
        _need(path.is_absolute() and str(path.resolve()) == value, "evaluator policy requires a canonical project path")
    except RuntimeError as exc:
        raise ValueError("evaluator policy has an unresolvable project path") from exc
    return path


def _evaluators(value: Any) -> dict[str, str]:
    _need(type(value) is list and bool(value), "evaluator policy requires an evaluator allowlist")
    allowed: dict[str, str] = {}
    for entry in value:
        _need(type(entry) is dict and set(entry) == {"model", "family"}, "invalid evaluator policy identity")
        model = _identity(entry["model"], _MODEL, "model")
        family = _identity(entry["family"], _FAMILY, "family")
        _need(model not in allowed, "duplicate evaluator model in evaluator policy")
        allowed[model] = family
    return allowed


def _project_policy(raw: bytes, project: Path, database: str) -> tuple[str, dict[str, str]]:
    policy = host_records.decode_host_record_json(raw)
    _need(set(policy) == {"schema_version", "projects"} and type(policy["schema_version"]) is int
             and policy["schema_version"] == 1 and type(policy["projects"]) is list, "invalid evaluator acceptance policy")
    projects: dict[Path, tuple[str, str, dict[str, str]]] = {}
    for entry in policy["projects"]:
        _need(type(entry) is dict and set(entry) == _PROJECT_FIELDS, "invalid project in evaluator acceptance policy")
        root = _project_path(entry["project"])
        _need(root not in projects, "duplicate project in evaluator acceptance policy")
        projects[root] = (host_records.require_host_record_sha256(entry["database_sha256"]),
                          _identity(entry["delivering_family"], _FAMILY, "delivering family"),
                          _evaluators(entry["evaluators"]))
    scope = projects.get(project)
    if scope is None or scope[0] != database:
        raise ValueError(_DISABLED)
    return scope[1], scope[2]


def _decision_file(state: int, state_root: Path, path: str) -> bytes:
    absolute = artifact_path(Path(path))
    _need(absolute.parent == state_root / _DECISIONS, f"the evaluator decision must be in host {_DECISIONS}")
    directory = os.open(_DECISIONS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=state)
    try:
        info = os.fstat(directory)
        _need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                 "the evaluator decisions directory must be owner-private")
        return host_records.read_host_audit_bytes(directory, absolute.name, _MAX_DECISION_BYTES)
    finally:
        os.close(directory)


def _read_inputs(store: host_records.HostRecordStore, project: Path, database: str,
                 path: str) -> tuple[bytes, str, dict[str, str]]:
    try:
        state = host_records.open_owner_private_directory(store.state_root)
    except FileNotFoundError as exc:
        raise ValueError(_DISABLED) from exc
    try:
        try:
            policy = host_records.read_host_audit_bytes(state, _POLICY, _MAX_POLICY_BYTES)
        except FileNotFoundError as exc:
            raise ValueError(_DISABLED) from exc
        delivering_family, allowed = _project_policy(policy, project, database)
        return _decision_file(state, store.state_root, path), delivering_family, allowed
    finally:
        os.close(state)


def _reviewed_at(value: str) -> str:
    _need(_TIMESTAMP.fullmatch(value) is not None, "reviewed_at requires an ISO-8601 timestamp with a timezone")
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("reviewed_at requires a valid ISO-8601 timestamp with a timezone") from exc
    return value


def _require_decision_scope(record: dict[str, Any], project: Path, binding: dict[str, Any]) -> None:
    _need(set(record) == _DECISION_FIELDS and all(type(value) is str for value in record.values()),
          "the evaluator decision requires exactly the prescribed string fields")
    _need(record["project"] == str(project) and record["database_sha256"] == binding["manual_database_sha256"],
          "the evaluator decision does not match the scoped project and Beads database")
    for field in _DECISION_SCOPE_FIELDS:
        _need(record[field] == binding[field], f"the evaluator decision {field} does not match the delivered candidate and baseline")


def review_fields(store: host_records.HostRecordStore, project: Path, binding: dict[str, Any], path: str) -> dict[str, str]:
    """Bind the operator's local submission, with no reviewer attestation implied."""
    raw, delivering_family, allowed = _read_inputs(store, project, binding["manual_database_sha256"], path)
    record = host_records.decode_host_record_json(raw)
    _require_decision_scope(record, project, binding)
    _need(record["decision"] == "accept", "the evaluator decision must be accept")
    model = _identity(record["reviewer_model"], _MODEL, "reviewer model")
    family = _identity(record["reviewer_family"], _FAMILY, "reviewer family")
    _need(family != delivering_family, "the AI evaluator must be from a different family than the delivering lead")
    _need(allowed.get(model) == family, "the evaluator model and family are not allowlisted for this project")
    note = " ".join(record["review_note"].split())
    _need(0 < len(note) <= 240 and note.isprintable(), "enter an evaluator review note of 1 to 240 printable characters")
    return dict(evaluator_decision_sha256=sha256(raw).hexdigest(), evaluator_model=model, evaluator_family=family,
                evaluator_delivery_event=host_records.require_host_record_sha256(record["delivery_event"]),
                evaluator_delivering_family=delivering_family,
                evaluator_reviewed_at=_reviewed_at(record["reviewed_at"]), evaluator_review_note=note)


def require_delivery_review(event: dict[str, Any], fields: dict[str, str]) -> None:
    _need(fields["evaluator_delivery_event"] == event["event_hash"],
          "the evaluator decision delivery event does not match the latest posted delivery")
    observed = event.get("delivery_wrapper_family")
    if observed is None:
        return
    _need(observed != fields["evaluator_family"], "the AI evaluator must be from a different family than the observed delivery wrapper family")
    _need(observed in _WRAPPER_FAMILY.values() and observed == fields["evaluator_delivering_family"],
          "the observed delivery wrapper family disagrees with the operator-configured delivering family")


def _family_for_live_session(proc: ProcAdapter, pid: int, session: str) -> str | None:
    handle = proc.pidfd_open(pid)
    try:
        if proc.pidfd_pid(handle) != pid:
            return None
        identity = observe_identity(pid, proc)
        if proc.pidfd_pid(handle) != pid or identity.pid_namespace != proc.own_pid_namespace():
            return None
        token = f"{identity.boot_id}/{identity.pid_namespace}/{identity.pid}/{identity.start_ticks}"
        if token != session:
            return None
        return _WRAPPER_FAMILY.get(Path(identity.executable.removesuffix(" (deleted)")).name)
    finally:
        proc.close(handle)


def observe_delivery_family(session: str) -> str | None:
    """Read a known executable family from the bound live session, without inferring a model."""
    parts = session.split("/")
    if len(parts) != 4 or not hasattr(os, "pidfd_open"):
        return None
    proc = ProcAdapter()
    try:
        pid = int(parts[2])
        if pid <= 1 or int(proc.readlink("self")) != os.getpid():
            return None
        return _family_for_live_session(proc, pid, session)
    except (OSError, OverflowError, ValueError):
        return None
