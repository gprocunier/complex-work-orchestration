"""Retain a retired pool worker's rollout and project trusted token usage."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from itertools import islice, pairwise
import os
from pathlib import Path
import stat
from typing import Any, TypeGuard

from cwo_core.native_pool_qualification_errors import require_pool_qualification as require
from cwo_core.native_session_boundary import (
    LocatedSession,
    NativeSessionBoundaryError,
    assert_prefix_intact,
    capture_boundary,
    locate_unique_session,
    trusted_terminal_event,
)

ROLLOUT_BYTES = 8_388_608
_MAX_USAGE_ID_LENGTH = 256
_COUNTERS = {
    "input": ("input_tokens", "inputTokens"),
    "cached_input": ("cached_input_tokens", "cachedInputTokens"),
    "output": ("output_tokens", "outputTokens"),
    "reasoning": ("reasoning_output_tokens", "reasoningOutputTokens"),
    "total": ("total_tokens", "totalTokens"),
}
TOKEN_COMPONENTS = tuple(_COUNTERS)


def incomplete_usage(reason: str, tokens: dict[str, int] | None = None) -> dict[str, Any]:
    return {"state": "incomplete", "tokens": tokens, "reason": reason}


def worker_token_summary(workers: list[dict[str, Any]]) -> dict[str, Any]:
    totals = [row["usage"]["tokens"]["total"] for row in workers if row["usage"]["tokens"] is not None]
    complete = bool(workers) and all(row["usage"]["state"] in {"complete", "drained"} for row in workers)
    return {"state": "complete" if complete else "incomplete", "known_total_tokens": sum(totals) if totals else None,
            "workers": workers}


def cumulative_tokens(value: object, *, wire: bool = False, normalized: bool = False) -> dict[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    counters = {key: value.get(key if normalized else names[wire]) for key, names in _COUNTERS.items()}
    if any(type(count) is not int or count < 0 for count in counters.values()):
        return None
    if (counters["cached_input"] > counters["input"] or counters["reasoning"] > counters["output"]
            or counters["total"] != counters["input"] + counters["output"]):
        return None
    return counters


def observed_counters(
    rows: Iterable[Mapping[str, Any]], turn_id: str, *, include_ambiguous: bool = False,
) -> Iterable[tuple[int | None, dict[str, int] | None]]:
    """Yield scoped claims. An ambiguous original-turn token event has no usable index."""
    started = False
    for index, row in enumerate(rows):
        payload = row.get("payload")
        if row.get("type") != "event_msg" or not isinstance(payload, Mapping):
            continue
        kind, observed_turn = payload.get("type"), payload.get("turn_id")
        if kind == "task_started":
            started = observed_turn == turn_id
        if kind not in ("token_count", "task_complete", "turn_aborted", "task_failed"):
            continue
        info = payload.get("info")
        if info is None:
            continue
        if "turnId" in payload:
            if include_ambiguous and kind == "token_count" and turn_id in (observed_turn, payload["turnId"]):
                yield None, None
        elif payload.get("turn_id", turn_id if started else None) == turn_id:
            yield index, cumulative_tokens(info.get("total_token_usage") if isinstance(info, Mapping) else None)


def _terminal_response_text(row: Mapping[str, Any], turn_id: str) -> str | None:
    if row.get("type") != "response_item" or not isinstance(payload := row.get("payload"), Mapping):
        return None
    if (payload.get("type"), payload.get("role"), payload.get("phase")) != ("message", "assistant", "final_answer"):
        return None
    metadata = payload.get("internal_chat_message_metadata_passthrough")
    content = payload.get("content")
    if not isinstance(metadata, Mapping) or metadata.get("turn_id") != turn_id or not isinstance(content, list):
        return None
    if not content or any(not isinstance(item, Mapping) or item.get("type") != "output_text"
                          or not isinstance(item.get("text"), str) for item in content):
        return None
    return "".join(item["text"] for item in content)


def valid_usage_identifier(value: object) -> TypeGuard[str]:
    return type(value) is str and 0 < len(value) <= _MAX_USAGE_ID_LENGTH


def provider_usage_identity(record: Mapping[str, Any]) -> tuple[str, str, str] | None:
    """Return the canonical thread, turn and response identities of a provider record."""
    thread, turn, response = record.get("thread_id"), record.get("turn_id"), record.get("response_id")
    if (not valid_usage_identifier(thread) or not valid_usage_identifier(turn) or not valid_usage_identifier(response)
            or record.get("session_id") != thread or record.get("root_turn_id") != turn
            or record.keys() & {"threadId", "sessionId", "turnId", "rootTurnId", "responseId"}):
        return None
    return thread, turn, response


def archived_responses(rows: Sequence[Mapping[str, Any]]) -> Iterator[tuple[int, Mapping[str, Any]]]:
    for index, row in enumerate(rows):
        if row.get("type") == "token_usage_record":
            yield index, record if isinstance(record := row.get("payload"), Mapping) else {}


def _provider_evidence(
    rows: Sequence[Mapping[str, Any]], thread_id: str, turn_id: str,
) -> tuple[list[dict[str, int]], dict[int, Mapping[str, Any]], int | None]:
    seen = set()
    totals = []
    terminal_records = {}
    for index, record in archived_responses(rows):
        # A repeat can inflate cumulative claims even when its attribution is invalid.
        if (thread_id not in (record.get("thread_id"), record.get("threadId"))
                or turn_id not in (record.get("turn_id"), record.get("turnId"))):
            continue
        if any(valid_usage_identifier(value) and value in seen
               for value in (record.get("response_id"), record.get("responseId"))):
            return totals, terminal_records, index
        identity = provider_usage_identity(record)
        if identity is None:
            continue
        seen.add(identity[2])
        _, total = _provider_counters(record)
        if total is not None:
            totals.append(total)
        terminal_records[index] = record
    return totals, terminal_records, None


def _provider_counters(record: Mapping[str, Any]) -> tuple[dict[str, int] | None, dict[str, int] | None]:
    last = cumulative_tokens(record.get("usage"))
    turn = cumulative_tokens(record.get("turn_token_usage"))
    thread = cumulative_tokens(record.get("thread_token_usage"))
    if last is None or thread is None or thread != turn or any(last[key] > value for key, value in thread.items()):
        return None, None
    return last, thread


def _matching_provider_totals(record: Mapping[str, Any], info: Mapping[str, Any],
                             counter: dict[str, int], previous: dict[str, int] | None) -> bool:
    last, thread = _provider_counters(record)
    if last is None or thread != counter or last != cumulative_tokens(info.get("last_token_usage")):
        return False
    return all(value == last[key] + (0 if previous is None else previous[key]) for key, value in counter.items())


def choose_usage(
    rows: Sequence[Mapping[str, Any]], thread_id: str | None, turn_id: str | None, wire_status: str | None,
    wire_counter: dict[str, int] | None, *, incomplete_reason: str | None = None,
) -> dict[str, Any]:
    """Bind exact or lower-bound usage to one original worker turn."""
    usage, _ = assess_usage(rows, thread_id, turn_id, wire_status, wire_counter, incomplete_reason=incomplete_reason)
    return usage


def assess_usage(
    rows: Sequence[Mapping[str, Any]], thread_id: str | None, turn_id: str | None, wire_status: str | None,
    wire_counter: dict[str, int] | None, *, incomplete_reason: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """Select usage and report whether a repeated response invalidates wire evidence."""
    if thread_id is None or turn_id is None:
        return incomplete_usage("turn-identity-unobserved"), False
    provider_totals, providers, repeated_at = _provider_evidence(rows, thread_id, turn_id)
    observed = [(index, counter) for index, counter in observed_counters(islice(rows, repeated_at), turn_id)
                if index is not None and counter is not None]
    repeated = repeated_at is not None
    # Wire updates copy the cumulative token event without a response ID or archive position.
    durable = max((counter for _, counter in reversed(observed)), key=lambda counter: counter["total"], default=None)
    provider_bound = max(provider_totals, key=lambda counter: counter["total"], default=None)
    lower_bound = strongest_usage_bound(durable, provider_bound, None if repeated else wire_counter)
    if lower_bound is None:
        return incomplete_usage("cumulative-counter-unobserved"), repeated
    if incomplete_reason is not None:
        return incomplete_usage(incomplete_reason, lower_bound), repeated
    usage = _assess_terminal_usage(rows, observed, provider_totals, providers, turn_id, wire_status, lower_bound,
                                  repeated=repeated)
    return usage, repeated


def strongest_usage_bound(*bounds: dict[str, int] | None) -> dict[str, int] | None:
    return max((counter for counter in bounds if counter is not None), key=lambda counter: counter["total"], default=None)


def _cumulative_counter_regressed(counters: Iterable[Mapping[str, int]]) -> bool:
    for previous, current in pairwise(counters):
        if any(count < previous[key] for key, count in current.items()):
            return True
    return False


def _assess_terminal_usage(
    rows: Sequence[Mapping[str, Any]], observed: list[tuple[int, dict[str, int]]],
    provider_totals: Sequence[Mapping[str, int]], providers: Mapping[int, Mapping[str, Any]],
    turn_id: str, wire_status: str | None, lower_bound: dict[str, int], *, repeated: bool,
) -> dict[str, Any]:
    try:
        terminal = trusted_terminal_event(rows, turn_id=turn_id)
    except NativeSessionBoundaryError:
        return incomplete_usage("terminal-evidence-invalid", lower_bound)
    if _cumulative_counter_regressed(counter for _, counter in observed) or _cumulative_counter_regressed(provider_totals):
        return incomplete_usage("cumulative-counter-regressed", lower_bound)
    if not repeated and terminal is not None and wire_status in {None, terminal["status"]}:
        terminal_index = terminal["record_index"]
        through_terminal = [(index, counter) for index, counter in observed if index <= terminal_index]
        if _has_terminal_counter(rows, through_terminal, terminal, providers, turn_id, lower_bound):
            return {"state": "complete", "tokens": lower_bound, "reason": None}
    return incomplete_usage("terminal-counter-unobserved", lower_bound)


def _has_terminal_counter(
    rows: Sequence[Mapping[str, Any]], observed: list[tuple[int, dict[str, int]]], terminal: Mapping[str, Any],
    providers: Mapping[int, Mapping[str, Any]], turn_id: str, lower_bound: dict[str, int],
) -> bool:
    if not observed:
        return False
    index, counter = observed[-1]
    terminal_index = terminal["record_index"]
    if counter != lower_bound:
        return False
    if index == terminal_index:
        return True
    if terminal["status"] != "completed" or index < 2 or index != terminal_index - 1:
        return False
    answer = _terminal_response_text(rows[index - 2], turn_id)
    if not answer or answer != rows[terminal_index]["payload"].get("last_agent_message"):
        return False
    record = providers.get(index - 1)
    count = rows[index].get("payload")
    info = count.get("info") if isinstance(count, Mapping) and count.get("type") == "token_count" else None
    previous = observed[-2][1] if len(observed) > 1 else None
    return record is not None and isinstance(info, Mapping) and _matching_provider_totals(record, info, counter, previous)


def _owned_rollout(source: LocatedSession) -> os.stat_result:
    info = source.path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            and not info.st_mode & 0o022, "rollout-custody")
    return info


def archive_stamp(spool: Path, source: LocatedSession) -> tuple[Any, ...]:
    """Reconcile the same retained file at later settlement boundaries."""
    info = _owned_rollout(source)
    require(source.store == "archived_sessions" and source.path.is_relative_to(spool / "archived_sessions"),
            "archive-location-unconfirmed")
    return source.path, source.source_identity_sha256, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def spool_identity(path: Path) -> tuple[int, int]:
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022, "archive-spool-custody")
    return info.st_dev, info.st_ino


def _sync_owned(path: Path, *, directory: bool = False) -> None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "rollout-sync-custody")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def retain_retired_rollout(
    spool: Path, original: Path, worktree: Path, thread_id: str, baseline: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], tuple[Any, ...], list[dict[str, Any]]]:
    """Move the original spool file once the only app-server writer is reaped."""
    source = locate_unique_session(spool, thread_id)
    archive = spool / "archived_sessions"
    require(source.path == original or (source.path.parent == archive and source.path.name == original.name),
            "archive-rollout-path-drift")
    require(baseline is None or source.source_identity_sha256 == baseline["source_identity_sha256"],
            "archive-did-not-preserve-original-rollout")
    info = _owned_rollout(source)
    boundary, rows = _read_retired_rollout(source, thread_id, baseline, info.st_size)
    if baseline is None or baseline["byte_offset"] == 0:
        _require_unpinned_rollout(rows, thread_id, worktree)
    _require_unchanged(source, info, after_move=False)
    if source.store == "sessions":
        archive.mkdir(mode=0o700, exist_ok=True)
        require(archive.resolve() == archive and not os.path.lexists(archive / original.name), "archive-destination-drift")
        _sync_owned(archive, directory=True)
        source.path.rename(archive / original.name)
        _sync_owned(source.path.parent, directory=True)
        _sync_owned(spool, directory=True)
    archived = locate_unique_session(spool, thread_id)
    require(archived.store == "archived_sessions" and archived.source_identity_sha256 == source.source_identity_sha256,
            "archive-source-replaced")
    stamp = archive_stamp(spool, archived)
    _require_unchanged(archived, info, after_move=True)
    _sync_owned(archived.path)
    _sync_owned(archive, directory=True)
    return {"method": "contained-spool-retention", "source_identity_sha256": source.source_identity_sha256,
            "boundary_sha256": boundary.get("boundary_sha256"),
            "partial": boundary.get("byte_offset") != info.st_size}, stamp, rows


def _require_unpinned_rollout(rows: list[dict[str, Any]], thread_id: str, worktree: Path) -> None:
    metadata = [row.get("payload") for row in rows if row.get("type") == "session_meta"]
    require(len(metadata) == 1 and rows[0].get("type") == "session_meta" and isinstance(metadata[0], Mapping),
            "archive-session-meta-unconfirmed")
    meta = metadata[0]
    require(thread_id in (meta.get("id"), meta.get("session_id")) and meta.get("cwd") == str(worktree)
            and meta.get("history_mode") == "legacy", "archive-session-meta-drift")


def _require_unchanged(source: LocatedSession, expected: os.stat_result, *, after_move: bool) -> None:
    info = _owned_rollout(source)
    require(os.path.samestat(info, expected) and info.st_size == expected.st_size
            and info.st_mtime_ns == expected.st_mtime_ns and (after_move or info.st_ctime_ns == expected.st_ctime_ns),
            "archive-rollout-changed")


def _read_retired_rollout(
    source: LocatedSession, thread_id: str, baseline: Mapping[str, Any] | None, size: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if baseline is not None:
        assert_prefix_intact(source.path, baseline)
    if size == 0 or size > ROLLOUT_BYTES:
        return {}, []
    try:
        return capture_boundary(source.path, thread_id, baseline=baseline, allow_partial_tail=True)
    except NativeSessionBoundaryError:
        # The already verified prefix and identity permit custody of opaque
        # bytes even when the remaining records cannot safely be interpreted.
        return {}, []
