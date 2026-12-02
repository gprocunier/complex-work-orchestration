"""Record a local delivery and close it after authorized independent review."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import os
import sys
from typing import Any, ClassVar

from . import audit, beads, candidate_identity, host_records, requirement_baseline
from .closure_checks import MAX_PROJECTION, projection, require_closed_prerequisites
from .process_identity import ProcAdapter, parse_proc_stat
from .util import artifact_hash

RECORDED = "manual_delivery_recorded"
COMMENT_CONFIRMED = "delivery_comment_confirmed"
PUBLICATION_SESSION = "delivery_publication_session"
ACCEPTED = "manual_delivery_accepted"
CLOSED = "manual_delivery_closed"
EVALUATOR_ACCEPTED = "evaluator_delivery_accepted"
EVALUATOR_CLOSED = "evaluator_delivery_closed"
CLOSE_REFUSED = "delivery_close_refused"
CLOSE_INTENT = "delivery_close_intent"
_EVALUATOR_LABEL = "AI evaluator acceptance"
_OPEN = ("open", "in_progress")
_AGENT_EXECUTABLES = {"codex", "claude"}
_RECEIPT_LABEL = "Manual delivery receipt "
_ORIGIN_FIELDS = ("dispatch_id", "dispatch_record_sha256", "return_sha256", "return_record_sha256")
_DELIVERY_EVENT_FIELDS = {ACCEPTED: "manual_delivery_event", EVALUATOR_ACCEPTED: "evaluator_delivery_event"}
CLOSURE_ACCEPTANCE_FIELDS = {CLOSED: "manual_acceptance_event", EVALUATOR_CLOSED: "evaluator_acceptance_event"}


def _need(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _agent_process(proc: ProcAdapter, pid: int, command: str) -> bool:
    if command in _AGENT_EXECUTABLES:
        return True
    try:
        executable = proc.readlink(f"{pid}/exe").removesuffix(" (deleted)")
    except PermissionError:
        return False
    return Path(executable).name in _AGENT_EXECUTABLES


def _process_chain() -> tuple[tuple[str, bool], ...]:
    """Bind parents to kernel process incarnations, independent of environment and Beads actors."""
    proc = ProcAdapter()
    try:
        boot = proc.read_text("sys/kernel/random/boot_id").strip()
        namespace = proc.own_pid_namespace()
        pid = os.getppid()
        chain = []
        while pid > 1:
            parent = parse_proc_stat(proc.read_text(f"{pid}/stat"))
            _need(parent.pid == pid, "the local process ancestry changed")
            token = f"{boot}/{namespace}/{pid}/{parent.start_ticks}"
            chain.append((token, _agent_process(proc, pid, parent.comm)))
            pid = parent.ppid
    except OSError as exc:
        raise ValueError("local process ancestry is unavailable for manual acceptance") from exc
    _need(bool(chain), "a local parent process is required for manual acceptance")
    return tuple(chain)


def delivery_session() -> str:
    chain = _process_chain()
    return next((token for token, agent in chain if agent), chain[0][0])


def reviewer_session() -> tuple[str, tuple[str, ...]]:
    try:
        foreground = sys.stdin.isatty() and os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    except OSError as exc:
        raise ValueError("manual acceptance requires a foreground terminal") from exc
    _need(foreground, "manual acceptance requires a foreground terminal")
    chain = _process_chain()
    _need(not any(agent for _, agent in chain), "an agent session cannot accept a delivery by hand")
    return f"uid:{os.getuid()}", tuple(token for token, _ in chain)


def _read_record(path: str) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_PROJECTION + 1)
    _need(len(raw) <= MAX_PROJECTION, f"record is too large: {path}")
    return requirement_baseline.load_record(raw.decode())


def add_delivery_arguments(cli: argparse.ArgumentParser, *, required: bool = False, repo_required: bool = False) -> None:
    cli.add_argument("--repo", required=repo_required, help=("Top of the candidate working tree."
                     if repo_required else "Top of the candidate working tree (default: current directory)."))
    cli.add_argument("--project", help="Original project root for a registered delivery in a separate checkout.")
    cli.add_argument("--baseline", required=required, help="The initial requirement baseline JSON.")
    cli.add_argument("--amendment", action="append", default=[], help="An applied amendment, in order. Repeatable.")
    cli.add_argument("--candidate", required=required, help="The exact candidate identity JSON.")


@dataclass(frozen=True)
class Delivery:
    bead_id: str
    root: Path
    chain: dict[str, Any]
    candidate: dict[str, Any]
    project: Path | None = None

    @property
    def database_root(self) -> Path:
        return self.root if self.project is None else self.project

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> Delivery:
        _need(bool(args.baseline and args.candidate), "a bound delivery requires --baseline and --candidate")
        baseline = _read_record(args.baseline)
        chain = requirement_baseline.resolve_chain(baseline, [_read_record(path) for path in args.amendment])
        _need(args.bead == chain["bead_id"], "the baseline belongs to a different Bead")
        project = vars(args).get('project')
        return cls(chain["bead_id"], Path(args.repo or ".").resolve(strict=True), chain, _read_record(args.candidate),
                   Path(project).resolve(strict=True) if project else None)

    def binding(self, database: str) -> dict[str, Any]:
        return dict(bead_id=self.bead_id, manual_database_sha256=database,
                    baseline_sha256=self.chain["digest"],
                    candidate_sha256=candidate_identity.candidate_digest(self.candidate))

    def task(self, run_bd: Callable[[list[str]], str]) -> dict[str, Any]:
        return exact_task(run_bd, self.bead_id)

    def check(self, task: dict[str, Any]) -> None:
        checked = candidate_identity.check_candidate(self.candidate, root=self.root, chain=self.chain, bead=task)
        _need(checked["valid"], "candidate or baseline refused: " + "; ".join(checked["errors"]))


@dataclass(frozen=True)
class HandReview:
    reviewer: str
    ancestry: tuple[str, ...]
    note: str
    event_type: ClassVar[str] = ACCEPTED


@dataclass(frozen=True)
class EvaluatorReview:
    fields: dict[str, str]
    event_type: ClassVar[str] = EVALUATOR_ACCEPTED


Review = HandReview | EvaluatorReview


@dataclass(frozen=True)
class _AcceptanceContext:
    delivery: Delivery
    store: host_records.HostRecordStore
    run_bd: Callable[[list[str]], str]
    binding: dict[str, Any]

    @classmethod
    @contextmanager
    def locked(cls, args: argparse.Namespace) -> Iterator[_AcceptanceContext]:
        delivery = Delivery.from_args(args)
        store = _store(delivery)
        database, run_bd = project_beads(delivery.database_root)
        with store.lock_delivery(database, delivery.bead_id):
            yield cls(delivery, store, run_bd, delivery.binding(database))


def project_beads(root: Path) -> tuple[str, Callable[[list[str]], str]]:
    """Pin Beads' normal project database selection without workspace enrollment."""
    project = beads.bind_project_beads(root)
    return project.identity, project.run


def exact_task(run_bd: Callable[[list[str]], str], bead_id: str, *, include_comments: bool = True) -> dict[str, Any]:
    task = projection(run_bd(beads.show_bead_args(bead_id, include_comments=include_comments)), "Bead")
    if type(task) is list and len(task) == 1:
        task = task[0]
    _need(type(task) is dict and task.get("id") == bead_id and (not include_comments or type(task.get("comments")) is list),
          "the exact Bead with comments is required" if include_comments else "the exact Bead is required")
    return task


def _store(delivery: Delivery) -> host_records.HostRecordStore:
    store = host_records.configured_store()
    store.require_outside_worker_roots((delivery.root, delivery.database_root))
    return store


def record_delivery(args: argparse.Namespace, summary: str) -> str:
    return post_delivery(Delivery.from_args(args), summary)


def require_origin(store: host_records.HostRecordStore, delivery: Delivery, origin: dict[str, Any],
                   *, database: str) -> None:
    """Resolve a native delivery's original dispatch and captured return from the host chain."""
    if not origin:
        _need(delivery.project is None, "use the original registered delivery for this candidate")
        return
    _need(set(origin) == set(_ORIGIN_FIELDS), "the original native dispatch and return receipts are required")
    dispatch = store.require_dispatch(origin["dispatch_id"])
    metadata = dispatch["evaluation_metadata"]
    _need(dispatch["_record_sha256"] == origin["dispatch_record_sha256"]
          and dispatch["bead_id"] == delivery.bead_id and dispatch["dispatch_role"] == "executor"
          and dispatch["packet_sha256"] and dispatch["executor"] and dispatch["provider_key"]
          and metadata.get("dispatch_mode") == "registered-native-n1"
          and metadata.get("delivery_baseline_sha256") == delivery.chain["digest"]
          and metadata.get("delivery_database_sha256") == database,
          "the original native dispatch must bind this Bead, packet, baseline and Beads database")
    _require_checkout(delivery, metadata)
    receipt = store.require_return(origin["dispatch_id"], origin["return_sha256"])
    _need(receipt["_record_sha256"] == origin["return_record_sha256"]
          and receipt["return_sha256"] == origin["return_sha256"]
          and receipt["capture_provenance"] == "host-capture-v1", "the original native return receipt changed")


def _require_checkout(delivery: Delivery, metadata: dict[str, Any]) -> None:
    checkout = metadata.get('delivery_checkout')
    if checkout is None:
        _need(delivery.project is None, "a separate delivery checkout requires original registered custody")
        return
    info = delivery.root.stat()
    _need(str(delivery.root) == checkout and str(delivery.database_root) == metadata.get('delivery_project')
          and [info.st_dev, info.st_ino, info.st_mode] == metadata.get('delivery_checkout_identity'),
          "the registered delivery checkout or original project changed")


def _origin(event: dict[str, Any]) -> dict[str, Any]:
    return {key: event[key] for key in _ORIGIN_FIELDS if key in event}


def post_delivery(delivery: Delivery, summary: str, *, origin: dict[str, Any] | None = None) -> str:
    origin = {} if origin is None else origin
    session = delivery_session()
    store = _store(delivery)
    database, run_bd = project_beads(delivery.database_root)
    with store.lock_delivery(database, delivery.bead_id):
        binding = delivery.binding(database)
        summary += f"\nCandidate for hand review: {binding['candidate_sha256']}\n"
        if origin:
            summary += f"Original registered dispatch: {origin['dispatch_id']}\n"
        task = delivery.task(run_bd)
        delivery.check(task)
        _need(task.get("status") in _OPEN, "only an open Bead can record a delivery")
        require_origin(store, delivery, origin, database=database)
        receipt, posted = _delivery_receipt(store, task, binding, origin, session, artifact_hash(summary))
        comment = f"{summary}\n{_RECEIPT_LABEL}{receipt['event_hash']}"
        if not posted:
            _post_comment(store, delivery, run_bd, binding, comment, receipt["event_hash"])
    return comment + "\n"


def _matches(event: dict[str, Any], **fields: Any) -> bool:
    return all(event.get(key) == value for key, value in fields.items())


def _preserve_origin(events: list[dict[str, Any]], binding: dict[str, Any]) -> None:
    _need(not any(_matches(event, event_type=RECORDED, **binding) and _origin(event) for event in events),
          "use the original registered delivery for this candidate")


def _posted_deliveries(events: list[dict[str, Any]], task: dict[str, Any],
                       binding: dict[str, Any]) -> list[dict[str, Any]]:
    recorded = {event["event_hash"]: event for event in events
                if _matches(event, event_type=RECORDED, bead_id=binding["bead_id"],
                            manual_database_sha256=binding["manual_database_sha256"])}
    posted = []
    for comment in task["comments"]:
        text = comment.get("text") if type(comment) is dict else None
        if type(text) is not str:
            continue
        summary, _, last_line = text.rpartition("\n")
        if last_line.startswith(_RECEIPT_LABEL):
            receipt_hash = last_line.removeprefix(_RECEIPT_LABEL)
            event = recorded.get(receipt_hash)
            if event and artifact_hash(summary) == event.get("manual_summary_sha256"):
                posted.append(recorded.pop(receipt_hash))
    return posted


def _scope(binding: dict[str, Any]) -> dict[str, Any]:
    return {key: binding[key] for key in ("bead_id", "manual_database_sha256")}


def _same_publication(receipt: dict[str, Any], binding: dict[str, Any], origin: dict[str, Any], summary_digest: str) -> bool:
    return _origin(receipt) == origin and _matches(receipt, **binding, manual_summary_sha256=summary_digest)


def _settle_publication(store: host_records.HostRecordStore, state: int, lock: int,
                        events: list[dict[str, Any]], task: dict[str, Any],
                        binding: dict[str, Any], *, retry: tuple[dict[str, Any], str] | None = None
                        ) -> tuple[dict[str, Any] | None, bool]:
    scope = _scope(binding)
    confirmed = {event["manual_delivery_event"] for event in events
                 if _matches(event, event_type=COMMENT_CONFIRMED, **scope)}
    pending = [event for event in events if _matches(event, event_type=RECORDED, delivery_comment_intent=True, **scope)
               and event["event_hash"] not in confirmed]
    _need(len(pending) <= 1, "the Bead has ambiguous delivery publication intents")
    if not pending:
        return None, False
    receipt = pending[0]
    if receipt not in _posted_deliveries(events, task, binding):
        _need(retry is not None and _same_publication(receipt, binding, *retry),
              "the last delivery comment is unconfirmed. Retry the original publication to check its comment")
        return receipt, False
    _append(store, state, lock, event_type=COMMENT_CONFIRMED, **scope, manual_delivery_event=receipt["event_hash"])
    return receipt, True


def _post_comment(store: host_records.HostRecordStore, delivery: Delivery, run_bd: Callable[[list[str]], str],
                  binding: dict[str, Any], comment: str, receipt_hash: str) -> None:
    send_error: OSError | SystemExit | None = None
    try:
        run_bd(["comment", "--", delivery.bead_id, comment])
    except (OSError, SystemExit) as exc:
        # The subprocess may have handed the write to Beads before failing.
        send_error = exc
    try:
        _confirm_comment(store, delivery.task(run_bd), binding, receipt_hash)
    except (OSError, SystemExit, ValueError) as readback_error:
        if send_error is not None:
            raise send_error from readback_error
        raise


def _confirm_comment(store: host_records.HostRecordStore, task: dict[str, Any], binding: dict[str, Any],
                     receipt_hash: str) -> None:
    with store._guarded_state(create=True) as (state, lock):
        events = host_records.read_verified_host_audit(state, store.limits)
        settled, _ = _settle_publication(store, state, lock, events, task, binding)
        _need(settled is not None and settled["event_hash"] == receipt_hash, "the delivery comment intent changed")


def _native_retry(events, task, binding, origin, summary_digest):
    matching = [event for event in events if _matches(event, event_type=RECORDED, **binding, **origin)]
    if not matching:
        return None
    _need(matching[-1]["manual_summary_sha256"] == summary_digest,
          "retry the original registered delivery with the same summary")
    for event in reversed(_posted_deliveries(events, task, binding)):
        if event in matching and event["manual_summary_sha256"] == summary_digest:
            return event
    raise ValueError("the original registered delivery comment is unconfirmed")


def _require_settled_close(events: list[dict[str, Any]], binding: dict[str, Any]) -> None:
    """An acceptance can still close the Bead until its outcome is known."""
    scope = _scope(binding)
    unsettled: set[str] = set()
    for event in events:
        if not _matches(event, **scope):
            continue
        kind = event["event_type"]
        if kind in _DELIVERY_EVENT_FIELDS and not event.get("delivery_close_needs_intent"):
            unsettled.add(event["event_hash"])
        elif kind == CLOSE_INTENT:
            unsettled.add(event["delivery_acceptance_event"])
        elif kind in CLOSURE_ACCEPTANCE_FIELDS:
            unsettled.discard(event.get(CLOSURE_ACCEPTANCE_FIELDS[kind]))
        elif _matches(event, event_type=CLOSE_REFUSED, delivery_close_stage="before-close"):
            unsettled.discard(event.get("delivery_acceptance_event"))
    _need(not unsettled, "the previous delivery close is unconfirmed. Retry the original acceptance to check its close")


def _delivery_receipt(store, task, binding, origin, session, summary_digest):
    with store._guarded_state(create=True) as (state, lock):
        events = host_records._audit_snapshot(state, store.limits)
        receipt, posted = _settle_publication(store, state, lock, events, task, binding, retry=(origin, summary_digest))
        if receipt is not None and _same_publication(receipt, binding, origin, summary_digest):
            if not posted:
                _require_settled_close(events, binding)
            _record_reused_session(store, state, lock, events, receipt, binding, session)
            return receipt, posted
        if origin:
            receipt = _native_retry(events, task, binding, origin, summary_digest)
            if receipt is not None:
                _record_reused_session(store, state, lock, events, receipt, binding, session)
                return receipt, True
        else:
            _preserve_origin(events, binding)
        _require_settled_close(events, binding)
        from .evaluator_delivery import observe_delivery_family

        family = observe_delivery_family(session)
        evidence = {} if family is None else dict(delivery_wrapper_family=family)
        return _append(store, state, lock, event_type=RECORDED, **binding, **origin,
                       manual_delivery_session=session, manual_summary_sha256=summary_digest,
                       delivery_comment_intent=True, **evidence), False


def _record_reused_session(store, state, lock, events, receipt, binding, session):
    if receipt["manual_delivery_session"] == session:
        return
    fields = dict(event_type=PUBLICATION_SESSION, **binding, manual_delivery_event=receipt["event_hash"],
                  manual_delivery_session=session)
    if not any(_matches(event, **fields) for event in events):
        _append(store, state, lock, **fields)


def _delivery_sessions(events, deliveries, event, binding):
    origin = _origin(event)
    if origin:
        originals = [item for item in events if _matches(item, event_type=RECORDED, **binding, **origin)]
    else:
        _preserve_origin(events, binding)
        originals = []
    sessions = [*deliveries, *originals]
    receipts = {item["event_hash"] for item in sessions}
    retries = [item for item in events if item.get("event_type") == PUBLICATION_SESSION
               and item.get("manual_delivery_event") in receipts]
    return [*sessions, *retries]


def _current_delivery(events: list[dict[str, Any]], task: dict[str, Any],
                      binding: dict[str, Any], review: Review) -> dict[str, Any]:
    deliveries = _posted_deliveries(events, task, binding)
    audience = "hand review" if isinstance(review, HandReview) else _EVALUATOR_LABEL
    _need(bool(deliveries), f"no host-recorded delivery comment is available for {audience}")
    event = deliveries[-1]
    _need(_matches(event, **binding), "the reviewed candidate and baseline must match the latest delivery")
    sessions = _delivery_sessions(events, deliveries, event, binding)
    ancestry = review.ancestry if isinstance(review, HandReview) else ()
    _need(not any(_matches(item, **binding) and item.get("manual_delivery_session") in ancestry
                  for item in sessions), "the delivering session cannot accept its own delivery")
    if isinstance(review, EvaluatorReview):
        from .evaluator_delivery import require_delivery_review

        require_delivery_review(event, review.fields)
    return event


def _append(store: host_records.HostRecordStore, state: int, lock: int, **event: Any) -> dict[str, Any]:
    return audit.record_audit_event(event, store.audit_file, _directory_fd=state,
                                    _limits=store.limits, _lock_fd=lock)


def _acceptance(events: list[dict[str, Any]], event: dict[str, Any], review: Review) -> dict[str, Any] | None:
    matches = [entry for entry in events
               if (field := _DELIVERY_EVENT_FIELDS.get(entry.get("event_type"))) is not None
               and entry.get(field) == event["event_hash"]]
    if not matches:
        return None
    _need(len(matches) == 1, "the delivery has ambiguous acceptance receipts")
    accepted = matches[0]
    _need(not any(_matches(entry, event_type=CLOSE_REFUSED, delivery_acceptance_event=accepted["event_hash"],
                           delivery_close_stage="before-close") for entry in events),
          "closure was refused before the close command. Publish and review a new delivery")
    _need(accepted["event_type"] == review.event_type, "the delivery was already consumed by a different acceptance route")
    if isinstance(review, EvaluatorReview):
        _need(accepted.get("evaluator_decision_sha256") == review.fields["evaluator_decision_sha256"],
              "the delivery was already consumed with a different evaluator decision")
    return accepted


def _claim(store: host_records.HostRecordStore, task: dict[str, Any], binding: dict[str, Any],
           review: Review, *, pending_hash: str) -> tuple[dict[str, Any], bool]:
    with store._guarded_state(create=True) as (state, lock):
        events = host_records._audit_snapshot(state, store.limits)
        event = _current_delivery(events, task, binding, review)
        _need(event["event_hash"] == pending_hash, "the delivery changed before acceptance was recorded")
        existing = _acceptance(events, event, review)
        if existing is not None:
            return existing, False
        _require_settled_close(events, binding)
        _need(task.get("status") in _OPEN, "only an open delivered Bead can be accepted")
        if isinstance(review, EvaluatorReview):
            family_source = "observed-delivery-wrapper" if "delivery_wrapper_family" in event else "operator-configured"
            source = dict(evaluator_delivering_family_source=family_source, **binding, **_origin(event))
            return _append(store, state, lock, event_type=EVALUATOR_ACCEPTED, **source, **review.fields,
                           delivery_close_needs_intent=True), True
        reviewer, ancestry, note = review.reviewer, review.ancestry, review.note
        source = dict(manual_delivery_event=event["event_hash"], **binding, **_origin(event))
        accepted = _append(store, state, lock, event_type=ACCEPTED, **source,
                           manual_reviewer=reviewer, manual_review_session=ancestry[0], manual_review_note=note,
                           delivery_close_needs_intent=True)
        return accepted, True


def _confirm_close(store: host_records.HostRecordStore, accepted: dict[str, Any],
                   binding: dict[str, Any]) -> dict[str, Any]:
    evaluator = accepted["event_type"] == EVALUATOR_ACCEPTED
    kind = EVALUATOR_CLOSED if evaluator else CLOSED
    source = {CLOSURE_ACCEPTANCE_FIELDS[kind]: accepted["event_hash"], **binding, **_origin(accepted)}
    if evaluator:
        source["evaluator_decision_sha256"] = accepted["evaluator_decision_sha256"]
    with store._guarded_state(create=True) as (state, lock):
        events = host_records._audit_snapshot(state, store.limits)
        for event in reversed(events):
            if _matches(event, event_type=kind, **source):
                return event
        if evaluator:
            return _append(store, state, lock, event_type=EVALUATOR_CLOSED, **source)
        return _append(store, state, lock, event_type=CLOSED, **source)


def _close(run_bd: Callable[[list[str]], str], bead_id: str, reason: str) -> None:
    try:
        run_bd(["close", "--reason", reason, "--", bead_id])
    except SystemExit:
        # The write may have reached Beads before the subprocess failed.
        pass


def require_closed_readback(run_bd: Callable[[list[str]], str], bead_id: str, reason: str) -> None:
    _require_closed_task(exact_task(run_bd, bead_id), reason)


def _require_closed_task(current: dict[str, Any], reason: str) -> None:
    _need(current.get("status") == "closed" and current.get("close_reason") == reason,
          "acceptance was recorded, but closure is unconfirmed. A retry only checks for the original close")


def accept_delivery(args: argparse.Namespace) -> dict[str, Any]:
    reviewer, ancestry = reviewer_session()
    note = " ".join(args.note.split())
    _need(0 < len(note) <= 240, "enter a review note of 1 to 240 characters")
    with _AcceptanceContext.locked(args) as context:
        _need(context.binding["candidate_sha256"] == args.reviewed_candidate, "the candidate file differs from the reviewed candidate")
        return _settle_delivery(context, HandReview(reviewer, ancestry, note))


def accept_evaluator_delivery(args: argparse.Namespace) -> dict[str, Any]:
    from .evaluator_delivery import review_fields

    with _AcceptanceContext.locked(args) as context:
        fields = review_fields(context.store, context.delivery.database_root, context.binding, args.evaluator_decision)
        result = _settle_delivery(context, EvaluatorReview(fields))
    return dict(**result, acceptance_mode=_EVALUATOR_LABEL, evaluator_decision_sha256=fields["evaluator_decision_sha256"])


def _settle_delivery(context: _AcceptanceContext, review: Review) -> dict[str, Any]:
    delivery, store, run_bd, binding = context.delivery, context.store, context.run_bd, context.binding
    database = binding["manual_database_sha256"]
    task = delivery.task(run_bd)
    with store._guarded_state(create=True) as (state, lock):
        events = host_records.read_verified_host_audit(state, store.limits)
        _settle_publication(store, state, lock, events, task, binding)
    pending = _current_delivery(events, task, binding, review)
    origin = _origin(pending)
    require_origin(store, delivery, origin, database=database)
    from . import accepted_tool_library

    reviewed_tool = accepted_tool_library.review_build(store, delivery, binding, events)
    accepted = _acceptance(events, pending, review)
    if accepted is None:
        delivery.check(task)
        require_closed_prerequisites(run_bd, delivery.bead_id)
        accepted, _ = _claim(store, task, binding, review, pending_hash=pending["event_hash"])
    label = "Manual delivery accepted" if isinstance(review, HandReview) else _EVALUATOR_LABEL
    reason = f"{label} ({accepted['event_hash']})"
    if not _has_close_intent(events, accepted):
        _require_settled_close(events, binding)
        _recheck_close_preconditions(context, accepted, origin)
        _require_current_accepted_delivery(context, accepted, stage="before-close")
        store.record_audit_event(dict(event_type=CLOSE_INTENT, **binding, delivery_acceptance_event=accepted["event_hash"]))
        _close(run_bd, delivery.bead_id, reason)
    closed_task = _require_current_accepted_delivery(context, accepted, stage="readback")
    _require_closed_task(closed_task, reason)
    closure = _confirm_close(store, accepted, binding)
    accepted_tool_library.accept_build(store, delivery, binding, reviewed_tool, accepted, closure)
    return dict(closed=True, **binding, **origin, acceptance_event=accepted["event_hash"],
                closure_event=closure["event_hash"])


def _has_close_intent(events: list[dict[str, Any]], accepted: dict[str, Any]) -> bool:
    return not accepted.get("delivery_close_needs_intent") or any(
        _matches(event, event_type=CLOSE_INTENT, delivery_acceptance_event=accepted["event_hash"]) for event in events)


def _recheck_close_preconditions(context: _AcceptanceContext, accepted: dict[str, Any], origin: dict[str, Any]) -> None:
    delivery = context.delivery
    try:
        require_closed_prerequisites(context.run_bd, delivery.bead_id)
        require_origin(context.store, delivery, origin, database=context.binding["manual_database_sha256"])
        delivery.check(delivery.task(context.run_bd))
    except host_records.HostRecordError:
        raise
    except ValueError:
        _record_close_refusal(context, accepted, stage="before-close", reason="preconditions-changed")
        raise


def _require_current_accepted_delivery(context: _AcceptanceContext, accepted: dict[str, Any], *,
                                       stage: str) -> dict[str, Any]:
    events = context.store.audit_events()
    task = context.delivery.task(context.run_bd)
    deliveries = _posted_deliveries(events, task, context.binding)
    observed = deliveries[-1]["event_hash"] if deliveries else None
    expected = accepted[_DELIVERY_EVENT_FIELDS[accepted["event_type"]]]
    if expected != observed:
        _record_close_refusal(context, accepted, stage=stage, reason="delivery-changed", observed=observed)
        raise ValueError("the delivery changed after acceptance was recorded")
    if stage == "before-close" and task.get("status") not in _OPEN:
        _record_close_refusal(context, accepted, stage=stage, reason="bead-not-open", observed=observed)
        raise ValueError("the Bead is no longer open after acceptance was recorded")
    return task


def _record_close_refusal(context: _AcceptanceContext, accepted: dict[str, Any], *, stage: str, reason: str,
                          observed: str | None = None) -> None:
    context.store.record_audit_event(dict(event_type=CLOSE_REFUSED, **context.binding,
                                          delivery_acceptance_event=accepted["event_hash"],
                                          expected_delivery_event=accepted[_DELIVERY_EVENT_FIELDS[accepted["event_type"]]],
                                          observed_delivery_event=observed, delivery_close_stage=stage,
                                          delivery_close_refusal_reason=reason))
