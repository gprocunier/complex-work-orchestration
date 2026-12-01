"""Bind registered tool bytes to independently accepted project deliveries."""
from __future__ import annotations

from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

from . import beads, host_records
from .native_pool_qualification_patch import read_pool_patch_file
from .private_artifact import PrivateDirectory
from .supervision.registered_findings_commands import MAX_TOOL_BYTES

if TYPE_CHECKING:
    from .manual_delivery import Delivery
    from .supervision.registered_pool_approval import ApprovedOrdinaryPool, OrdinaryPoolChild

READY = 'registered_tool_build_ready'
ACCEPTED = 'registered_tool_library_accepted'
RETIRED = 'registered_tool_library_retired'
_SCOPE = ('purpose', 'path', 'self_check', 'argv')


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _sha(data: bytes) -> str:
    return sha256(data).hexdigest()


def _identity(project: Path, database: str, purpose: str | None = None) -> str:
    info = project.stat(follow_symlinks=False)
    return _sha(host_records.encode_host_record_json([str(project), info.st_dev, info.st_ino, database, purpose]))


def _save(directory: PrivateDirectory, name: str, data: bytes) -> None:
    if directory.contains(name) is False:
        directory.write(name, data)
    else:
        _require(directory.read(name, max_bytes=len(data)) == data, 'Original retained tool data changed.')


def _events(store: host_records.HostRecordStore, state: int) -> list[dict]:
    return host_records.read_verified_host_audit(state, store.limits)


def _append(store: host_records.HostRecordStore, state: int, lock: int, event: dict) -> dict:
    from .audit import record_audit_event

    return record_audit_event(event, store.audit_file, _directory_fd=state, _limits=store.limits, _lock_fd=lock)


def _records(store: host_records.HostRecordStore) -> Path:
    return store.state_root / 'accepted-tools'


def _record(directory: PrivateDirectory, event: dict) -> tuple[dict, bytes]:
    digest = host_records.require_host_record_sha256(event['subject_sha256'])
    raw = directory.read(digest + '.json', max_bytes=32_768 + 6 * MAX_TOOL_BYTES)
    _require(_sha(raw) == digest, 'The original tool record changed.')
    record = host_records.decode_host_record_json(raw)
    data = record.pop('source').encode('utf-8')
    _require(0 < len(data) <= MAX_TOOL_BYTES and _sha(data) == record['script_sha256'],
             'The original accepted script bytes changed.')
    return record, data


def retain_build(approved: ApprovedOrdinaryPool, child: OrdinaryPoolChild, observation: dict, terminal_sha256: str) -> str:
    """Capture the original settled writer output before any manual review."""
    from .supervision.registered_pool_approval import ApprovedOrdinaryPool

    _require(type(approved) is ApprovedOrdinaryPool and approved.children.get(child.worker_id) is child,
             'Original registered tool build required.')
    approved.require_current(resolve_database=True)
    host_records.require_host_record_sha256(terminal_sha256)
    path, handoff = child.write_path, child.tool_handoff
    _require(child.new_output and child.tool_run is not None and handoff is not None
             and handoff['path'] == path == observation['path'], 'Original tool build path changed.')
    data = read_pool_patch_file(child.worktree, path, maximum_bytes=MAX_TOOL_BYTES)
    digest = _sha(data)
    _require(digest == observation['content_sha256'], 'Original tool build bytes changed.')
    project, database = approved.project, approved._scope['database']['sha256']
    entity = _identity(project, database)
    record = {**handoff, 'script_sha256': digest, 'build_assignment': child.bead_id,
              'baseline_sha256': child.baseline_sha256, 'approval_sha256': approved.binding_sha256,
              'project_sha256': entity, 'terminal_sha256': terminal_sha256, 'source': data.decode('utf-8')}
    raw = host_records.encode_host_record_json(record)
    subject = _sha(raw)
    store = host_records.configured_store()
    store.require_outside_worker_roots((project, child.worktree))
    with store._guarded_state(create=True) as (state, lock), PrivateDirectory.open(_records(store), create=True) as directory:
        _save(directory, subject + '.json', raw)
        _append(store, state, lock, dict(event_type=READY, bead_id=child.bead_id, subject_sha256=subject,
                                       private_provenance_sha256=entity, manual_database_sha256=database))
    return subject


def review_build(store: host_records.HostRecordStore, delivery: Delivery, binding: dict, events: list[dict]) -> tuple[dict, dict] | None:
    database = binding['manual_database_sha256']
    entity = _identity(delivery.database_root, database)
    rows = [row for row in events if row.get('event_type') == READY
            and row.get('bead_id') == delivery.bead_id and row.get('private_provenance_sha256') == entity]
    if not rows:
        return None
    event = rows[-1]
    with PrivateDirectory.open(_records(store)) as directory:
        record, data = _record(directory, event)
    paths = delivery.candidate['worktree_manifest']
    _require(record['baseline_sha256'] == binding['baseline_sha256'] and len(paths) == 1
             and paths[0].get('path') == record['path'] and paths[0].get('sha256') == record['script_sha256']
             and paths[0].get('type') == 'file' and paths[0].get('size') == len(data),
             'Accept the original tool build candidate, containing exactly the screened script.')
    return event, record


def accept_build(store: host_records.HostRecordStore, delivery: Delivery, binding: dict,
                 reviewed: tuple[dict, dict] | None, acceptance: dict, closure: dict) -> None:
    if reviewed is None:
        return
    from .manual_delivery import CLOSURE_ACCEPTANCE_FIELDS

    prepared, record = reviewed
    entity = _identity(delivery.database_root, binding['manual_database_sha256'], record['purpose'])
    reference = CLOSURE_ACCEPTANCE_FIELDS.get(closure.get('event_type'))
    _require(reference is not None and closure.get(reference) == acceptance['event_hash'],
             'Tool library registration requires the original delivery acceptance and matching closure.')
    scope = {reference: acceptance['event_hash'], 'bead_id': delivery.bead_id, 'subject_sha256': prepared['subject_sha256'],
             'private_provenance_sha256': entity, 'observation_sha256': closure['event_hash'],
             **{key: binding[key] for key in ('candidate_sha256', 'baseline_sha256', 'manual_database_sha256')}}
    with store._guarded_state(create=True) as (state, lock):
        events = _events(store, state)
        _require(prepared in events and acceptance in events and closure in events,
                 'Tool library registration requires the retained build, original acceptance and confirmed closure.')
        if not any(row.get('event_type') == ACCEPTED and row.get('observation_sha256') == closure['event_hash'] for row in events):
            _append(store, state, lock, dict(event_type=ACCEPTED, **scope))


def _tool_closure(closure: dict, registration: dict) -> bool:
    from .manual_delivery import CLOSURE_ACCEPTANCE_FIELDS

    reference = CLOSURE_ACCEPTANCE_FIELDS.get(closure.get('event_type'))
    return (reference is not None and closure.get('event_hash') == registration['observation_sha256']
            and reference in registration and closure.get(reference) == registration[reference]
            and closure.get('candidate_sha256') == registration['candidate_sha256'])


def _selected(store: host_records.HostRecordStore, state: int, project: Path, database: str, purpose: str) -> dict | None:
    entity = _identity(project, database, purpose)
    events = _events(store, state)
    for row in reversed(events):
        if row.get('private_provenance_sha256') != entity:
            continue
        if row.get('event_type') == RETIRED:
            return None
        if row.get('event_type') == ACCEPTED:
            _require(any(_tool_closure(item, row) for item in events), 'Tool library closure evidence changed.')
            return row
    return None


def _capture(project: Path, database: str | None, purpose: str, *, verify: Callable[[dict], None] | None = None) -> tuple[dict, bytes] | None:
    store = host_records.configured_store()
    store.require_outside_worker_roots((project,))
    records = _records(store)
    _require(not records.is_symlink() and not store.state_root.is_symlink(), 'The protected tool store changed.')
    if not records.exists():
        _require(not store.state_root.exists() or store.state_root.is_dir(), 'The protected tool store changed.')
        return None
    if database is None:
        try:
            database = beads.bind_project_beads(project).identity
        except SystemExit as error:
            if 'no_beads_directory' not in str(error):
                raise
            return None
    with store._guarded_state() as (state, _):
        selected = _selected(store, state, project, database, purpose)
        if selected is None:
            return None
        with PrivateDirectory.open(records) as directory:
            record, data = _record(directory, selected)
            _require(record['purpose'] == purpose and record['project_sha256'] == _identity(project, database),
                     'The accepted tool belongs to another project or purpose.')
            record = {**record, 'tool_record_sha256': selected['subject_sha256']}
            if verify is not None:
                _require(read_pool_patch_file(project, record['path'], maximum_bytes=MAX_TOOL_BYTES) == data,
                         'The integrated script changed after acceptance.')
                verify(record)
            return record, data


def lookup_tool(project: Path, purpose: str) -> dict | None:
    observed = _capture(project.resolve(strict=True), None, purpose)
    if observed is None:
        return None
    return {key: observed[0][key] for key in (*_SCOPE, 'result', 'command_count_cap', 'script_sha256', 'build_assignment')}


def _selected_tool(project: Path, database: str, handoff: dict, *, gate: Callable[[], None] | None = None,
                   pinned: bool = False) -> tuple[dict, bytes]:
    def verify(record: dict) -> None:
        _require(all(handoff[key] == record[key] for key in _SCOPE), 'The approved command scope differs from the accepted tool.')
        _require(not pinned or all(handoff.get(key) == record[key] for key in _PINS),
                 'The approved script digest or command scope changed.')
        if gate is not None:
            gate()

    observed = _capture(project, database, handoff['purpose'], verify=verify)
    _require(observed is not None, 'No accepted tool for this project and purpose remains available.')
    return observed


_PINS = ('script_sha256', 'build_assignment', 'tool_record_sha256')


def pin(project: Path, database: str, handoff: dict, *, build_approval: str | None = None) -> dict:
    record, _ = _selected_tool(project, database, handoff)
    _require(build_approval is None or build_approval == record['approval_sha256'],
             'The original paired build must be accepted before its run.')
    return {**handoff, **{key: record[key] for key in _PINS}}


def load(project: Path, database: str, handoff: dict) -> bytes:
    return _selected_tool(project, database, handoff, pinned=True)[1]


def release_if_current(project: Path, database: str, handoff: dict, gate: Callable[[], None]) -> None:
    _selected_tool(project, database, handoff, pinned=True, gate=gate)


def retire(project: Path, purpose: str) -> None:
    from .manual_delivery import reviewer_session

    reviewer, ancestry = reviewer_session()
    project = project.resolve(strict=True)
    database = beads.bind_project_beads(project).identity
    store = host_records.configured_store()
    store.require_outside_worker_roots((project,))
    with store._guarded_state(create=True) as (state, lock):
        row = _selected(store, state, project, database, purpose)
        _require(row is not None, 'No accepted tool for this project and purpose remains available.')
        _append(store, state, lock, dict(event_type=RETIRED, subject_sha256=row['subject_sha256'],
                private_provenance_sha256=row['private_provenance_sha256'], manual_database_sha256=database,
                manual_reviewer=reviewer, manual_review_session=ancestry[0]))
