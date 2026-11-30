"""Run a project tool from its original paired foreground approval."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import sys
from time import monotonic

import registered_contained_pool_host as pool
import registered_contained_pool_preparation as preparation
from cwo_core import accepted_tool_library as library, beads, host_records, manual_delivery
from cwo_core.native_authority import canonical_authority_sha256 as digest
from cwo_core.native_pool_admission import BeadsClaimAdapter
from cwo_core.native_pool_workspace import capture_workspace_snapshot
from cwo_core.private_artifact import PrivateDirectory
from cwo_core.supervision.registered_findings_commands import PinnedTool
from cwo_core.supervision.registered_n1_qualification import managed_login_home, primary_login_homes
from cwo_core.supervision.registered_pool_approval import HOST_TOOL_SCOPE, PoolSignatureCheck, require_follow_up_dispatch
from cwo_core.supervision.registered_pool_containment import run_host_tool
from cwo_core.supervision.registered_worker_login_config import read_pool_worker_login_homes, read_worker_login_home
from cwo_core.worker_findings import FINDINGS_REPORT
from registered_pool_qualification_capability import callback_implementation_sha256

_INTENT = 'tool-run-intent.json'
_RECEIPT = 'tool-run-receipt.json'
_COMPLETE = 'registered_host_tool_completed'
RunBeads = Callable[[list[str]], str]


def _pair(project: Path, envelope: dict, signature: PoolSignatureCheck, store: host_records.HostRecordStore
          ) -> tuple[dict, dict | None, RunBeads, BeadsClaimAdapter]:
    scope, directive = envelope['manifest'], envelope['directive']
    pool._verify(scope, directive, signature, datetime.now().timestamp())
    children = scope['children']
    database = scope['database']['sha256']
    claim = BeadsClaimAdapter(directory=project, database=scope['database']['selector'], actor=pool.actor())
    database_read, run = manual_delivery.project_beads(project)
    pool.require(database_read == database, 'The original Beads database changed.')
    if scope['scope'] == HOST_TOOL_SCOPE:
        row = children[0]
        _check_bead(run, claim, row)
        return row, None, run, claim
    pool.require(len(children) == 1 and children[0].get('new_output') is True
                 and type(children[0].get('tool_run')) is dict, 'Approve the original build and run together.')
    build = children[0]
    if follow_up := build.get('findings_follow_up'):
        require_follow_up_dispatch(store, follow_up, digest(scope))
    paired = build['tool_run']
    bound = library.pin(project, database, build['tool_handoff'], build_approval=digest(scope))
    proposal = {key: paired[key] for key in ('task', 'baseline', 'amendments') if key in paired}
    proposal.update(output_mode=FINDINGS_REPORT, command_count_cap=bound['command_count_cap'],
                    tool_handoff=build['tool_handoff'])
    host = bound['result'] == 'host'
    row = preparation._assignment(project, proposal, run, claim, database, providerless=host)
    pool.require(all(row[key] == paired[key] for key in ('bead_id', 'baseline_sha256', 'bead_projection_sha256'))
                 and row['tool_handoff'] == bound, 'The original paired run Bead or accepted script changed.')
    _check_bead(run, claim, row)
    return row, proposal, run, claim


def _check_bead(run: RunBeads, claim: BeadsClaimAdapter, row: dict) -> None:
    from cwo_core.native_pool_transaction import execution_authoritative_bead_sha256

    manual_delivery.require_closed_prerequisites(run, row['bead_id'])
    pool.require(execution_authoritative_bead_sha256(dict(claim.show_exact(row['bead_id']))) == row['bead_projection_sha256'],
                 'The original run Bead changed.')


def _source(scope: dict) -> Path:
    source = Path(scope['integration_root'])
    pool.require(digest(capture_workspace_snapshot(source)['identity']) == scope['integration_identity_sha256'],
                 'The original clean tool checkout changed.')
    return source


def _protected_login_homes() -> tuple[Path, ...]:
    configured = (*primary_login_homes(), *(managed_login_home(slot) for slot in (1, 2, 3)),
                  read_worker_login_home(), *read_pool_worker_login_homes(required=False))
    return tuple(dict.fromkeys(root.resolve() for root in configured if root is not None))


def _host_run(project: Path, directory: PrivateDirectory, store: host_records.HostRecordStore, envelope: dict,
              raw: bytes, signature: PoolSignatureCheck, row: dict, run: RunBeads, claim: BeadsClaimAdapter) -> dict:
    scope = envelope['manifest']
    bound, database = row['tool_handoff'], scope['database']['sha256']
    tool = PinnedTool(bound, library.load(project, database, bound))
    spec = scope['host_inputs']
    limits = (scope['limits'] if scope['scope'] == HOST_TOOL_SCOPE else scope['children'][0]['tool_run']['limits'])
    login_homes = _protected_login_homes()

    def current() -> None:
        pool._verify(scope, envelope['directive'], signature, datetime.now().timestamp())
        pool.require(directory.read(pool.APPROVAL_FILE, max_bytes=pool.APPROVAL_MAX_BYTES) == raw
                     and pool.directory_identity(directory.path) == scope['root_identity']
                     and scope['project_identity'] == pool.directory_identity(project)
                     and beads.database_identity(Path(scope['database']['storage'])) == database
                     and _protected_login_homes() == login_homes,
                     'The original host tool authority changed.')
        preparation.approved_runtime_pins(spec, ('launcher', 'validator'))

    current()
    pool.require(scope['callback_implementation_sha256'] == callback_implementation_sha256(),
                 'The original host tool implementation changed.')
    directory.write(_INTENT, pool.encode({'approval_sha256': digest(scope), 'tool_handoff': bound}))
    observations = []

    def release(phase: str, gate: Callable[[], None]) -> None:
        current()
        pool.require(scope['database'] == pool.database_coordinates(project)
                     and scope['callback_implementation_sha256'] == callback_implementation_sha256(),
                     'The original host tool authority changed before release.')
        _check_bead(run, claim, row)
        _source(scope)
        directory.write(f'tool-phase-{phase}-intent.json', pool.encode({'script_sha256': bound['script_sha256']}))
        library.release_if_current(project, database, bound, gate)

    result = run_host_tool(worktree=_source(scope), tool=tool, spec=spec, operation_id=scope['pool_id'],
        deadline=monotonic() + min(limits['runtime_seconds'], scope['expires_at'] - datetime.now().timestamp()),
        protected_roots=(project, store.state_root, directory.path, *login_homes), require_current=current, release_gate=release,
        record=lambda stage, details: observations.append({'stage': stage, 'observation': details}))
    _source(scope)
    receipt = pool.encode({'result': result, 'containment': observations})
    directory.write(_RECEIPT, receipt)
    store.record_audit_event(dict(event_type=_COMPLETE, private_provenance_sha256=digest(scope),
                                 subject_sha256=sha256(receipt).hexdigest(), bead_id=row['bead_id'],
                                 manual_database_sha256=database))
    return result


def execute_pair(project: Path, pool_id: str) -> dict:
    project = pool.project_root(project)
    root, store, envelope, raw, signature = pool.read_pool_approval(project, pool_id)
    scope = envelope['manifest']
    with PrivateDirectory.open(root) as directory:
        pool.require(directory.read(pool.APPROVAL_FILE, max_bytes=pool.APPROVAL_MAX_BYTES) == raw
                     and pool.directory_identity(root) == scope['root_identity']
                     and pool.directory_identity(project) == scope['project_identity'], 'The original paired approval changed.')
        if directory.contains(_RECEIPT) is True:
            pool.require(signature() == 'complete-task', 'The original host tool approval changed.')
            saved = directory.read(_RECEIPT, max_bytes=pool.APPROVAL_MAX_BYTES)
            store.require_audit_event(_COMPLETE, private_provenance_sha256=digest(scope), subject_sha256=sha256(saved).hexdigest())
            return manual_delivery.projection(saved.decode(), 'settled host tool receipt')['result']
        row, proposal, run, claim = _pair(project, envelope, signature, store)
        if row['tool_handoff']['result'] == 'host':
            return _host_run(project, directory, store, envelope, raw, signature, row, run, claim)
        paired = scope['children'][0]['tool_run']
        model, effort, tier = paired['selection']
        args = {'epic_id': scope['epic_id'], 'assignments': [proposal], 'model': model, 'effort': effort, 'service_tier': tier}
        with preparation.prepare_pool(project, args, checkout_source=_source(scope), paired_scope=scope) as pending:
            derived = manual_delivery.projection(pending.manifest.decode(), 'paired findings run')
            prepared = derived['children'][0]
            pool.require(prepared['tool_handoff'] == row['tool_handoff']
                         and all(prepared[key] == paired[key] for key in ('baseline_sha256', 'bead_projection_sha256'))
                         and derived['limits'] == paired['limits'] and derived['selection'] == paired['selection']
                         and derived['expires_at'] <= scope['expires_at'], 'The original paired run scope or budget changed.')
            derived['paired_approval'] = [root.name, scope['root_identity'], sha256(raw).hexdigest()]
            pending = replace(pending, manifest=pool.encode(derived))
            directory.write(_INTENT, pool.encode({'approval_sha256': digest(scope), 'pool_id': pending.root.name}))
            request = preparation.retain_approved_pool(pending, envelope['directive']['directive_id'])
        return pool.open_approved_pool(project, pending.root.name).run(manual_delivery.projection(request.read_text(), 'pool request'))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    choices = parser.add_mutually_exclusive_group(required=True)
    choices.add_argument('--build', '--approval', help='Original registered tool approval ID.')
    choices.add_argument('--retire', help='Accepted tool purpose to retire.')
    args = parser.parse_args(argv)
    try:
        if args.retire is not None:
            library.retire(Path.cwd(), args.retire)
        else:
            print(pool.encode(execute_pair(Path.cwd(), args.build)).decode())
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print(f'run-tool: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
