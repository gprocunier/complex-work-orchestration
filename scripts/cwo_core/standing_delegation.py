"""Immutable standing-delegation evidence and its signed action input."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re

from .native_authority import canonical_authority_sha256 as digest
from .offline_admission_receipt import encode_admission_json, receipt_sha256
from .reasoning_effort import EFFORT_REASONS, REASONING_EFFORTS
from .workspace_capture import worktree_top_level


def _need(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True, slots=True, init=False)
class StandingDelegation:
    """Protected host inputs for one signed operation and frozen delivery baseline.

    Capability observations come from the embedding controller. A caller's task
    supplies only the original admitted text and can never select these inputs.
    """

    baseline_sha256: str
    database_sha256: str
    capability_bytes: bytes
    cache_bytes: bytes
    project: str | None
    project_identity: tuple[int, int, int] | None
    reasoning_bytes: bytes | None

    def __init__(self, *, baseline_sha256, database_sha256, capability_evidence, cache_profile, project=None,
                 codex_reasoning=None):
        _need(type(baseline_sha256) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', baseline_sha256),
              'Standing delegation requires the frozen delivery baseline digest.')
        _need(type(database_sha256) is str and re.fullmatch(r'[0-9a-f]{64}', database_sha256),
              'Standing delegation requires the original Beads database identity.')
        _need(type(capability_evidence) is dict and type(cache_profile) is dict,
              'Standing delegation requires original host capability and cache evidence.')
        object.__setattr__(self, 'baseline_sha256', baseline_sha256)
        object.__setattr__(self, 'database_sha256', database_sha256)
        object.__setattr__(self, 'capability_bytes', encode_admission_json(capability_evidence))
        object.__setattr__(self, 'cache_bytes', encode_admission_json(cache_profile))
        _need(project is None or (type(project) is str and 0 < len(project) <= 4096 and '\0' not in project),
              'Standing delegation requires bounded original project coordinates.')
        object.__setattr__(self, 'project', project)
        object.__setattr__(self, 'project_identity', _project_identity(project) if project is not None else None)
        object.__setattr__(self, 'reasoning_bytes', _reasoning_bytes(codex_reasoning))

    def reasoning_metadata(self):
        return {'codex_reasoning': json.loads(self.reasoning_bytes)} if self.reasoning_bytes is not None else {}

    def approval_scope(self, *, receipt, operation, publication):
        """Return the exact action for a protected operator standing directive."""
        node = json.loads(receipt.selected_node_bytes)
        scope = {'purpose': 'registered-delegation-for-hand-review',
                'native_operation_sha256': digest(operation), 'publication_operation_sha256': digest(publication),
                'admission_sha256': receipt_sha256(receipt),
                'request_sha256': sha256(receipt.request_bytes).hexdigest(),
                'bead_id': node['unit_estimate']['bead_id'], 'database_sha256': self.database_sha256,
                'baseline_sha256': self.baseline_sha256,
                'capability_sha256': sha256(self.capability_bytes).hexdigest(),
                'cache_sha256': sha256(self.cache_bytes).hexdigest(),
                'provider': 'openai', 'disclosure': 'provider-only', 'workspace': operation['workspace'],
                'target': publication['workspace'], 'admission_expires_at': receipt.expires_at}
        if self.project is not None:
            scope.update(project=self.project, project_identity=list(self.project_identity))
        return {**scope, **self.reasoning_metadata()}


def _reasoning_bytes(value):
    if value is None:
        return None
    _need(type(value) is dict and set(value) == {'reasoning_effort', 'reasoning_effort_reason'}
          and value['reasoning_effort'] in tuple(REASONING_EFFORTS)
          and value['reasoning_effort_reason'] in tuple(EFFORT_REASONS),
          'Standing delegation requires a configured reasoning effort and reason.')
    return encode_admission_json(value)


def _project_identity(project):
    path = Path(project)
    _need(path.is_absolute() and worktree_top_level(path) == project,
          'Standing delegation requires the canonical lead project checkout.')
    info = path.stat(follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_mode


def project_checkout(host, standing):
    if standing is None or standing.project is None:
        return host.target
    _need(_project_identity(standing.project) == standing.project_identity,
          'The original lead project changed identity.')
    _need(standing.project_identity[:2] != tuple(host._initial['target_identity']['root'][:2]),
          'An explicit lead project requires a separate immutable native target.')
    return Path(standing.project)
