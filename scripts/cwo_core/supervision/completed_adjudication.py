"""Consume the original designated completion as current adjudication evidence."""
from __future__ import annotations

from dataclasses import asdict
import threading

from .. import adjudication_binding as binding
from .. import adjudication_source as source
from . import registered_review


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _host(host):
    _need(type(host) is registered_review.RegisteredReviewHost, 'The original registered review host is required.')
    return host


def _record_host_source(producer, store):
    """Persist an original immutable HTTP completion, never caller dispatch JSON."""
    from cwo_core.adjudication import dispatch_provenance
    from cwo_core.host_return_intake import record_received_return
    from cwo_core.peer_review_identity import registered_review_model
    producer.current()
    observed = producer.host.observe_completion(producer.completion)
    _need(observed == producer.observed, 'Host source completion identity changed.')
    wire = binding._parse(observed.binding_bytes)
    envelope = wire['envelope']
    identity = dispatch_provenance(binding._parse(producer.dispatch_bytes))
    _need(identity['known'] is True, 'Host source provider provenance is unresolved.')
    provider, model_id = identity['provider_family'], envelope['model']
    registered = registered_review_model(provider, model_id)
    _need(type(registered) is dict, 'Host source model family is not registered.')
    metadata = binding._parse(producer.metadata)
    metadata = {key: value for key, value in metadata.items()
                if key not in ('peer_review_status', 'peer_review_reviewer', 'peer_review_record')}
    metadata['expected_return_language_source'] = 'registered-adjudication-control'
    metadata['source_context'] = asdict(producer.expected)
    if producer.delivery_basis is not None:
        metadata['source_context']['observation_sha256'] = binding._parse(producer.delivery_basis)['observation_sha256']
    fields = dict(dispatch_id=producer.expected.dispatch_id, dispatch_role='executor',
        bead_id=producer.expected.task, executor=producer.expected.executor,
        provider_key=envelope['provider_key'], provider=provider,
        model_family=registered['model_family'], model_id=model_id,
        reasoning_effort=envelope['request_options'].get('reasoning_effort'),
        session_id='http-request-' + binding._sha(observed.ticket.prepared.request_bytes),
        packet_sha256=producer.expected.packet_sha256,
        request_sha256=binding._parse(observed.result_bytes)['request_payload_sha256'],
        evaluation_metadata=metadata)
    prior = store.find('dispatch', dispatch_id=producer.expected.dispatch_id)
    if prior:
        recorded = store.require_dispatch(producer.expected.dispatch_id)
        if recorded.get('stage') == 'observed':
            _need(binding._json({key: recorded.get(key) for key in fields}) == binding._json(fields),
                  'Recorded host dispatch differs from original completion.')
        else:
            store.write_observed_dispatch(producer.expected.dispatch_id,
                prepared_record_sha256=recorded['_record_sha256'],
                observation_sha256=binding._sha(observed.result_bytes),
                **{key: value for key, value in fields.items() if key not in ('dispatch_id', 'dispatch_role')})
    else:
        store.write_dispatch(**fields)
    record_received_return(store, producer.expected.dispatch_id, producer.raw)
    producer.current()


def _completed_adjudicator(host, ticket):
    """Identity comes from the designated original host request, never decision text."""
    from cwo_core.peer_review_identity import registered_review_model
    from cwo_core.policy import load_policy
    observed = host.observe_completion(host.completed(ticket))
    envelope = binding._parse(observed.binding_bytes)['envelope']
    registry = load_policy('provider-registry')
    provider = registry['providers'][envelope['provider_key']]['family']
    model = registered_review_model(provider, envelope['model'])
    _need(type(model) is dict, 'Host adjudication model family is not registered.')
    return dict(provider=provider, model_family=model['model_family'], model_id=envelope['model'],
        reasoning_effort=envelope['request_options'].get('reasoning_effort'),
        dispatch_id=envelope['dispatch_id'],
        session_id='http-request-' + binding._sha(observed.ticket.prepared.request_bytes))


def adjudication_basis(producer, support, reviewer_id):
    producer.current()
    _need(type(reviewer_id) is str and 0 < len(reviewer_id) <= 256,
          'Bootstrap must designate a bounded adjudicator identity.')
    _need(type(support) is tuple and len(support) <= binding.MAX_SUPPORT_FILES,
          'Bootstrap must designate bounded immutable support observations.')
    rows = []
    for item in support:
        _need(type(item) is binding.SupportObservation and type(item.raw) is bytes,
              'Original immutable observed support is required.')
        _need(binding.read_support(producer.root, item.artifact) == item.raw,
              'Designated support changed.')
        rows.append({'artifact': item.artifact, 'artifact_type': 'validation-log',
                     'sha256': binding._sha(item.raw), 'finding_ids': [item.finding_id]})
    return binding._json({'purpose': 'evidence-adjudication', 'context': asdict(producer.expected),
        'return_sha256': binding._sha(producer.raw),
        'evaluation_sha256': producer.evaluation.evaluation_sha256,
        'dispatch_sha256': binding._sha(producer.dispatch_bytes),
        'policy_sha256': binding._sha(producer.evaluation.policy_bytes),
        'return_text': producer.raw.decode('utf-8'),
        'evaluation': binding._parse(producer.evaluation.result_bytes),
        'dispatch': binding._parse(producer.dispatch_bytes),
        'observed_support': [{'artifact': item.artifact, 'text': item.raw.decode('utf-8')} for item in support],
        'supporting_evidence': rows, 'adjudicator': reviewer_id,
        'authority': {'rule': 'synthesis-input-adjudication'}})


def _pin_review(host, ticket, basis):
    _host(host)._registered(ticket)
    request = binding._parse(ticket.prepared.request_bytes)
    required = {'id': 'cwo-bound-review-basis', 'text': basis.decode('utf-8')}
    _need(request['sources'].count(required) == 1,
          'Original designated review request must contain the exact current bound basis.')
    host.designate_review(ticket, basis)


def _decision(host, ticket, basis, keys):
    observed = host.observe_completion(host.completed(ticket))
    host.require_designated_review(ticket, basis)
    request = binding._parse(observed.ticket.prepared.request_bytes)
    _need(request['sources'].count({'id': 'cwo-bound-review-basis', 'text': basis.decode()}) == 1,
          'Original completed review request lost its exact binding.')
    result = binding._parse(observed.result_bytes)
    raw = result['final_content'].encode('utf-8')
    _need(len(raw) <= 65536, 'Actual designated decision exceeds its bound.')
    decision = binding._parse(raw)
    _need(type(decision) is dict and set(decision) == set(keys),
          'Actual designated decision has missing, ambiguous or authority-asserting fields.')
    _need(decision['decision'] in ('accepted', 'accepted-with-changes', 'rejected', 'quarantined'),
          'Actual designated decision is unknown.')
    _need(type(decision['rationale']) is str and 0 < len(decision['rationale'].encode()) <= 4096,
          'Actual designated rationale is missing or too large.')
    return observed, decision


class CompletedAdjudicationControl:
    """Observe a designated actual completed review, then reuse the existing broker."""

    def __init__(self, producer, support, reviewer_id, host, ticket, control_id):
        self.producer, self.support, self.reviewer_id = producer, support, reviewer_id
        self.host, self.ticket, self.control_id = host, ticket, control_id
        self.basis = adjudication_basis(producer, support, reviewer_id)
        _pin_review(host, ticket, self.basis)
        self.owner = None
        self._state = 'open'
        self._refusal = None
        self._refusal_lock = threading.RLock()
        self._producer, self._host, self._ticket = producer, host, ticket
        self._binding = (support, reviewer_id, control_id, self.basis)
        self._acceptance_attempted = False
        self.acceptance_record = None

    def refuse(self, failure):
        """Irreversibly veto this enrollment; this API can never grant use.

        The original current checker and bounded consumers share this one
        open -> refused transition. Restored files or a fresh consumer wrapper
        cannot reset it. Keep the first failure without evaluating its text.
        """
        with self._refusal_lock:
            if self._state != 'refused':
                self._state = 'refused'
                self._refusal = failure

    def claim(self, owner):
        _need(self.owner is None, 'Completed adjudication control is already claimed.')
        self.owner = owner

    def observe(self, owner, control_id):
        _need(owner is self.owner and owner is not None and control_id == self.control_id,
              'Completed adjudication owner/control identity mismatch.')
        return self.current()

    def current(self):
        try:
            self.require_active()
            current = self._current()
            self._persist_completed_acceptance(current)
            return current
        except BaseException as failure:
            self.refuse(failure)
            raise

    def _current(self):
        _need(adjudication_basis(self.producer, self.support, self.reviewer_id) == self.basis,
              'Designated original adjudication basis changed.')
        observed, decision = _decision(self.host, self.ticket, self.basis,
            ('decision', 'rationale', 'finding_ids', 'accepted_excerpt'))
        producer = self.producer
        basis = binding._parse(self.basis)
        record = {'record_type': 'cwo-return-adjudication', 'version': 1,
            **asdict(producer.expected), **decision,
            'adjudication_id': 'review-' + binding._sha(observed.result_bytes),
            'return_sha256': binding._sha(producer.raw),
            'evaluation_sha256': producer.evaluation.evaluation_sha256,
            'adjudicator': basis['adjudicator'], 'authority': basis['authority'],
            'supporting_evidence': basis['supporting_evidence']}
        producer.current()
        self.host.observe_completion(self.host.completed(self.ticket))
        self.require_active()
        return binding.ControlObservation(producer.expected, producer.return_path, producer.dispatch_path,
            producer.raw, producer.dispatch_bytes, producer.evaluation.result_bytes,
            producer.evaluation.policy_bytes, binding._json(record), self.support, producer.metadata,
            binding.observe_boundary_policy(producer.metadata))

    def require_active(self):
        try:
            with self._refusal_lock:
                _need(self._state == 'open', 'Original adjudication refusal is terminal.')
                _need(self.producer is self._producer and self.host is self._host
                      and self.ticket is self._ticket,
                      'Original adjudication producer or completion identity changed.')
                _need((self.support, self.reviewer_id, self.control_id, self.basis) == self._binding,
                      'Original designated adjudication binding changed.')
            self.producer.require_active()
            self.host.require_active_completion(self.ticket)
            with self._refusal_lock:
                _need(self._state == 'open', 'Original adjudication refusal is terminal.')
        except BaseException as failure:
            self.refuse(failure)
            raise

    def record_acceptance(self, *, store=None):
        """Record this original completed CWO decision; held returns still refuse.

        The registered host and designated ticket were pinned before dispatch.
        Worker output cannot replace them with a callable or an approval file.
        """
        from cwo_core.host_acceptance import HostAcceptancePipeline, HostAdjudicationDecision, require_acceptance
        from cwo_core.host_records import configured_store
        from cwo_core.peer_review import pending_evaluation_sha256
        store = configured_store() if store is None else store
        self.require_active()
        selected = store.workspace_database()
        if selected is None:
            return None
        database_identity = selected[1]
        observed = self._current()
        if self.acceptance_record is not None:
            require_acceptance(store, self.acceptance_record, bead_id=self.producer.expected.task,
                return_sha256=binding._sha(self.producer.raw),
                evaluation_sha256=pending_evaluation_sha256(binding._parse(observed.evaluation_bytes)),
                database_identity=database_identity)
            return self._current_acceptance_record(store, selected)
        with self._refusal_lock:
            _need(not self._acceptance_attempted, 'Completed acceptance is already attempted.')
            self._acceptance_attempted = True
        observed = self._current()
        producer = self.producer
        expected = producer.expected
        record = binding._parse(observed.record_bytes)
        _need(record['decision'] == 'accepted', 'Closure requires an unconditional completed acceptance decision.')
        _need(record['finding_ids'] == [] and self.support == (),
              'Unresolved evidence findings must use their qualified clearance pipeline.')

        def decide(evaluation):
            current = self._current()
            _need(current == observed, 'Completed acceptance observation changed during evaluation.')
            expected_evaluation = binding._parse(current.evaluation_bytes)
            differences = sorted(key for key in set(expected_evaluation) | set(evaluation)
                                 if expected_evaluation.get(key) != evaluation.get(key))
            _need(not differences, 'Completed decision concerns another evaluation: ' + ','.join(differences))
            decision = binding._parse(current.record_bytes)
            return HostAdjudicationDecision(decision['decision'], decision['rationale'], self.control_id)

        _record_host_source(producer, store)
        pipeline = HostAcceptancePipeline(decide, store=store,
            adjudication_identity=_completed_adjudicator(self.host, self.ticket))
        metadata = binding._parse(producer.metadata)
        self.acceptance_record = pipeline.accept(producer.raw.decode('utf-8'), bead_id=expected.task,
            dispatch_id=expected.dispatch_id, database_identity=database_identity,
            peer_review_record=metadata.get('peer_review_record'))
        return self._current_acceptance_record(store, selected)

    def _current_acceptance_record(self, store, selected):
        _need(store.require_database_identity(selected[0]) == selected[1],
              'Workspace database changed during completed acceptance.')
        return self.acceptance_record

    def _persist_completed_acceptance(self, current):
        """The existing adjudication consumer records eligible accepted decisions."""
        evaluation = binding._parse(current.evaluation_bytes)
        if (binding._parse(current.record_bytes)['decision'] != 'accepted'
                or evaluation.get('accepted_for_use') is not True):
            return
        self.record_acceptance()

    def source_receipt(self):
        """Original informational SourceReceipt; never a task-risk or execution grant."""
        try:
            current = self.current()
            receipt = source.prepare_source(self.producer.current(), current.context,
                binding._parse(current.record_bytes), self.producer.root, observed_support=self.support)
            if receipt.prepared.errors:
                self.refuse(ValueError('Original source preparation refused.'))
            return receipt
        except BaseException as failure:
            self.refuse(failure)
            raise
