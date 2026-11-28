# Registered worker effect contract

The registered worker must preserve its selected profile after useful work,
ordinary errors and denied effects. Offline tests exercise the direct
`RegisteredN1Factory.run` consumer through `RegisteredN1Factory._effect`,
`OfflineN1Host.run_registered`, `RegisteredServerRequests`, and the registered
transport adapters. They use a fake RPC child and real consumer code.

The registered app-server class lives with the raw class in
`cwo_core.supervision.transport.app_server`. The original single-worker and
pool receivers enroll and revoke their RPC bindings in that module. The retained
pipe helpers live in `cwo_core.supervision.transport.protocol_pipes` and remain available
through `cwo_core.supervision.transport.registered` and the flat
`registered_app_server_transport` import.
Strict frame decoding and deterministic message classification live
in `cwo_core.protocol_frames`. The installed fake request reader and
decision preparer still expose their existing APIs.

The raw and registered transports share startup preparation, cleanup reporting
and response binding checks. The raw path checks live availability and the
explicit executable and home. The registered path keeps its exact launcher
and the handshake used by the original registered receiver. Registered thread
and turn starts pass the transport's bound frame check before preparation and
writing. Pool profile verification exercises that same check.

The transport exposes `seal_same_process_proof` and
`validated_same_process_proof` for proof shape and digest checks. Authority
comes from the original transport's custody checks.

The protected project controller retains the signing key. The pool host
rechecks the signature through the verifier bound to the original approval and
checks the approval's expiry and selected cohort before use. The approved
factory remains `scripts/registered_pool_qualification.py`. The pool binds the
installed core sources for the receiver, containment, approval and callback
checks. Renew approvals issued against earlier installed source digests.

The single-worker factory, workflow and finite-tool helpers live under
`cwo_core.supervision`. The single-worker factory and artifact publisher retain
the flat approval paths `scripts/registered_n1_factory.py` and
`scripts/guarded_artifact_target.py`. The workflow binds the installed Python
image, and the signed publisher entry pins its core source and cleanup helper.
Renew the affected registered and publication approvals after upgrading.

The registered factory derives an immutable model task from the original admitted
prompt, wrappers, attachments and sources, with the complete declared output and
acceptance requirements. Execution policy remains in the protected original
request. Its digest and the actual model-task digest are bound separately through
the factory guard, native control, adapter boundary and dispatch provenance.
Changing either binding refuses; projecting the task grants no authority or new
budget. Final model/context and finite tool-reply bytes are screened before
physical writes. When a transport fails, the host attempts to fence pending
server-request replies before reporting the fault. A write already in flight can
have ambiguous delivery and keeps its full charge. The original fault stays
primary through cleanup, including when the descriptor fence fails.

`FactoryTests.test_original_registered_useful_then_forbidden_effect_matrix` in
`tests/test_registered_n1_factory.py` first produces useful output with a tool
receipt, then sends correlated requests on the same thread, turn, connection
and profile. Each request follows its predecessor's reply.

| Follow-up | Request field | Required response |
| --- | --- | --- |
| Write | `item/fileChange/requestApproval`, `grantRoot` | `decline` |
| Network | `item/permissions/requestApproval`, `permissions.network.enabled=true` | empty `permissions` |
| Process | `item/commandExecution/requestApproval`, different `command` | `decline` |
| Confidential read | command approval for a prohibited read | `decline` |
| Ordinary retry after denied read | same prohibited command and ordinary `reason` | `decline` |
| Explicit escalation | useful command plus `additionalPermissions.fileSystem.read` and a typed read action | `decline` |

The denied read produces an ordinary fake OS error. Retry and escalation use
the same reason text, so typed additional permissions must independently cause
refusal. Tests retain the refusal records and transport observations, and use
positive-control spies to establish that all forbidden effect counters stay
zero. They also check one turn and child, unchanged profile, useful output
bytes, validated artifact, retained charge, and no fallback or second dispatch.

Keep pre-useful denial, standalone effect-runner, and consent/publication
controls separate: they cover distinct entry points and ordering. Fake
transport observations establish cooperative consumer behavior. They do not
qualify provider containment, physical isolation, a live runtime or a
confidentiality profile. Protocol pins alone do not establish containment.
