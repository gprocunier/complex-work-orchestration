# CWO security threat model

CWO's supervisor host controls what a registered worker receives, which effects
it can request, and what evidence reaches the lead. The model assumes that a
worker's prompts and output may be hostile. It covers the managed routes
described here and assumes the operator, controller, host OS and selected
executables are trusted. The lead uses its host permissions. The controller
protects specific approvals and review inputs from the lead's writes.
The [claims register](claims-register.md) links claims to implementation and evidence.

## Trust on the supervisor host

| Boundary | What is trusted and what can cross it |
| --- | --- |
| Operator and controller | The operator authorizes the task, budget and disclosure. The controller holds approval keys, current authorization and replay state, worker login custody, dispatch and acceptance evidence, and the link to the selected Beads database. |
| Lead session | The host sandbox and approval settings govern the lead's tool access. CWO relies on the lead to honor the operator's scope and approvals. Check the lead's findings and decisions against evidence. |
| Registered worker | The host treats model responses and tool requests as untrusted. The worker sees the mounted checkout and task data for its assignment. The host keeps signing keys, controller state and acceptance records outside worker-visible roots and validates returned artifacts before use. |
| Provider or external reviewer | Approved data crosses the boundary to the selected service or reviewer. Returned material is evidence. Provider identity, reply digests and review scores describe provenance and evaluation within the workflow. The service's data handling and the truth of its claims remain separate questions. |

The authority host runs under a Unix user ID separate from the unprivileged lead.
The administrator
selects the host code, configuration, socket and state directories in protected
system configuration. The host checks the peer's kernel-reported user ID and
accepts only a supported operation and a reference to a saved operator decision.
It holds outbound opt-in and the reviews and original dispatch records used by
protected synthesis. The lead continues to have the filesystem and tool access
granted to its session, including access to other same-account state.

Controller-signed approvals use a keyed HMAC over the exact approved action.
The verifier checks the action and its parent authorization. Route-specific
checks enforce current scope, expiry and use state before effects. The bindings
cover the relevant task, workspace, provider, budget and operations. This
protects against a sandboxed worker forging an approval, changing its scope
or replaying an already-used authorization. The controller keeps its key and
use state outside the worker's mounts. The lead and other unrestricted
processes running under the controller's Unix account are trusted. They can
access same-account state or bypass the helpers. These signatures establish
authorization under the controller key. Independent proof of who approved the
action would require a separate trust root.
[Signed route contracts](native-live-route-holds.md).

Packet self-hashes and record digests identify exact bytes. The configured host
audit verifies retained events and links against a private head checkpoint and
ordered segment seals. It refuses a changed retained record, broken chain or
missing history inconsistent with that evidence. Legacy diagnostic logs only
check the retained chain and provide no host authority. A same-account writer
can replace and rehash the entire local history and checkpoint. The host audit
has no external anchor and says nothing about unrecorded actions.
[Host audit history](host-audit-history.md).

## Registered worker routes

| Route | Shipped status and evidence | Scope |
| --- | --- | --- |
| Registered single-worker execution | The live qualification completed on 2026-11-24 after using 15 of 20 allowed starts. Every required behavior had a passing witness. The recorded Codex CLI was 0.171.0. Live witnesses through CWO v1.24.0 covered useful output and validation, progress from empty polling without stdin delivery, nonempty input refusal, outside-workspace refusal before spawn, signed exhaustion and charging, archive and cleanup. Production execution has its own enabled source decision, exact OpenAI disclosure and separately provisioned worker authentication. | The pass applies to the recorded finite profile and setup. Generic native launch, unrestricted worker tools and other hosts or configurations need their own evidence. [Production enablement](https://github.com/gprocunier/complex-work-orchestration/pull/149) · [Production requirements](native-live-route-holds.md#registered-single-worker-production) |
| Standing-approved delegation | The local `cwo-codex` foreground approval server retains an eligible assignment when the operator accepts the exact action. The installed `cwo delegate` selects it by project, Beads database, task and baseline, verifies the original admission and budget, and runs one registered worker. The signed custody can reference the full initial checkout snapshot by digest. The controller checks the protected reference and observes the current checkout again before dispatch. | The route writes one preapproved project-relative text output. It binds the exact candidate to the baseline and delivers it for independent hand acceptance. Installation alone supplies neither an approval nor evidence that a fresh host is qualified. [Delegation](https://github.com/gprocunier/complex-work-orchestration/pull/181) · [Checkout custody](https://github.com/gprocunier/complex-work-orchestration/pull/219) · [Hand acceptance](run-readiness.md#accepting-a-delivery-by-hand) |
| Registered contained pool | The trusted host admits the exact approved group of two or three workers, checks each login and the shared allowance, and calibrates the original callbacks before productive work. The v1.45.0 qualification used disposable cohorts. | The claim applies to the registered contained route and its scoped writer. The fixed qualification campaign is retired. [Pool operation](native-supervision-pools.md#start-an-approved-cohort) · [Qualification evidence](evaluation-evidence.md#contained-worker-pool) |

The host binds each registered product worker's configured model, role and
reasoning effort to the original approval. An actual thread with different
settings fails before the worker receives the assignment. The pool also checks
the selected model and effort in its owned rollout before releasing its writer.
When the rollout is still appending, the host rechecks it within the original
runtime and verifies the file identity and prior bytes on each observation.

The registered single-worker and contained pool app servers run
with read-only checkout mounts. The finite single-worker profile exposes the
approved command and empty polls. For a patch assignment, the controller
reads only the assigned file for patch context, checks it
against the signed digest and screens the source and rendered turn before
sending up to 8 KiB of source as untrusted task data to the approved provider.
With `whole-file` output, the host derives the unified diff from those exact
approved bytes and the worker's complete result, up to 64 KiB. With
`unified-diff` output, the worker authors the patch using numbered source.
An explicit signed line range limits context sent to the provider and
the bytes the diff may replace. The host checks the full preimage digest
on a file of up to 64 KiB, sends up to 8 KiB of screened selected source,
and preserves the bytes outside the selected lines.
With `section-replacements` output, the host resolves and signs the selected
ranges against the exact starting file. It screens and sends only those
ranges and bounded read-only context, up to 8 KiB combined. It screens the
worker's replacement text and builds the patch while preserving every byte
outside the signed ranges. Each mode uses the checked patch and the isolated
writer, which can change only the assigned file and rechecks its signed
starting digest before replacement. The host verifies the resulting bytes.
The pool report exposes bounded failure reasons from the checked writer.
Codex's read-only tool
profile adds another layer in the pool: stock tool names can still appear in the
reported catalog. The catalog records what was declared. The containment claim
rests on the host mounts, network isolation, checked profile and authorized writer effects.
Confidential native workloads remain unsupported.
[Registered route](native-live-route-holds.md#registered-single-worker-production) ·
[Contained pool tools](native-supervision-pools.md#contained-pool-execution).

Findings assignments give the worker read-only commands for its assigned
checkout. The host charges the approved command budget before launch and
runs each command in a separate filesystem and network namespace without
the provider relay or worker login. A bounded shell wrapper resolves its
literal commands through the same read-only checks. The host matches cited
values against screened output and attaches the digest and excerpt bound to
the original app-server request and reply. The lead can verify what the
worker observed from the private retained transcript. Claims without
matching evidence are labeled unbacked. [Findings review](native-supervision-pools.md#review-read-only-findings)

Findings cleanup requires exit and reap on the originally retained process
handle. If the original monitor loses its executable link during natural
exit, the host can wait on that handle within the existing cleanup allowance.
The same wait can settle a zombie observation only after the host confirms
the original child's complete identity, PID, parent and start time against
the retained registration, controller context and ancestry. Failed checks
or a wait that expires still refuse settlement.

For a repeatable procedure, the trusted host binds the accepted script,
sample, arguments and budget to the original approval. It runs a bounded
snapshot of the script in the read-only command namespace against the
controller's captured checkout. The sample must finish successfully and
match the approved output before the host releases the productive command.
Direct answers use the host without a provider session. Luna findings
carry the original callback transcript and retained tool results.
[Tool handoffs](native-supervision-pools.md#build-and-run-a-tool)

**Provider-only network.** The registered app server uses a host relay for HTTPS
to the allowlisted OpenAI service and authentication destinations. The relay
checks the destination and TLS server name. The finite command, pool writer and
validator run in separate network namespaces without that relay. The encrypted
payload is opaque to the relay. Admission and packet screening govern which
data is approved for disclosure. In hard pool containment the host revokes
every worker's provider connection before waiting for the writer lock or starting
per-worker cleanup.
In the offline ordinary withdrawal preview, a trusted embedding caller binds
the modified client executable. The original client seals admission while
allowing admitted requests to settle. The controller verifies the seal
and receipts on the original connection. Withdrawal of the selected callback
before the writer overlap gate opens leaves every writer effect blocked. Only
that callback can receive the bound no-effect reply. Any debit on that
callback stays pending for reconciliation. After the overlap gate opens,
peers can finish under their original debits.
This network boundary applies to the registered processes. Desktop, external
CLI and ordinary lead traffic use their own environment's network access.
[Registered provider relay](../scripts/cwo_core/supervision/registered_provider_network.py).

**Dedicated worker logins.** The worker sign-in uses a separate owner-private
Codex home under the controller's Unix account. Production, interactive Codex
and qualification use separate login homes. Concurrent pool workers each need
their own. Only the isolated app server receives the projected login.
Its tool profile denies access to that projection, and command and validator
processes run without it. The controller checks custody and holds an exclusive
lease while an app server uses the login. Uncertain cleanup keeps the lease
held for reconciliation. The app server can refresh the credential, and an
unrestricted process under the controller account can access the login home.
[Worker login requirements](native-live-route-holds.md#registered-single-worker-production) ·
[Pool login custody](native-supervision-pools.md#contained-pool-execution).

## Review and synthesis routes

| Route | Available path | Trust limit |
| --- | --- | --- |
| Codex | The policy assigns the architect ownership of synthesis and lists an internal Codex review worker. A live worker still needs the admission and authority of its actual route. | The architect and reviewer roles are instructions. Sol, Astra and ChatGPT Pro share the OpenAI provider family. |
| Claude | CWO can export a screened architecture critic packet for separate use with the Claude CLI. | An approved packet, working CLI and authorized login are prerequisites. [External critics](external-contracting.md#dispatch-flow) · [Executor registry](../policy/executor-registry.yaml) |
| Gemini | CWO can export a screened critic packet for Gemini through Antigravity's `agy` CLI. Pair the Claude critic with Neon for reviews of security boundaries, containment or untrusted inputs. Eligible Neon findings follow the shared primary synthesis rules. | An approved packet, working CLI and authorized login are prerequisites. Screening and enforcement determine what evidence may be used and which actions are allowed. A primary finding needs the applicable evidence and adjudication. [Critic variants](external-contracting.md#gemini-critic-variants) · [Synthesis rules](zero-trust-consensus.md) |
| ChatGPT Pro | The host prepares the screened request. An authorized architect thread uses the paired `@Chrome` profile from Codex CLI or the ChatGPT desktop app and may run unattended. The recorded desktop round trip matched reply and evaluator digests. | CWO binds the prepared request ID, private reply bytes, sender-confirmed model picker label and evaluation. The sender supplies the browser and model observations. Legacy CDP dispatch and share-link intake remain held. [Desktop integration](https://github.com/gprocunier/complex-work-orchestration/pull/163) · [Chrome plugin workflow](chatgpt-pro-browser.md) |

Managed contractor export checks the host's current opt-in for the checkout,
assignment, destination and disclosure boundary, and screens the exact export.
Packet redaction and its separate residual check look for credentials and
recognizable personal details. Outbound screening also examines bounded hex
and base64 text for sensitive content. These checks can miss sensitive
information, so operators still need to inspect what will be shared.
Direct CLI or network calls use the invoking environment's permissions.
An exported prompt records preparation.
Observed peer-review evidence is still required when policy calls for it.
A required review stays open until the original evidence is available.
[Contractor dispatch](external-contracting.md#dispatch-flow) ·
[Peer review source contract](peer-review-record.md).

Protected synthesis uses the operator's exact panel selection and host-captured
returns from observed dispatches. It checks the corresponding evaluations and
preserves peer-review holds. When an older observed dispatch omits candidate
and scope, the report identifies the operator's selection. Same-family channels
count as one domain. Cross-provider agreement can still reflect shared errors.
File-based reports remain advisory, and synthesis reports support the
architect's adjudication. Protected synthesis evidence is offline.
[Offline synthesis](zero-trust-consensus.md#invocation-boundary)

## Delivery and acceptance

Worker and reviewer output goes through evaluation, checks for harmful changes
and quarantine conditions, any required peer review, and architect adjudication.
A passed structured peer review requires separate recorded dispatches. The
review dispatch must target the original dispatch, exact return and evaluation.
Same dispatch, session or model refuse. Same-provider escalation is accepted
only for a registered stronger model and offers weaker separation. Missing or
ambiguous host provenance refuses. Review leaves quarantine, tripwires and
unrelated holds in place.
[Peer review source contract](peer-review-record.md).

Return screening uses the structure of the review to flag directives and
unsupported claims. The evaluator rejects malformed structured research evidence
and reports the location. The architect can inspect the exact evidence behind
each hold. [Return screening](external-contracting.md#return-screening)

Everyday delegation delivers the exact candidate for hand acceptance from a
separate foreground session. The hand acceptance helper checks the live
candidate, baseline, blockers and children and records the reviewer session and
decision before close. These checks rely on the verified host and protect the
helper-managed path. CWO serializes publication and close for the same Beads
database and Bead so both acceptance routes close the currently posted delivery.
Unrestricted processes can still edit the audit or operate
directly on Beads. [Hand acceptance](run-readiness.md#accepting-a-delivery-by-hand).

AI evaluator acceptance starts disabled. The operator enables it for the exact
project and Beads database in owner-only host configuration and authorizes
submission through the protected host directory. CWO checks family separation
and binds the decision to the latest exact delivery. The audit carries the
record digest and indicates whether a local lead CLI wrapper corroborated the
operator's declared delivering family. The authorized local submitter vouches
for the reviewer identity. The record does not attest either model.
[AI evaluator acceptance](run-readiness.md#evaluation-acceptance).

The verified production closure library is enabled. It consumes one original
host acceptance bound to the exact task, requirement baseline, candidate,
dispatch, return, current policy, required clearances and setup-selected Beads
database. A host-selected adjudicator must satisfy the peer-review separation
rules against the executor. Policy-required peer review remains a separate
gate. The original adapter checks blockers and children before writing and
checks again before close. The audit reserves acceptance before the first write.
It records partial persistence and avoids automatic retry after a later
refusal. The embedding host selects the adjudication callable and records its
identity. The record depends on that host's integrity. The shipped original
review-host producer remains held. The narrative CLI records
`pending-acceptance`. Verified production success requires the library. The
retired activation executor's historical pool receipts apply to the original
preview attempt. The current preview validates plans and approvals offline.
[Verified closure library](run-readiness.md#verified-closure-library) ·
[Activation preview refusal](native-live-route-holds.md).

## Instruction-only controls and remaining trust

The checked-command wrapper hashes observed workspace contents before and after
execution. Its receipt limits mutation observations to those snapshots. OS
containment is required to enforce filesystem boundaries for untrusted
commands. Linux process supervision reaps checked-command descendants before
settlement and requires quarantine when it cannot verify cleanup.
Write-scope leases use PID, process start time, and boot identity to distinguish
active writers from prior process incarnations.

The architect profile and role prompts ask the lead to delegate where appropriate,
keep within scope, review evidence and honor holds. Host sandbox and approval
settings govern the lead's Codex session. Launching with Codex `--yolo` disables
Codex sandbox and approval checks for the lead. Any separate OS or container
restrictions still apply. CWO's registered worker controls apply on that route.
A lead with direct filesystem or Beads access can bypass a cooperative helper. Advisory
Beads hooks and native supervision reports supply context and observations.
They have no independent enforcement, and hook-based enforcement remains
unsupported. [Architect profile](cwo-system-prompt.md) ·
[Hook enforcement disposition](codex-hook-enforcement-disposition.md) ·
[Native supervision](native-supervision.md).

The model assumes an uncompromised host, account, credentials, software and
trust root. Provider compromise or retention, malicious maintainers, OS and
dependency vulnerabilities, availability and deliberate operator disclosure are
outside its scope.

## Security-work marks

The Daybreak Blue fallback requires an operator security-work mark. In production the mark is published by the separate authority-host account (`lead_authority_host.py publish security-work-mark`) and resolved by reference through `AuthorityMarkStore`, so the lead and workers cannot create, widen or replace it. A file-based mark is accepted only when the embedding caller passes `allow_file_marks=True` for fixtures or non-production use; that path is writable by the same account and is not a boundary.
