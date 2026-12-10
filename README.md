# Complex Work Orchestration

**Delegate the work. Keep the definition of done.**

Teams expect to know where their code came from and what checked it. As models
write more of it, the reasoning is what goes missing: why it was built this way,
what was ruled out, who decided it was finished. CWO keeps that trail in the
project record while the work happens, so months and many sessions later you can
still say how something was put together and why.

CWO is a Codex skill that brings approved cloud specialists and your own
vLLM-hosted models into a project as reviewers. vLLM serves models through an
endpoint you control. Give reviewers focused questions, check what comes back,
and carry verified findings into the next task or session. You set the outcome
and permissions; one lead agent coordinates the work, and Beads stores tasks and their dependencies.

**No model gets implicit trust.** Check model findings against evidence. The
lead runs with the access granted to its host session. CWO relies on the lead
to honor your scope and approvals. The supervisor host treats registered worker
responses and tool requests as untrusted.

## What CWO does today

[Current status and prerequisites](docs/reference.html#status).

- **Plans before anyone edits.** Prompt Coach defines the result, sizes the job
  and names the questions worth a second opinion. It does not call reviewers or
  authorize implementation.
- **Keeps the project record outside the conversation.** Beads holds tasks,
  dependencies and accepted decisions, so a fresh session can continue after
  compaction or a restart. It is a saved record, not perfect recall.
- **Prepares focused review requests and checks the returns.** CWO builds and
  validates request packets for approved cloud or local reviewers. Managed
  expert reviews carry the registry's required inputs and check sizing against
  the prepared export. For local models, CWO can send the screened request to a
  configured vLLM endpoint after workload admission and evaluate the reply.
  [Dispatch readiness](references/run-readiness.md#dispatch-readiness)
  · [Local model dispatch](references/local-inference.md#dispatch)
  · [Chrome plugin workflow for ChatGPT Pro](references/chatgpt-pro-browser.md).
- **Connects registered single-worker dispatch to hand review.** The installed
  launcher uses Codex's foreground approval for an exact registered assignment.
  The controller retains that approval so `cwo delegate` can deliver the
  validated result and leave it open for an independent reviewer.
  In the advisory supervision path, the lead checks the worker's recorded
  activity while it runs.
- **Keeps delivered work open until it is accepted.** The lead records a
  `pending-acceptance` delivery. A reviewer working by hand can accept and close
  it in one command using the exact candidate digest they reviewed. The Bead's
  [candidate reference](references/run-readiness.md#candidate-identity) can
  share a comment with notes on other lines. Closure requires the current
  posted delivery and requirement baseline, with no open blockers or children.
  An operator can enable AI evaluator acceptance for a specific evaluation project.
  The evaluator can accept a failure report as evidence. Delivery readiness
  depends on checked obligations from the current baseline.
  [Accept a delivery by hand](references/run-readiness.md#accepting-a-delivery-by-hand)
  · [AI evaluator acceptance](references/run-readiness.md#evaluation-acceptance)
  · [Verified closure library for embedding hosts](references/run-readiness.md#verified-closure-library).

The [Limits](#limits) section lists what CWO does not do.
The [checked-command receipt](references/execution-environments.md#checked-command-execution)
reports the scope of its workspace observations and quarantines uncertain process cleanup.

## Which way to work

| Mode | When to use it |
| --- | --- |
| **Architect profile (`cwo-codex`)** | Coordinate delegated work across sessions. Workers make the code edits through CWO's tools, and a separate reviewer accepts the delivery. |
| **Plain Codex with the CWO skill** | Make a quick, hands-on repair in one sitting. For a sized coding task, the [direct lead plan](references/prompt-coach.md#direct-lead-implementation) records why the work fits the current session and keeps independent review and acceptance. |

The [installer](docs/install.html#install) can set up and check the dedicated
worker login. Device sign-in creates private authentication locks. See the
[worker login requirements](references/native-live-route-holds.md#registered-single-worker-production).
For one to three independent file edits or creations, use the approval tool
in the [guided pool walkthrough](#delegate-your-first-file-edits) and run the
returned `cwo delegate-pool` command. Submit the planned assignments for one
cohort together for one approval. Keep the foreground session open for a later
cohort. For a new file, set `new_output: true`
and give the worker one absent path in a directory already in the committed
checkout. For an eligible
assignment with one known text output, the local architect session can ask
for standing approval for `cwo delegate`.
When declining a single assignment or pool in `cwo-codex`, choose **False**,
enter an optional reason and submit the form. The lead can use the reason to
correct the request and ask once more. [Foreground declines](references/native-supervision.md#respond-to-a-foreground-decline).

Use the same pool approval for bounded repository inspection by Luna. Choose
`findings-report` and approve a command count for each worker. The worker
uses bounded, checkout-relative inspection commands, then names the relevant
command and quotes the observed value. Invalid or over-limit citations leave
the affected finding unbacked for review. The host attaches evidence from
verified command results even when another approved read reached the command
or output limit. Cleanup confirms exit and reap on the original process handle,
including when the child's proc links disappear during natural exit or the child
becomes a zombie. The architect reviews the findings against the retained
transcript, escalates material errors and assigns a narrow follow-up for any
remaining gaps. For a matched baseline,
you can explicitly select Sol high for one direct findings assignment with a
recorded reason.
[Read-only findings](references/native-supervision-pools.md#review-read-only-findings) · [Nine-run findings evaluation](references/evaluation-evidence.md#registered-luna-findings-trial)

Use a small Terra-built tool or an accepted script when the answer must cover
every occurrence, version or caller. Use the same workflow for several
dependent commands or repeated parsing. The run checks the exact script and
a known sample before handling project inputs. Let the host return a
direct answer or ask Luna to interpret the output.
[Build and run a tool](references/native-supervision-pools.md#build-and-run-a-tool)

In a repeat on the same fixtures, both fresh builds passed offline checks
and both direct reports were withheld. [Results before and after the Native repair](references/evaluation-evidence.md#findings-and-tool-build-rerun-after-the-native-repair) · [Accepted pins tool follow-up](references/evaluation-evidence.md#accepted-pins-tool-follow-up)
The accepted tools ran on both fixtures, with a verified CI report and matching offline replay.
[Protected tool results](references/evaluation-evidence.md#protected-runs-on-the-accepted-ci-and-pins-tools)

The matched Sol baseline reports per-case coverage, commands, time and usage.
[Luna and Sol comparison](references/evaluation-evidence.md#sol-high-baseline-on-read-only-findings)

From the installed skill, run `python3 scripts/cwo.py models show sol` to inspect
the configured model and reasoning effort for the architect's Sol role. Match
the model, effort and service tier in plain Codex for a like-for-like comparison.
Candidate E is retired.

## Setup

Tested on Linux with Python 3.12 and 3.14. Other operating systems and
interpreter versions are untested. You need an authenticated Codex CLI, Git and
[Beads](https://github.com/gastownhall/beads). Keep three folders separate: the
CWO source checkout, the installed skill and your target project. From the
source checkout, following the
[setup sequence](https://gprocunier.github.io/complex-work-orchestration/get-started.html#install):

```bash
./scripts/install.sh --yes --dry-run
./scripts/install.sh --yes
python3 scripts/check_installed_skill.py --check
```

To opt in to the CWO architect prompt, run these commands from the installed
skill directory reported by the installer:

```bash
python3 scripts/manage_instruction_profile.py install --profile architect
python3 scripts/manage_instruction_profile.py verify --profile architect
```

Start a fresh session in your project:

```bash
cwo-codex -C "$PWD"
```

The profile replaces Codex's base instructions for that session. Its only setting
is `model_instructions_file`. To select the same prompt using your Codex settings,
run `codex --profile cwo-architect -C "$PWD"`. Verify the active settings in the
new session. The CWO skill remains available in ordinary sessions until
disabled or removed. See the [architect prompt reference](references/cwo-system-prompt.md).

CWO does not include model access; your account supplies it and its quota. Local
task records do not mean prompts stay offline. Your configured model provider
receives selected context. Additional outside review is off by default.
Inspect the [redacted and screened packet](references/external-contracting.md#trust-model-and-enforcement-boundary)
before sharing it with an outside reviewer.

### Choose models

Use the defaults at setup or run `python3 scripts/cwo.py models set ROLE MODEL`
from the installed skill. Your choices are stored in your own configuration and
survive upgrades. Run `python3 scripts/cwo.py models check` to see whether
selected Codex models are still eligible. See the [model selection guide](references/native-supervision.md#choose-models-for-roles)
for commands, review roles and migration.

### Upgrading from 0.2.0-dev

See the [upgrade note](references/upgrading-from-0.2.md) for review routes,
custom reviewer profiles and where to find saved audit records and packets.

### Checking a source change

Hosted CI runs the full unit suite on Python 3.12 and 3.14. It also checks
types and enforces a measured coverage floor for selected modules. The
code-health check prevents maintainability regressions and records reductions
in unused names, private imports and validator complexity.
The maintenance runtime and native worker CLI share packet validation in the
core package.
The registered transport and strict frame decoder also have core owners.
Both app-server transports use the same startup preparation and response binding checks.
The app-server transport owns the original single-worker and pool receivers and
their RPC registry. The signed factories and artifact publisher keep their flat
approval paths. Renew approvals bound to earlier installed source digests.
See [CI validation](references/ci-validation.md) for the check scope and local commands.

## Delegate your first file edits

Start with a committed Git project with Beads initialized and two independent
changes to existing text files. Configure one dedicated worker login
per assignment. If setup reports a stock sign-in lock with mode `0644`, run
the command it prints and retry setup. [Pool setup](references/native-supervision-pools.md#start-an-approved-cohort)

From the project root in a local interactive terminal, start the installed launcher.

```bash
cwo-codex -C "$PWD"
```

In the session, give the architect the change and acceptance checks for each
file. For example, ask it to update an existing hostname parser to normalize
ASCII DNS names and distinguish empty labels from labels over 63 characters.
In a separate existing port parser, ask it to support inclusive port ranges
while keeping decimal strings and rejecting reversed or out-of-range values.
Ask it to record the checks in separate Beads under one epic
and prepare a Terra pool with one existing file assigned to each worker. The
architect uses `cwo-delegation.authorize_pool` to open the approval form.

Check the tasks, file scope, worker role and effort, provider disclosure and
shared allowance in the form. If you approve it, run the command the tool returns from the same
project root. The command uses the installed skill and the private request
path. Here, `CWO` is the installed skill directory and `pool_request` is
the returned path.

```bash
python3 "$CWO/scripts/cwo.py" delegate-pool --pool-request "$pool_request"
```

After the pool reports success, its Beads are in progress and unassigned for
review. Have the lead check the worker outputs, integrate the scoped changes and
record each candidate as `pending-acceptance`. From a separate foreground
terminal, review the exact candidate and its acceptance checks before closing
the Bead.
[Delivery and independent acceptance](references/native-supervision-pools.md#review-and-accept-the-deliveries)

## Example: one project across two fresh sessions

On October 15, 2026, before the architect prompt replaced Candidate E, two
named-profile sessions worked on the practice project, a small Python program
that checks server names and port numbers:

1. The first session repaired only the validator, saved its accepted decision
   about boolean ports in Beads, and created a terminal-command task that
   depends on the validator. The six original validator tests passed.
2. The second session read the project files, `HANDOFF.md` and Beads, checked
   the accepted validator behavior before editing, then added the command and
   five subprocess tests. All eleven project tests passed in an independent run.

Limits of this record: one configured Linux host and one existing account; not
a novice study, benchmark or cost claim. An offline rehearsal of the revised
walkthrough used a fresh project and the authored solution to verify the
current setup, validator acceptance and the CLI's `pending-acceptance`
delivery. [Read both records](examples/first-project/VALIDATION.md)
or [try the guided practice example](https://gprocunier.github.io/complex-work-orchestration/get-started.html).

## Plan across models, then supervise the work

One lead coordinates approved cloud and open-weight contributors, compares their
findings and keeps acceptance decisions connected to the project. Neither a
public-cloud model nor a model you run yourself is a trusted authority: useful
contributions still need evidence checks and permitted access.

[![CWO's connected model ecosystem and planning layers](docs/illustrations/connected-ecosystem.svg)](https://gprocunier.github.io/complex-work-orchestration/#ecosystem)

[Explore the interactive architecture and zero-trust Review note](https://gprocunier.github.io/complex-work-orchestration/#ecosystem).
The logos show model options, not endorsements or a qualification matrix.

CWO sizes the assignment before choosing a model. The architect model plans and
reviews, the coding model builds, and the tool model runs approved commands and
extracts facts. The host handles exact work such as building diffs and attaching
evidence. For a repeatable procedure, the coding model can build a checked tool
and hand it over for future runs. A person can review the exact delivery against
the requirements and record their acceptance.
[Model-choice flow](docs/explanation.html#why-model-choice)

Registered single-worker and contained pool approvals show the selected role
and effort and bind the exact configured model. The provider registry classifies
host Codex as `host-internal`. See the [current assignments and escalation
path](docs/reference.html#model-choice), the [model-role
policy](policy/model-roles.yaml) and the [evidence behind these
choices](references/model-roles-and-second-opinions.md#why-cwo-chooses-models-by-task).
For consequential decisions, [ask for a second opinion from another model
family](docs/reference.html#second-opinions).

Users with Daybreak Blue access may add the optional `cyber_fallback` role and
mark authorized security work in a private file outside the lead and worker
write roots. A structured provider refusal can then make one fully charged
fallback attempt. Unmarked work and every other failure keep their normal path.
Parallel work requires independent tasks, separate write ownership and an
approved, qualified environment.

On five difficulty-screened coding tasks, plain Luna cleared 5 of 10 scored
cells, plain Sol cleared 10 and CWO cleared 9. The comparison records frozen
checks, blind review, supplemental catches, approval time and known usage.
[Harder coding comparison](references/evaluation-evidence.md#harder-coding-comparison)

The long-horizon comparison uses a shared Python and SQLite starter to track
delivery, recovery after fresh starts, and operator handoff. The LH-01 redesign
adds an execution contract and offline evidence checks. Qualification and
scored results are pending.
[Public starter](evaluation/long-horizon-service-consumption/README.md) · [Evaluation record](references/evaluation-evidence.md#long-horizon-service-consumption-comparison)

In nine room-booking runs, every sealed candidate passed the public and hidden
checks. The three CWO leads held acceptance after ordinary pool readiness
excluded their assignments and no independently reviewed candidate was
available. The six plain-fanout leads accepted their candidates. Five of
those runs accessed the installed CWO distribution. [Configured-role coding comparison](references/evaluation-evidence.md#configured-role-coding-comparison)

In a follow-up workshop coding exercise, all six plain-fanout leads accepted
correct candidates from isolated sessions. The registered two-worker route
stopped before approval on the configured login roster, and all three CWO
leads held acceptance. Two held candidates passed every check. [Isolated workshop coding comparison](references/evaluation-evidence.md#isolated-workshop-coding-comparison)

The contained room-booking follow-up recorded six correct acceptances in
isolated plain fanout. The registered pool started six workers across three
cohorts and retained no settled writer outputs. All three CWO leads held
acceptance. [Contained room-booking pool follow-up](references/evaluation-evidence.md#contained-room-booking-pool-follow-up)

The later CWO-only room-booking rerun recorded six bounded writer attempts and
zero settled receipts after the patch guidance update. All six retained diffs
failed offline replay against the approved source. [CWO-only rerun](references/evaluation-evidence.md#cwo-only-room-booking-rerun)

With numbered source, two of six Luna writes settled in one cohort. The
integrated candidate passed all seven checks and exact independent review.
Four patches failed hunk-count validation. [Numbered-source rerun](references/evaluation-evidence.md#room-booking-rerun-with-numbered-source)

With whole-file output and Terra coding assignments, all six writes settled.
All three integrated candidates passed seven checks and exact independent
review. [Whole-file rerun](references/evaluation-evidence.md#room-booking-rerun-with-whole-file-output)

After the measured cutoffs, the operator accepted all nine whole-file
deliveries and all three numbered-source B2 deliveries. CWO recorded a verified
closure for each delivery. [Operator acceptance](references/evaluation-evidence.md#post-cutoff-operator-acceptance)

Luna high also settled all six writes with whole-file output. Independent
review identified an empty-booking defect outside the frozen checks. A
replay found it in six of seven passing candidates. [Three-way comparison](references/evaluation-evidence.md#room-booking-comparison-with-luna-whole-file-output)

Operator acceptance closed five Luna whole-file deliveries after the measured
cutoff. Four remain held due to the empty-booking defect. [Luna whole-file operator acceptance](references/evaluation-evidence.md#luna-whole-file-operator-acceptance)

Two earlier development comparisons used Sol for leads and workers in both workflows.
The workshop run measured decisions, elapsed time and token use. The paired
print-preview runs also measured what a fresh session retained and how long
it took to verify a corrected proof. [Workshop handoff](references/evaluation-evidence.md#workshop-handoff-comparison) · [Interrupted handoff](references/evaluation-evidence.md#interrupted-print-preview-comparison)

[![CWO delegation, fanout, live supervision and acceptance flow](docs/illustrations/supervised-delegation.svg)](https://gprocunier.github.io/complex-work-orchestration/#supervised-execution)

[Read the delegation guide](https://gprocunier.github.io/complex-work-orchestration/native-supervision.html).
The registered single-worker route uses an original signed workflow with
explicit OpenAI disclosure consent and a dedicated worker login. The host
checks the selected model, software, workspace and tool profile. Its app
server has provider-only network access. After the protected controller retains
the approval, run `cwo delegate` from the project checkout to send the exact
eligible assignment and post a bound delivery for hand acceptance. The host
fences pending server-request replies before reporting a transport failure. See the
[configured host and single-worker requirements](references/native-live-route-holds.md#standing-approved-delegation).
The [single-worker host qualification](references/native-live-route-holds.md#registered-single-worker-host-qualification)
selects its model and effort from the configured worker role.

The [registered contained pool](references/native-supervision-pools.md)
runs two or three preapproved, independent assignments on one trusted host.
The same approval workflow runs one file assignment using the configured
single-worker login. The host prepares sizing, tool scope and the allowance
before it presents the assignments for approval.
Each app server sees a read-only checkout and reaches only the model provider.
The host rechecks an append-only worker rollout within the approved runtime
until it can verify the callback against a stable boundary.
The registered writer can create one approved new file or apply a checked
patch to one existing assigned file in its checkout. A worker-authored new
file can contain up to 8 KiB of UTF-8 text. New registered patch
approvals default to whole-file output. The host sends up to 8 KiB of
screened source from the approved starting file. The worker returns the
complete updated text, up to 64 KiB, and the host derives the unified diff
from the exact approved source. In explicit `unified-diff` mode, you can
approve a line range in one existing file up to 64 KiB. The worker sees
only the screened selection, up to 8 KiB, and can change that range.
Use `section-replacements` to approve one or more Python functions, classes
or line ranges in a larger existing file. The worker receives the selected
sections and bounded read-only context, then returns complete replacements
for the approved sections. The host builds the diff and preserves all other
bytes. [Section edits](references/native-supervision-pools.md#edit-sections-of-a-large-file)
The pool report includes patch refusals, rollout archive status and token
usage for each started worker. Provider usage records must identify the worker's
original turn unambiguously. After a repeated response ID, the report keeps
verified counters from before the repeat and marks the worker's usage incomplete.
This also applies when a record could belong to the original turn and names an
already observed response, including when `threadId` or `turnId` supplies a
matching identity.
If terminal usage is missing or an archived counter regresses, the report shows
any verified lower bound and the reason usage is incomplete.
If a hard stop or deadline interrupted the worker, the report includes that cause.

The offline ordinary withdrawal preview runs a modified client against a
synthetic provider. The trusted embedding caller must bind the modified
client's executable pin at launch. The ordinary published CLI launches without
this binding, so the controller cannot advertise an ordinary withdrawal.
The modified client seals admission and reports terminal receipts. The
controller gives admitted requests bounded grace and reports verified usage as
drained. When the closed request roster shows no generation, a zero total
requires matching zero counters from the original client and archive.
For an eligible preview worker, `cwo delegate-pool --pool-request PATH
--withdraw-worker CHILD` queues withdrawal using the original execute request.
The scheduler keeps reading replies while the seal acknowledgement is pending.
An already released writer settles before grace begins.
If withdrawal removes the selected callback before the cohort passes the
writer overlap gate, writer effects stay blocked and any existing debit on
that callback stays pending for reconciliation. The controller archives the
selected worker, then contains the remaining cohort. Once the cohort has
passed the overlap gate, peers can finish under their original debits.
[Contained pool execution](references/native-supervision-pools.md#contained-pool-execution)

When the host must contain the pool, it closes effect authority and revokes all
worker provider connections before waiting for the writer lock, collecting
archives or cleaning up individual workers.
When a protected fault stops the cohort, it also revokes those connections
before sending the first worker interrupt request.
Each worker uses a separate configured login. A three-worker qualification can
use the existing dedicated logins as a complete roster. The host accounts for
execution and any concurrency calibration against the approved allowance. The
calibration polls recheck append-only rollout growth before interrupting workers.
Renew worker and pool approvals after an upgrade changes their installed source
bindings. The private pool calibration receipt breaks down lease release when
close exceeds its certified limit. [Pool calibration](references/native-supervision-pools.md#start-an-approved-cohort)

The native app-server integration supports Codex CLI 0.163.0 and later releases
that provide the required protocol capabilities. CWO checks the installed CLI's
stable and experimental schemas and names any required capability it cannot
verify. Registered pool callbacks accept the Codex CLI 0.174.0 result format
hint and use the existing `contentItems` reply shape. See the
[Codex protocol compatibility reference](references/codex-protocol-capability-matrix.md).

The selected general `constrained-integrity` profile remains unqualified.
Confidential operation remains unsupported.

### Plan your task with Prompt Coach

Start with [Prompt Coach](https://gprocunier.github.io/complex-work-orchestration/prompt-coach.html)
to define the result, size the whole job and decide which questions need another
model. The lead drafts a plan; approved reviewers provide separate second
opinions; synthesis turns supported findings into plan changes before execution.
The [planning example](https://gprocunier.github.io/complex-work-orchestration/model-synthesis.html#planning-example)
shows a retry plan revised after two illustrative reviews. Use the
[offline synthesis report](references/zero-trust-consensus.md#invocation-boundary)
to combine your own evaluated critic returns and compare explicit claims. The
lead still adjudicates each return and resolves material disagreement.
[Return screening](references/external-contracting.md#return-screening) flags
instructions and unsupported claims, and rejects malformed structured evidence
before it can be used.

## Keep project memory beyond the conversation

Long conversations are compacted: earlier messages are summarized to fit the
model's working context. A fresh session may not have the earlier conversation
at all. CWO keeps the project record outside that context rather than relying on
a model to remember the whole job.

**Beads is the task database CWO uses for durable project memory.** It stores
tasks and dependencies; CWO uses task notes and linked records for accepted
decisions, open questions and the permitted next action. Code, tests, saved
reports and the handoff remain in project files.

Run project-facing commands from your target project, using the installed CWO
script path when needed. CWO binds task lookups, work-graph changes and
continuation to the project's Beads database. If it cannot resolve the
database, the command stops and reports the problem.

[![How CWO saves project state and recovers after compaction](docs/diagrams/durable-recovery.svg)](https://gprocunier.github.io/complex-work-orchestration/#durable-memory)

After compaction or a restart, CWO reads the relevant records, checks the current
checkout and remaining limits, and continues only permitted work. Accepted work
is retained; a stopped attempt is not silently restarted. Missing or stale
records need investigation. The diagram illustrates the workflow, not a new
compaction trial.

Use `cwo continue --record-run` to save the current gate and resume hint for an
epic. Use `cwo analyze` to check saved plan artifacts for disagreements before
implementation or handoff. [Commands and examples](references/run-readiness.md#saved-continuation-and-plan-analysis)

[What to save and how to recover](https://gprocunier.github.io/complex-work-orchestration/beads-memory.html#compaction).
Local records are not remote backup; shared recovery needs separately configured
and verified synchronization.

Convergence reports count corrective passes separately from productive calls
and accepted artifacts. First-pass rates use recorded first acceptance
attempts. [Convergence replay](references/run-readiness.md#projection-rules)

## Match coordination to the task

A small edit may need one lead and focused validation. Add saved dependencies,
specialist reviews, supervised delegation and handoffs when later work depends
on earlier decisions or another session must continue the project. Assignments,
records, specialist calls and repeated checks consume time and model quota.

- **Narrow fix:** one Bead created with `bd create`, worked in the lead's
  thread.
- **Tight chain:** `python3 scripts/scaffold_workgraph.py --title "<goal>"
  --description "<scope>" --scaffold-size tight`. It drops optional specialist
  review lanes only; required evaluation, peer review, editorial gates, publish
  sanitization, risk-required experts and named architecture critics stay.
- **Full graph:** the same command without `--scaffold-size`, for broad, risky,
  multi-lane, reviewed or release-sensitive work.

Add `--architecture-design` when the architect should record a design package
before implementation. The package starts with the current system and caller
experience, then records alternatives and rollout decisions.
[Architecture design](references/architecture-design.md)

Both graph sizes put implementation and docs before validation and the other
final checks, and the wrap-up report and handoff after the last of them. No
smaller scaffold tier is available: `--scaffold-size` accepts only `full` and
`tight`, and a request that asks for a "minimal scaffold" gets the tight chain.
[Scaffold sizes](references/prompt-coach.md#scaffold-size).

Using fewer coordination steps does not remove the need for access limits and
evidence checks. Check the lead's work even on small tasks.

Codex already plans, edits, uses tools and can delegate. Beads stores task state.
CWO connects them through project instructions, saved decisions, evidence checks
and supervised delegation on supported routes. Some safeguards are code. Others
are instructions. The lead session uses the host's tool permissions and sandbox.

## Limits

- **Older supervision checks are advisory.** The lead invokes them to classify
  the worker's recorded activity. Helper gates refuse when they are invoked and
  their inputs fail.
- **Boundaries depend on the entry point.** The lead uses its host sandbox
  and approval policy. Codex `--yolo` disables those checks for the lead.
  Registered single-worker execution uses the verified provider-only app-server
  namespace and separate networkless command and validator namespaces.
  Direct shell commands and browser actions outside the CWO helpers are
  governed by the host's own permissions.
- **Protected approvals and review evidence use a separate host principal.**
  Managed contractor exports check the host's approval for the assignment and
  destination. Protected synthesis uses the operator's selected panel and
  original host-captured dispatch evidence. Other same-account records remain
  subject to the lead's host permissions.
  [Threat model](references/security-threat-model.md#trust-on-the-supervisor-host)
- **Approved ChatGPT Pro reviews can run unattended.** The architect uses
  `@Chrome` in the paired profile from Codex CLI or the ChatGPT desktop app.
  [Chrome plugin workflow](references/chatgpt-pro-browser.md)
- **Local calls require opt-in and a configured endpoint.**
  `dispatch_work.py --execute-local` requires original host workload admission
  and records the result as advisory evidence for review and adjudication.
- **Adding task text can only keep or raise routed risk** when the other
  inputs stay fixed. The router keeps risk evidence from earlier text
  prefixes, including text passed as a single string. Routine edits with no
  risk evidence can still route low.
  [Routing risk details](references/prompt-coach.md#routing-risk)
- **`route_work.py --json` shows the decision and up to three matches per ranking.**
  Try `python3 scripts/route_work.py --json "Correct typos in the project README"`.
  Use `--detail` for all rankings, policy details and synthesis. Add
  `--include-catalog` for complete expert and executor catalog records.
  [Routing JSON](references/prompt-coach.md#routing-json)
- **Disabled in this version:** raw native launch,
  ordinary productive pool plans passed to the standalone launcher, live campaigns, and
  risk narrowing (`--risk-scope` and `--risk-evidence-dir`
  are refused).
- **Retired native record versions are refused.** Use the recorded Git
  revision and digest to inspect published historical records.
  [Native record versions](references/native-supervision.md)
- **The activation preview is offline.** It supports key generation,
  preparation, approval and dry-run validation.
  The live preview and standalone native callback calibration are retired.
  The activation claim and ledger writers are retired. The ledger remains readable.
  Tests build their fixed activation traces from a source fixture.
  Tests also keep the synthetic profile-input server and selection helpers in test support.
  [Native supervision pools](references/native-supervision-pools.md#temporary-audited-tool-boundary)
- **Worker tool-surface capture and maintenance observation are retired.** The
  maintenance checker verifies unexpired observations using the exact issuing
  control image and original session file.
  [Archived producers and observation verification](references/native-live-route-holds.md#archived-tool-surface-and-maintenance-observation-producers)
- **Verified successful closure is a library route for embedding hosts.** It
  requires the original dispatch, exact baseline and candidate, current policy,
  setup database identity and single-use host acceptance from an adjudicator
  separated from the executor, with all required clearances and no open blockers
  or children. Host records provide integrity within the host trust boundary;
  an unrestricted same-user writer can mint or replace them. The shipped review
  host producer remains held by `QUALIFIED_REVIEW_INVOCATION_AVAILABLE`.
- **Cleanup detects and prunes by default.** The CLI supplies no controller
  capability, so termination requests report `termination-unavailable`.
  Explicit in-process callers may supply the original controller's opaque
  capability for owned termination. A retained pidfd identifies one process
  lifetime; the controller capability supplies authority to use it. Registry
  records, argv matches and copied or serialized receipt fields grant no
  signalling authority. Retained process checks and Linux cleanup issuance
  share one owner. Writable records provide no hostile-writer protection,
  and one pidfd does not contain descendants. Experimental atomic child
  creation is qualified on Linux x86-64 with glibc 2.40+ and required kernel
  support. Unsupported interfaces or lifecycle profiles refuse without a
  fallback that opens a handle from the PID later.
- **Records are evidence, not proof of origin.** Content digests and packet
  `attestation` values identify exact bytes; they do not authenticate who
  produced them. The configured host audit checks retained events, links, a
  private head checkpoint and ordered segment seals. History inconsistent with
  that retained checkpoint refuses verification. Custom legacy diagnostic logs
  lack that checkpoint. A same-account writer can erase the state or rewrite
  and rehash the chain and checkpoint; neither path authenticates the operator
  or has an external anchor.
  Ordinary audit writes and explicit quarantine use the same host writer.
  See [host record quarantine](references/host-record-quarantine.md).
- **More models do not mean better answers.** Different models may contribute
  useful findings, but agreement is not validation, and a local reviewer does
  not make a cloud session offline. Structured cross-return comparison runs
  only when explicitly invoked.

The [claims register](references/claims-register.md) maps each safety claim to
its mechanism and limit. [Understand these limits](https://gprocunier.github.io/complex-work-orchestration/explanation.html).

## Glossary

- **Lead:** the main Codex session running CWO. It plans, coordinates and
  records decisions, and its work needs checks too.
- **Worker:** a delegated session given one bounded assignment. A native worker
  is another Codex agent. Supervision is required: the lead must invoke the
  cooperative checks that classify a worker's recorded activity.
- **Reviewer:** a cloud or local model asked a focused question. Its return is
  evidence for the lead, not a decision.
- **Bead:** one task record in Beads (the `bd` command), with its dependencies,
  notes and closure record.
- **Scaffold:** the linked set of Beads that `scaffold_workgraph.py` creates for
  a job (the tight chain or the full graph).
- **Route:** the classification `route_work.py` assigns, such as `in-thread`,
  `internal-worker`, `local-worker` or `external-contract`. It sets required reviews and gates; it
  does not grant permission to dispatch.
- **Adjudication:** the lead's recorded decision on a return after evaluation,
  for example to accept it, accept it with changes or reject it.
- **Acceptance:** verified agreement that delivered work meets the recorded
  requirements. `pending-acceptance` means delivered and not yet accepted.
- **Operator continuation packet:** the handoff block every closeout includes,
  from `templates/operator-handoff-packet.md`.
- **Model roles** include Sol for leadership, adjudication and coding escalation,
  Astra for second opinions, Luna for tool calls and parsing, and
  Terra for code writing and interface, visual and computer-use work.
  Spark appears in historical records.

## More detail

<a id="put-specialist-findings-to-work"></a>
<a id="preserve-the-project-requirements-when-work-changes"></a>
<a id="inspect-the-implementation-and-recorded-work"></a>

- [Reviews, requirements and recorded work](references/reviews-and-requirements.md):
  local reviewers, disagreement, unchanged evaluation requirements, failed
  attempts, component tests and recorded examples. Former sections [Put specialist
  findings to work](references/reviews-and-requirements.md#put-specialist-findings-to-work),
  [Preserve the project requirements when work changes](references/reviews-and-requirements.md#preserve-the-project-requirements-when-work-changes),
  and [Check examples against their evidence](references/reviews-and-requirements.md#check-examples-against-their-evidence)
  are now in this reference.
- [Use CWO on your project](https://gprocunier.github.io/complex-work-orchestration/workflows.html#operator)
  and [Reference and troubleshooting](https://gprocunier.github.io/complex-work-orchestration/reference.html)
  for the exact installation, update, policy and recovery instructions.
- [Security policy](SECURITY.md) · [Threat model](references/security-threat-model.md)
  · [Documentation maintenance](CONTRIBUTING.md).

Use **Search** in the [documentation site](https://gprocunier.github.io/complex-work-orchestration/)
to find section links by topic or technical term.

<a id="status-and-detailed-controls"></a>

## Status

CWO is a development-stage public skill package. See [VERSION](VERSION) and
[CHANGELOG](CHANGELOG.md); neither implies a Git tag or a deployed site version.
Historical Spark records do not approve new dispatches. The registered
contained pool requires original admission and fresh callback evidence on the
same host. Outside review, local models and alternate agent tools are optional,
and each needs its own access, permission and availability checks.

Code is licensed under [GPL-3.0](LICENSE). Passing local checks does not authorize
committing, pushing, deployment or changing a live skill installation.
