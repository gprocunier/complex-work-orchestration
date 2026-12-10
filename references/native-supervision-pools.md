# Native Supervision Pools

A registered contained pool lets one trusted host supervise two or three
workers on independent, approved assignments. The same approval workflow
also runs a single worker on one approved file creation or edit. Each app server
has a read-only checkout, a dedicated worker login and provider-only
connectivity. Only the registered writer may put the approved bytes in its
assigned worker checkout. Assignment preparation, integration and publication
remain separate steps.
Start with [the delegation guide](../docs/native-supervision.html).

The live containment record on CWO v1.45.0 used stock Codex CLI 0.172.0,
`gpt-6.2-sol`, xhigh effort and the default tier for that development
measurement. Product defaults come from the [model role policy](../policy/model-roles.yaml).
Use `cwo models list` to inspect the effective selections.
[Configure models](native-supervision.md#choose-models-for-roles)
It passed both cohort widths,
shared accounting, cleanup and isolation of an individual writer failure after
the cohort had proved and charged its pending calls. Earlier cohort-wide
refusals contain every affected worker. Tool declarations are recorded as
observations. The host checks its Codex CLI for the protocol capabilities
required from version 0.163.0 onward. Registered callbacks accept the 0.174.0
result format hint while retaining the original `contentItems` reply format.
Confidential operation is unsupported.
See the [protocol compatibility and qualification evidence](codex-protocol-capability-matrix.md).

Current routing selects the exact qualified worker for the assignment. Historical
Spark receipts apply only to their recorded contracts and cannot approve new dispatch.
Here, **admission** means the trusted host has approved this exact group to run; a
**receipt** records what a check or execution observed. A receipt alone is not
permission to launch.

Direct execution of a v1 pool contract returns
`legacy-pool-execution-retired` before invoking callbacks, acquiring leases,
or persisting state. Use `supervise_native_pool.py validate` and `status` to
inspect existing v1 artifacts. A trusted host dispatches an admitted v2 pool
through `run_admitted_native_pool` with the original reservation and one-use
capability. The launcher replays preflight and commits a dispatch receipt
before the coordinator invokes worker callbacks.
The launcher and coordinator live in `cwo_core.native_pool`. The existing
`cwo_core.native_pool_admitted` import still resolves to the same launcher.
The qualification stage owns issuance of its runtime selection and admission.

The retired serial host and retry executor are archived in
[v1.46.0](https://github.com/gprocunier/complex-work-orchestration/tree/v1.46.0).
The read-only `RegisteredNativePoolHost.status()` and `observe_retry()` interfaces
authenticate the original signed records against their protected configuration
and exact source image. Use the matching release to inspect earlier receipts.

## Threat Model And Claim Boundaries

Assets are worker-session identities, nonces, control turns, state files,
worktree paths, budgets, capability evidence, and the audit journal. The
trusted host/control plane is the authority; workers, packet inputs, adapters,
and same-user processes are potentially hostile inputs. The trust boundary is
the host process and its verifier/ledger versus those inputs.

Admission, exact attestation, capability consumption, containment callbacks,
and path/workspace checks constrain input-to-effect paths. The append-only
journal is tamper-evident against ordinary append-path or post-write editing
that does not control its storage owner or hash-chain inputs. It does not
protect against a privileged same-user writer, a compromised host/control
plane, or deletion of the evidence store. Immutable wording applies only to
the frozen contract and binding semantics after rendering; it is not a claim
that the underlying filesystem or a privileged operator is immutable.

Capability tokens are process-local authority and are not portable RBAC
credentials. Model agreement, receipts, and consensus are evidence for review,
not authorization or proof. Suspected disclosure or boundary failure follows
the repository [security policy](../SECURITY.md), with the affected evidence
preserved and architect/operator adjudication recorded before remediation.

## What This Is

This reference is for operators deciding whether to use CWO's concurrent native
worker supervision. Start with [Native Worker Supervision](native-supervision.md)
for the registered single-worker contract. A concurrent pool contract lets one trusted
host control a fixed cohort of already-created native worker supervisors within
the policy ceiling; it does not make packet construction, precommit, critics,
integration, retry, replay, or
publication concurrent.

Every delegated native worker is supervised. The single-worker contract is the
default. The registered two- and three-worker route requires a fixed approved
cohort, individual write ownership and a fresh callback capability from the
same host. The canonical policy ceiling is three workers.
Start with the [Native Supervision guide](https://gprocunier.github.io/complex-work-orchestration/native-supervision.html#concurrency-preview)
and review the [deferred hardening](#experimental-status-and-deferred-hardening).

The public contract is deliberately small:

- One worker is the default and preserves single-worker behavior.
- Every concurrent pool requires `--enable-concurrency` and a fresh trusted adapter
  capability receipt from the same live host process.
- The policy field `released_max_active_workers` and the hard ceiling are both
  three. These are contract limits, not live availability. N>=4 is not
  represented by the current operative contract and is rejected.
- Capacity above the policy hard ceiling, capacity above the released ceiling,
  threads, hot admission, replacement children, and a second coordinator are
  rejected.
- The cohort, worker sessions, nonces, control turns, state files, worktree
  identities, target paths, aggregate allowance, scheduler, and capability
  evidence are immutable after contract rendering.
- The operative ceiling is read from
  `native_supervision_pool.capacity.released_max_active_workers`. Increasing it
  requires an explicit operator activation; structural support alone is not an
  operative release.

## Start an approved cohort

For one file assignment, use the existing single-worker login. To configure
that login, run `python3 scripts/setup_delegation.py` from the installed skill
directory and complete device sign-in. Add `--worker-home` with a path to use
a custom directory.

For two or three assignments, configure a separate existing dedicated login
home for each pool slot. To create a new login home, run
`python3 scripts/setup_delegation.py --worker-home` with that path and complete
device sign-in. This also selects that home for single-worker delegation.
All homes must meet the [worker login requirements](native-live-route-holds.md#registered-single-worker-production),
including mode `0600` for any authentication lock.

```bash
python3 scripts/setup_delegation.py \
  --pool-worker-home ~/.cwo-pool-worker-a \
  --pool-worker-home ~/.cwo-pool-worker-b
```

Stock Codex sign-in can leave a lock with mode `0644`. If setup prints a
`chmod 600` command for that lock, run it and retry the same pool setup command.

For a three-worker qualification using the existing dedicated qualification
logins, list `~/.cwo-qual-codex`, `~/.cwo-qual-codex-2` and
`~/.cwo-qual-codex-3` in that order. These homes require the original
private qualification campaign journal and a signed three-worker approval.
The controller holds each historical slot lease alongside its ordinary login
inode lease until it confirms cleanup. Keep the primary and ambient Codex
homes separate from all three.

Open an ordinary local interactive terminal at the root of the original
project checkout, with Beads initialized and the starting files committed.
Use the installed launcher to open the foreground approval tool.

```bash
cwo-codex -C "$PWD"
```

Ask the architect to prepare one to three independent assignments under one
epic. Use a ready, unassigned Bead with a
recorded [requirement baseline](run-readiness.md#requirement-baselines) for each
assignment and distinct project-relative paths for file creations and edits. The host
derives work plans and the allowance before showing the approval. The lead calls
`cwo-delegation.authorize_pool` with `epic_id` and the ordered `assignments`.
For one worker, pass one worker-authored file or findings assignment in `assignments`. Each
assignment supplies `task`, the `baseline` JSON path, any `amendments` in the
order applied, and its output scope. The host creates the worker checkouts.

The form chooses Terra medium for code-writing assignments and Luna high for
tool and parsing assignments. The optional per-assignment `work_kind` clarifies
the expected work. The pool uses one role, exact model and effort for the
whole cohort and any concurrency calibration. Submit separate cohorts when assignments
require different roles. Use the selected model in any explicit work plan.
If you supply a `model`, use the exact configured ID. Set `effort` and
`escalation_reason` for an explicit worker escalation. The service tier defaults to
`default`. The host checks the app-server settings and rollout for the same
selection and records it in `worker_selection` in the final report.

For worker-authored output, set `output_path` to one relative path such as
`src/check.py` in the assigned checkout. The path
can be at most 240 characters. Each component can be at most 128 characters
and starts with an ASCII letter or digit, followed by ASCII letters, digits,
dots, underscores or hyphens. Supply the task and baseline as usual.

| Assignment output | Fields to supply | Worker result |
| --- | --- | --- |
| Whole-file edit (default) | Omit `output_text`. Omit `output_mode` or set it to `whole-file`. | Send the complete updated text in `content`, up to 64 KiB of UTF-8. The assigned path comes from the approval. |
| Unified-diff edit | Set `output_mode` to `unified-diff` and omit `output_text`. Optionally set `source_range` on one existing file. | Send a patch in `diff`, up to 8 KiB, for a resulting file of up to 64 KiB. |
| Section edit | Set `output_mode` to `section-replacements` and supply `sections` on one existing file. Omit `output_text` and `source_range`. | Send the complete replacement text for every assigned section in `sections`, up to 64 KiB of UTF-8 in total. |
| Worker-authored file creation | Set `new_output: true` and supply an absent `output_path` under a parent directory in the committed checkout. Omit `output_text` and tool fields. | Send the complete new text in `content`, from 1 to 8 KiB of UTF-8 bytes. |
| Fixed-text file creation | In a concurrent cohort, supply the exact `output_text` and a fresh `output_path`. | Request creation of the file with the approved text. |
| Read-only findings | Set `output_mode` to `findings-report` and `command_count_cap` to an integer from 1 to 12. Choose `review_mode: lead` or `review_mode: hand`. Omit file output fields. | Submit a structured report of up to 16 KiB with claims, confidence and references to observed command results. The host attaches evidence. |

For each edit mode, the host binds the starting file's digest into the
approval and includes up to 8 KiB of screened source in the worker turn.
The cohort approval covers disclosure of that source to the model provider.
A full-file patch approval starts from at most 8 KiB. The host refuses a
file whose bytes have changed since approval.
For whole-file output, the host derives and checks the unified diff against
the exact approved source. Complete updated text can be empty when the edit
truncates a nonempty file. Returning the original bytes is refused.

In `unified-diff` mode with the full starting file, the turn labels every
source line with its original line number, including blank lines. Use the labels to place each
hunk and copy only the source after the label into context or removed lines.
To scope a patch, set `source_range` to an object such as
`{"start_line": 120, "end_line": 155}`. Lines are one-based and inclusive.
The approval shows the path and range. The full starting file may be up to
64 KiB and the selected UTF-8 source may be up to 8 KiB. In the worker turn,
the excerpt's first line is numbered 1. Hunks use those excerpt-relative
line numbers. The host checks the whole starting file digest and applies
the patch to the selected lines, including insertions immediately before
or after them. The rest of the file keeps its original bytes.

The diff string requires a final line feed. For patch parsing and output
screening refusals, the host captures a bounded reason before shutting down
the app server. After cleanup, find the `transport-failed` entry in the
worker's `host.observations` under `validation.worker_observations` in the
pool report.

Review the ordered tasks, file scope, OpenAI disclosure, model, effort,
service tier, allowance and expiry in Codex's foreground approval form.
Put the planned assignments for one cohort in the same `authorize_pool` call.
One approval covers that ordered list, including calibration and productive
work. Keep the same `cwo-codex` foreground session open for any later cohort.
Submit a new request when a later assignment, checkout revision, or scope
changes. After approval, the tool returns a private pool request path and a
copyable command with the resolved interpreter and installed skill paths.
Run it from the same project checkout.
The equivalent command below uses `CWO` for the installed skill directory and
`pool_request` for that private request path.

```bash
python3 "$CWO/scripts/cwo.py" delegate-pool --pool-request "$pool_request"
```

Add `--validate-only` to check the request and retained project authority before
execution. The controller checks the configured worker logins before admission.
A signed one-worker file or findings request reserves one productive session and skips
concurrency calibration. A two- or three-worker pool calibrates its callbacks
under the approved shared allowance before productive work can start.
Calibration waits for each original worker's durable turn context before
requesting an interrupt. If a rollout grows during a read or ends in a partial
record, the next calibration poll checks that the same file preserves every
previously observed byte. Polls continue for all workers within the signed
deadline. A replacement, rewritten prefix, or early terminal ends calibration.
Within one signed pool invocation, workers using the same verified executable
reuse its offline schema check. Each launch still verifies the executable and
keeps its own login, session, callback checks and cleanup evidence.
A calibration close overrun records the total close and lease release durations
in the private containment receipt, with separate timings for login home validation,
projection cleanup, the lease interlock, and the durable receipt writes.
If an upgrade changes the runtime factory or callback implementation, execution
rejects an earlier signed approval before recording an execution intent or
claiming any Bead. Use `authorize_pool` to approve the assignment against the
installed sources. The callback digest also changes when bound source is
refactored with the same validation rules.

## Edit sections of a large file

Use `section-replacements` when an existing file exceeds the whole-file
source limit or when you want to approve several separate edits to one file.
Supply 1 to 16 `sections` with unique names. A name starts with an ASCII
letter and can have up to 64 ASCII letters, digits, underscores or hyphens
in total. Use `symbol` to select a function or class in a `.py` file, with
a dotted name for a nested definition. Use `start_line` and `end_line` for
a one-based inclusive range of lines separated by LF. The following example
shows the fields to add to an assignment alongside its task and baseline.

```json
{
  "output_path": "src/transport.py",
  "output_mode": "section-replacements",
  "sections": [
    {"name": "open", "symbol": "Transport.open"},
    {"name": "close", "start_line": 120, "end_line": 134}
  ]
}
```

The host resolves the selectors against the exact starting file. A symbol
must identify a single definition, whose range includes its decorators.
The host refuses overlapping sections and ranges outside the file. Review
the resolved lines and names in the approval form. The starting file and
the result can each be up to 1 MiB. The worker turn includes only the
selected sections and up to three read-only context lines before and after
each section, within a combined 8 KiB UTF-8 source limit. The host screens
that source and the rendered turn for disclosure. The section worker disables
automatic project instruction loading.

The worker submits a `sections` object keyed by the approved names. Supply
the complete replacement for each section, retaining indentation and line
endings. An empty string deletes a section. A nonempty replacement must end
in a line feed if any original lines follow the section. For the example
above, a callback may look like this.

```json
{
  "sections": {
    "open": "    def open(self):\n        self._open()\n",
    "close": "    def close(self):\n        self._close()\n"
  }
}
```

The host refuses missing or extra names and screens the replacement text.
It checks the full starting digest, replaces only the signed ranges and
derives the unified diff itself. The isolated writer checks the exact starting
file again before writing. Bytes outside the approved sections are preserved.

## Review read-only findings

Give the lead one or more independent inspection tasks with their original
baselines. For example, ask a worker to find where a named setting is read and
cite the matching lines. Approve a `findings-report` assignment for each task.
The form shows Luna high by default, the read-only tool profile, the command cap, and
the absence of file changes. Use the returned `cwo delegate-pool` command
from the same project.

For a single direct findings assignment, you can explicitly select the
configured Sol model with `effort` set to `high` and a nonblank
`escalation_reason`. The approval binds that choice, the same read-only
profile, and the same per-assignment command cap.

The app server exposes `exec_command` and a single empty `write_stdin`
readback per callback. Use literal arguments for `pwd`, `ls`, `cat`, `head`,
`tail`, `wc`, `grep`, `rg`, `find`, the approved read-only Git subcommands,
and `jq`. A bounded wrapper such as `["sh", "-c", "pwd && ls"]` uses the
same allowed commands for up to four literal commands joined by `;`, `&&`
or pipes. Use literal `printf` for a short delimiter. The wrapper counts as
one callback. Each callback has a five-second limit and returns up to 1,024
bytes of screened UTF-8.

Use `rg --files --hidden fixtures/settings` to list files and
`rg -n --hidden 'digest_cards|digestCards' fixtures/settings` to search for
either name. Search and listing respect ignore files. CWO refuses
`--no-ignore`. Keep each read small enough to fit the reply limit. Use `head`
or `tail` with a checkout-relative path when you need surrounding lines.
Retry a refused read with a smaller or narrower command when the remaining
allowance permits it. A command stopped at the output limit still uses one
command from the approved count.

In the default version 2 report, give each claim `low`, `medium` or `high`
confidence. In its evidence list, name the command with `call_id` or a
one-based `sequence` and give a contiguous `quote` from its output. A finding
may cite up to eight quotes, including separate spans from one command. Invalid
or over-limit citations leave that finding unbacked. For matching
references, the host attaches the original command, output digest and an
excerpt of up to 512 bytes. A missing command or a quote absent from the
output leaves the claim unbacked. CWO records how many reported facts have
support in the retained output and flags reports below the 85 percent target.
The architect checks whether the matching output supports each claim and
identifies required items the report omitted. When the architect records a
material false claim, CWO refuses the report and records an escalation.
Retained deliveries include the original report, command transcript and exit
codes.
Older version 1 exact-citation receipts remain readable.

For an accepted script, cite both the self-check and the productive run. An
empty quote can match a command that produced no output.

The handoff checks the original released Bead and its baseline comments.
Beads can report `comments_omitted` when it displays the claim without
comments. Findings review recognizes the display marker and verifies the
actual baseline comments before making the delivery available.

From the same project, set `pool_id` and `bead` to the delivered assignment's
IDs. Review the claims and transcript against the task. Set `review_sha256`
to the `review_sha256` in the review response.

```bash
python3 "$CWO/scripts/cwo.py" review-findings --pool-id "$pool_id" --bead "$bead"
python3 "$CWO/scripts/cwo.py" review-findings --pool-id "$pool_id" --bead "$bead" --accept-sha256 "$review_sha256"
```

The first command shows provisional evidence coverage and any proposed
follow-up. Record the architect's assessment against that same digest with
`--assessment assessment.json` on the second command. All four assessment
fields are optional.

| Field | What to record |
| --- | --- |
| `material_false_claims` | One-based finding numbers for claims that are materially false. A nonempty list records refusal and escalation and leaves the Bead open. |
| `unsupported_findings` | One-based finding numbers for claims the cited output does not substantiate. |
| `missing_items` | Required items that the report did not address. |
| `completeness_items` | Required items that need complete coverage. These also count as gaps. |

A result below the evidence target is flagged. The review's `follow_up`
proposal covers the unbacked or missing items. Use its `task` and
`findings_follow_up` in a separate assignment with a new Bead and baseline.
For a direct findings follow-up, use the command cap in `tool_plan`. For
complete coverage, use the checked tool workflow and set the dependent
assignment's task to `run_task`. The foreground approval shows the original
report and the items under review. One follow-up is proposed by default. If
a gap remains, read that follow-up's review with `--follow-up-reason` to
include the reason for a second assignment in its approval.

`review_mode: lead` is the default and lets the independent lead record the
review. For `review_mode: hand`, review from a separate foreground terminal.

## Build and run a tool

Use this workflow when the answer requires complete coverage, such as every
occurrence, version or caller. For a known read-only procedure with three or
more dependent commands, repeated parsing or many similar inputs, use the
same workflow. Keep the build and run under the same epic. Terra medium writes
the complete script at the assigned path.
Make the run depend on the accepted build. One-off lookups stay with Luna.
For open-ended diagnosis, start with a Luna findings report and plan the
tool once the steps become repeatable. Record the reason in the plan and
approval if the lead overrides the split.
The 8 KiB limit applies to the complete UTF-8 source for both the self-check
and the productive run. The host runs the accepted bytes with the literal
arguments approved for each phase.

Pass the procedure facts to `route_work.py` or `scaffold_workgraph.py` with
`--tool-procedure procedure.json`. For example, a three-step inventory count
can return its answer directly from the host.

```json
{
  "known": true,
  "dependent_steps": 3,
  "completeness_required": true,
  "handoff": {
    "purpose": "count inventory entries",
    "path": "tools/count_inventory.py",
    "self_check": {"argv": ["--self-check"], "stdout": "2\n"},
    "argv": ["inventory.txt"],
    "result": "host",
    "command_count_cap": 2
  }
}
```

Set `known` to `false` for exploration. Supply `repeated_parsing` or
`repeated_inputs` when either makes a tool worthwhile with fewer steps. Set
`completeness_required` to `true` when the answer needs exhaustive coverage.
The planner then chooses a checked tool regardless of the step count. The
starting threshold of three dependent steps comes from the sizing policy.

Review the script path, sample input and expected output, command budget,
and mode together. The run uses the accepted script digest in the read-only,
networkless sandbox. It compares the sample output before running on project
inputs and stops on a changed script or failed check.

For a new script, add `tool_handoff` to the single whole-file assignment
in `authorize_pool`. Give the build an `output_path` equal to the handoff
path. Put the dependent task and its baseline in `tool_run`, with
`amendments` when applicable. Make the run Bead depend on the build Bead.
Run the returned `cwo delegate-pool` command. Copy the delivered script
to the approved path as an uncommitted candidate in the original project.
Review and accept that candidate through ordinary independent review,
then use the returned `cwo run-tool --build` command from the project.

Use the host when the output itself is the answer, such as a list, count or
table. Use a Luna findings report when the result needs interpretation. The
report includes the sample check and cites the run output. In both modes,
compare at least one result with its source before accepting the work.

Check the project-local tool library for the purpose before scheduling a
build. The controller stores entries in `accepted-tools/` under its
protected host-state directory, keyed by project and Beads database.
Each accepted entry retains the script digest, sample check and producing
assignment. For reuse, include the matching `tool_handoff` in
one `findings-report` assignment with the same command cap. The approval
shows the retained script digest. A direct-answer approval returns
`cwo run-tool --approval`. An interpretation approval returns
`cwo delegate-pool`. An edited copy needs fresh acceptance before use.
Retire an obsolete entry with `cwo run-tool --retire PURPOSE` from the project.

## Review and accept the deliveries

A successful report has `accepted: true`. The host has validated the outputs
and cleared its exact Beads assignments, leaving the Beads in progress for
the independent reviewer. If the handoff is incomplete, the report lists the
confirmed releases and the first unconfirmed Bead under `manual_review_handoff`.
The lead integrates the changes and posts the delivered candidates for review
after a successful handoff.

For an edit or worker-authored creation, find each worker under the report's
`validation.worker_observations`. Read its `host.worktree` and the
`writer-output` entry in `host.observations`. The receipt's `path` identifies
the assigned file and `content_sha256` identifies the resulting bytes. For
whole-file and section edits, `diff_sha256` identifies the patch derived by
the host. Compare the file's SHA-256 to the receipt and check the edited or
new content against the approved task. For a new file, verify the path is
still absent in the original checkout before integrating it there. Check that
the integrated file still matches the receipt's `content_sha256` before
recording the candidate.

Once integration is complete, record each candidate from the final project
checkout. Use that Bead's original `baseline`, the full `base_commit` the
assignment started from, the project-relative `output_path`, and a new
`candidate` JSON path outside the checkout. Run from the original project
root.

```bash
python3 "$CWO/scripts/candidate_identity.py" record --baseline "$baseline" \
  --base-commit "$base_commit" --scope "$output_path" --output "$candidate"
```

Set `candidate_reference` to the full reference line the command prints.
Post it on its own line in a comment on the `bead`, then record the bound
delivery.

```bash
bd comment -- "$bead" "$candidate_reference"
python3 "$CWO/scripts/cwo.py" close-bead --bead "$bead" \
  --disposition pending-acceptance --why "Ready for hand review" \
  --baseline "$baseline" --candidate "$candidate"
```

A reviewer checks the actual changes and runs the checks required by the
baseline. Keep the project checkout and candidate stable until review is
complete. In a separate foreground terminal, the reviewer sets `project`
to the original project root and `reviewed_candidate_digest` to the exact
digest they reviewed, including the `sha256:` prefix.

```bash
python3 "$CWO/scripts/cwo.py" accept-delivery --bead "$bead" --repo "$project" \
  --baseline "$baseline" --candidate "$candidate" \
  --reviewed-candidate "$reviewed_candidate_digest" \
  --note "Reviewed the scoped change and checked the baseline criteria."
```

Pass any `--amendment` arguments in their original order in each CWO command,
and use the same `BEADS_DIR` setting if the project uses one.
[Accept a delivery by hand](run-readiness.md#accepting-a-delivery-by-hand) ·
[Operator-enabled AI evaluator acceptance](run-readiness.md#evaluation-acceptance).

## Readiness-first transaction launcher

For ordinary contained pools, `authorize_pool` reads each ready, unassigned
Bead and its baseline. The host sizes the one-file assignment and derives its
writer scope, worktree lease and share of the allowance. It uses the configured
worker role and the bundled model catalog for readiness. Provider readback
and the original worker observations still have to agree before productive
results can be used. The signed approval binds the derived readiness, and the
host checks it again before claiming the Beads. A refusal identifies the first
problem to fix when the scope, policy or Bead evidence differs.

The registered controller retains the exact cohort approval and passes the
pool request to the finite launcher with the original bound host. A standalone
pool request can validate its shape. Execution requires the protected host.
A raw `--plan` with no trusted runtime registry refuses
`transaction-controller-adapter-authority-missing` before loading an adapter.
The version 8 maintenance and fixed-profile activation routes are separate and
retain their source decisions.

`scripts/run_admitted_native_pool_transaction.py` composes productive N=1, N=2,
or N=3 launches. The launcher accepts one hash-sealed transaction
plan and one hash-bound runtime adapter. It reserves the whole transaction's
session budget before any native start, records allocation intent before every
session creation, validates each live release dependency against the bounded
remaining startup path, and permits a zero-model refresh through the supplied
authorized issuer when the horizon is too short.

All worker sessions are allocated, exactly attested, bound to their immutable
workspaces, and armed before the launcher calls `run_admitted_native_pool`.
Native claims and session creation remain sequential; the guarantee is
effect-atomicity, not unsupported database atomicity: no productive worker turn
is sent unless the complete cohort is ready. The runtime adapter supplies host
transport and containment callbacks but cannot replace the admitted-pool
entrypoint.

The readiness record hashes an execution-authoritative Bead projection: issue
identity, status/assignee, parent and dependencies, acceptance criteria, labels,
and declared execution scope. Comments and display-only update history remain
provenance and do not invalidate a ready transaction. The append-only journal
hash-chains budget reservation, allocation identities, state transitions,
containment, and terminal disposition. A first session-consuming infrastructure
failure permits only the separately authorized diagnosed retry; a second opens
the spending fuse even if unused budget remains.

See [Pool Capacity Naming Migration](native-pool-capacity-migration.md) for the
canonical field inventory and the bounded historical-read compatibility window.

## Contained pool execution

Each app server uses a read-only worktree, a dedicated worker login and
provider-only connectivity. The named read-only tool profile denies network
access and access to the login path. Later turns keep the same profile. Only
the isolated registered writer may change the assigned output file.

For a patch assignment, the worker reads the source supplied in the turn. The
host refuses a changed starting file or source that fails outbound screening.
For whole-file and section output it builds the unified diff from the exact
starting file and the returned text. For a worker-authored diff it checks the
exact file name and hunk context. A ranged diff can edit only its signed
excerpt and adjacent insertion points. A section edit replaces only the
signed ranges. The isolated writer rechecks the full starting file and
replaces it atomically while preserving its mode. Settlement uses the
host's original callback and output digests and a reread of the resulting
file.

For worker-authored creation, the writer pins the existing parent directory
and creates the approved absent path exclusively. Settlement checks the
original callback and content digests against the resulting file.

For findings, the host grants no writer authority. It checks the exact
read-only callback and reserves it against the approved command ceiling before
launch. The command process receives the assigned checkout as read-only and
has no provider relay or login mount. Its screened reply is recorded under
the original worker turn. The host retires the command after it verifies
cleanup, including when it refuses the output. The host verifies the original
reply and completion when a read reaches its command budget or output limit.
When a monitor's executable link disappears during natural exit, or the
original child becomes a zombie during identity verification, the host can
wait within the existing cleanup allowance without signalling the child.
If the working-directory link disappears after the executable link was read,
the host checks that the executable link also disappeared on the same retained
process before starting that wait.
The zombie check requires the observed identity, PID, parent and start time
to match the retained registration. Settlement still requires exit and reap
on the original process handle and confirmation that the namespace is gone.
Those calls supply no citation evidence. Command policy refusals, screening
failures and incomplete command evidence still withhold the report.

Before opening the writer gate, the host verifies the original thread start,
acknowledged turn and owned rollout for each pending callback. It can recheck
an append in progress within the approved runtime. Each recheck verifies the
original file and all previously observed bytes. It charges the
cohort's pending calls to the approved shared allowance and rechecks each
outstanding request before releasing its writer. The allowance covers tool
calls, runtime, compactions, full-suite runs and mutations. The host archives
each started worker's rollout during settlement, including on failure or abort.
The pool cannot report success without a verified archive for each started
worker. Missing archive evidence is reported with the affected worker.
When the host must contain the transaction, it closes the run's effect
authority and revokes each worker's provider connection before acquiring the
effect lock to wake waiting callbacks. Per-worker archive and cleanup follow.
When a protected fault stops the cohort,
this revocation happens before the first worker interrupt request. The host
attempts every worker's revocation and records any failure with the original
protected fault.

The offline ordinary withdrawal preview runs a modified client against a
synthetic provider. The client seals request admission and publishes terminal
receipts. The trusted embedding caller must bind the modified client's
executable path and digest for the original worker launch. The controller
checks that pin against the signed executable and binds the receipt reader
to the original launch epoch and root turn. The ordinary published CLI
launches without this binding, so the controller cannot advertise a withdrawal
episode. The production CONNECT broker operates at the connection level.

For an eligible preview worker, `cwo delegate-pool --pool-request PATH
--withdraw-worker CHILD` queues withdrawal from the original project using the
existing execute request. The receipt records submission to the original
controller. The pool result records the child's final accounting.
The controller checks the selected worker again before beginning the admission
seal. The grace period includes the time spent waiting for the original
request owner to acknowledge the seal. During that wait, the host keeps reading
the original worker's terminal observations. A writer that has already passed
its release gate finishes, and the original worker acknowledges its reply
before grace begins. Once grace begins, the original worker can receive a
bound refusal for a writer that has yet to pass the gate.

If the selected writer is still at the initial cohort proof gate,
its original callback can receive the refusal without a tool debit. If the
callback already has a debit and is waiting at the overlap gate, the refusal
leaves that original debit pending for reconciliation. In both cases,
withdrawal removes the selected callback before the cohort passes the writer
overlap gate. Writer effects stay blocked. The controller settles and archives
the selected worker, then contains the remaining cohort. Once the cohort has
passed the overlap gate, peers can finish under their original debits when
the selected worker is withdrawn.

The grace period defaults to 3 seconds. To configure it, set
`ordinary_stop_grace_seconds` to a number from 0.001 through 30 in the private
`pool-stop.json` under the configured host-state directory. The controller
reserves time for cleanup within the approved deadline. Hard deadlines,
explicit interrupts and containment faults preempt the grace period. At grace
expiry the controller revokes the selected worker's provider connection even
while a peer callback is still running. When a hard stop and grace expiry
overlap, the withdrawal report keeps the first recorded stop reason.

In the pool result, `ordinary_pool_accounting.worker_token_usage` lists each
started worker by phase, including calibration and productive execution. Usage
has three states.

| State | Evidence |
| --- | --- |
| `complete` | The host verified a terminal counter during normal settlement. |
| `drained` | The host sealed admission and verified the terminal status of every admitted attempt within grace, with counters matching the original archived rollout. |
| `incomplete` | Terminal usage is unconfirmed. The report includes the reason and a verified cumulative lower bound when available. |

When the closed roster shows no generation, the host requires an explicit
zero counter from both the original client and the terminal archive. A
missing counter leaves usage incomplete.
A decrease in any archived cumulative component for the original turn leaves
usage incomplete. A fault on the original worker connection also leaves a
withdrawn worker's usage incomplete even after the host reads its receipts.
For incomplete usage after forced containment, the report
gives `hard-deadline` when the signed or monotonic deadline expired and
`hard-stop` for other hard stops. Verified terminal usage remains exact.
A provider usage record contributes to terminal verification or a lower bound
only when it has canonical thread, session, turn, root turn and response
identities. A repeated response ID leaves usage incomplete. The host uses
cumulative counters from before the first repeat. An ambiguous record that could
belong to the original turn and names a previously observed response also
sets that cutoff. For repeat detection, `threadId` and `turnId` can supply
matching thread and turn identities. Later rollout counters and live cumulative
notifications can include the same usage twice. A provider receipt can still
support a lower bound when a unique original-turn archive record confirms its
per-response usage.
`known_total_tokens` sums the verified counts and is a lower bound when any
worker's usage is incomplete. It is `null` when no counter was observed.
Ambiguous effects or incomplete cleanup retain the corresponding allowance
charge for reconciliation. Delivery still requires its own review and acceptance.

When execution raises after a worker starts, the host records available usage
in `worker-token-usage.json` in the pool evidence directory. Find the folder
named for the pool ID in the sibling of the configured host-state directory
whose name ends in `.pool`.

## Historical pool qualification

CWO v1.45.0 qualified the contained pool with fixed disposable two- and
three-worker cohorts. The campaign preparation command and protected campaign
controller are retired. The original procedure and source are available in
[v1.45.0](https://github.com/gprocunier/complex-work-orchestration/blob/v1.45.0/references/native-supervision-pools.md#contained-qualification-on-stock-codex).
See the [evaluation record](evaluation-evidence.md#contained-worker-pool) for
the tested profile, passing observations and scope.

## Temporary Audited Tool Boundary

Exact server-side tool enforcement remains the default for operative workers.
When the app server cannot prove that exact allowlist, an ordinary operative
launch still fails closed.

The repository contains a narrower `trusted-detect-and-contain` contract for a
separately activated Tech Preview. It accepts the explicit risk that
`unlisted-built-ins-may-act-before-detection`, so it is not equivalent to
server-side prevention. The serialized tool-enforcement override records the
candidate, campaign, outer authorization, maximum two-worker cohort, maximum
one mutation lane, and risk acknowledgement. Its self-hash proves only that
those fields have not changed; it is intent and audit evidence, never dispatch
authority.

Temporary activation requires an opaque
`VerifiedToolEnforcementActivation` minted by `OperatorApprovalVerifier` from a
signed, unexpired operator approval. The capability is bound to the exact
candidate, campaign, pool identity, fixed child cohort, worker counts, and risk
statement. Pool preflight rejects a missing, copied, serialized, expired,
replayed, or mismatched capability. The supported admitted launcher consumes
the capability before lease acquisition, so a later launch error cannot make
it reusable. If exact server allowlisting is available, the weaker mode is
rejected as unnecessary.

The trusted host constructs the verifier and keeps its verification key and
replay store outside the hostile worker process. A process that controls that
trust root is the operator control plane, not an untrusted activation caller;
expanding the threat model to a compromised host requires an external trust
anchor.

There is deliberately no JSON or command-line representation of activation
authority. `prepare_native_worker.py --tool-enforcement-override` may embed the
audit-only intent in a packet, but that packet is rejected by dispatchable
packet validation and cannot start the single-worker supervisor. Preflight
acceptance is evidence, not dispatch permission.

The offline preview command is `scripts/run_native_pool_activation_preview.py`.
It accepts the fixed profiles `n1-read-only`, `n2-read-only` and
`n1-mutable`.

Use an absolute owner-private control root outside a clean source repository:

```bash
python3 scripts/run_native_pool_activation_preview.py keygen \
  --control-root /absolute/private/activation-preview

python3 scripts/run_native_pool_activation_preview.py prepare \
  --control-root /absolute/private/activation-preview \
  --profile n1-read-only \
  --source-repo /absolute/clean/source-repository

python3 scripts/run_native_pool_activation_preview.py approve \
  --control-root /absolute/private/activation-preview \
  --prepared /absolute/private/activation-preview/runs/<activation-id>/prepared.json \
  --operator-id "<operator-id>" \
  --identity-source "<trusted-identity-source>" \
  --accept-risk unlisted-built-ins-may-act-before-detection

python3 scripts/run_native_pool_activation_preview.py run \
  --control-root /absolute/private/activation-preview \
  --prepared /absolute/private/activation-preview/runs/<activation-id>/prepared.json \
  --approval /absolute/private/activation-preview/runs/<activation-id>/approval.json \
  --operator-id "<operator-id>" \
  --identity-source "<trusted-identity-source>" \
  --dry-run
```

`--dry-run` verifies the clean commit/tree, signed approval (HMAC with a key the
same Unix user can read, so it does not authenticate the operator against the
lead), fixed cohort,
tool-boundary bindings, and offline admission without consuming the approval,
creating a permanent claim, or making an app-server RPC.

`run --enable-tech-preview` exits 1 and reports its refusal on stderr before
reading inputs, claiming work, making an app-server RPC or writing Beads
records. The version-matched historical procedure describes the retired
activation claims, exact tool trace, child closure and result artifacts.
[Archived activation procedure](https://github.com/gprocunier/complex-work-orchestration/blob/7b2f3db802d7b1d1c4c555960d65d2502220f93b/references/native-supervision-pools.md#temporary-audited-tool-boundary).

The permanent claim and activation ledger writers live in
[archived Git revision `0bb261c`](https://github.com/gprocunier/complex-work-orchestration/tree/0bb261c8c1e9d84fecfa6c7d33b2ce6bc03bd6aa).
The installed skill retains the claim and ledger schemas and the activation
ledger reader. The reader checks owner-private file and directory access and
uses unkeyed hashes to validate the ledger's internal chain before summarizing
its lifecycle. Establish provenance using an independently trusted copy or
digest. The synthetic expected tool traces used by the tests live in
`tests/activation_trace_fixture.py`.

## Historical Live Canary Gate

The current `scripts/run_native_pool_live_canaries.py` command emits a sealed
zero-allocation refusal on stderr and exits 1. It refuses before reading inputs,
claiming authority, allocating workers or writing evidence. The detailed flags
are archived in [Git revision `7b2f3db`](https://github.com/gprocunier/complex-work-orchestration/blob/7b2f3db802d7b1d1c4c555960d65d2502220f93b/scripts/run_native_pool_live_canaries.py).
The `build_pool_inputs` library entry refuses with the same holds before any
server call. The v1 `run_pool_canary` refusal is in the
[pinned v1.48.0 source](https://github.com/gprocunier/complex-work-orchestration/blob/7b2f3db802d7b1d1c4c555960d65d2502220f93b/scripts/run_native_pool_live_canaries.py#L286-L307).
The release canary at `v1.37.0` used the same command as a single-shot
controller. Its evidence chain required the immutable campaign
authorization artifact, the active outer authority, the exact predecessor authorization
and campaign manifest, an accepting independent Spark receipt, plus
independently adjudicated pre-mutation and pre-live Sol steering receipts. The
artifacts used private mode 0600. The launcher recomputed canonical receipt and
predecessor artifact hashes, bound predecessor identity, generation, and exact
candidate commit/tree, then rechecked their raw byte hashes before allocation.
It validated each steering receipt against trusted session JSONL and consumed it
once under a private process lock. A steering receipt alone granted no
repository authority.

From a checkout of `v1.37.0` (`a559a0bb2b9fc4e83b8acbef7b13b48172a47983`),
run the archived launcher and Generation 8 proof witnesses offline:

```sh
PYTHONPATH=tests python3 -B -m unittest tests.test_run_native_pool_live_canaries \
  tests.test_native_live_campaign_generation8
```

These tests exercise the retired claim, workspace and launch bindings and the
Generation 8 predecessor proof, including a complete finite graph and rejection
of dirty, partial, replayed and tampered evidence.

Run the offline witnesses for the frozen V1 digest, V2's additional schema
requirements and the historical steering receipt reader and writer from a
checkout at `bd458b84e9ab1ef7161fe43f555c11f6ebac8c41`.

```sh
PYTHONPATH=tests python3 -B -m unittest \
  tests.test_native_live_campaign_generation8.Generation8FiniteDagContractTests \
  tests.test_native_canary_contracts.NativeCanaryContractTests.test_neutral_steering_is_strict_write_with_compatible_v1_read
```

The archived v2 writer used `cwo-steering-receipt:v2` and
`schemas/native-steering-receipt-v2.schema.json`. Its zero-tool critic prompt
requested canonical JSON with separate `operator_facts`, `observed_evidence`,
`model_interpretation`, `recommendation`, `strongest_counterargument`, and
`agent_authored_constraints`. Recommendations, confidence, interpretations and
agent-authored constraints were advisory. The verifier accepted each operator fact
only when its provenance matched an opaque authority from the verified directive
and the signed action hash bound the exact statement. V2 steering carried
repository-policy authority capped at one child. Critic recommendations selected
only policy-bounded continuation paths. Every v2 outcome required a hash-bound
architect `go` before consumption. A stop also required its exact resolution
proof and any stop retry targeted the receipt's exact Bead child. The archived
v1 reader required an intact opinion hash and supported inspection only.
[Archived steering sources and digest pins](native-live-route-holds.md#historical-campaign-verification).

Current progress decisions keep worker-authored recommendations separate from
`operator_facts` and within the policy-derived child scope in
`native-progress-decision-v2.schema.json`.

The historical live launcher accepted one v11/v8/v6/v6 contract tuple and
refused mixed tuples before allocation. The accepted practical release used a
fresh one-use, Bead-scoped
authority around the v8 renderer envelope and bound only the immediate
Generation-12 terminal-facts and containment roots. It did not make any prior
live authority reusable.

Generation 8 is represented by a dedicated quarantine predecessor leaf, never
by the accepting-session parser. The leaf requires its exact two-record archive
(`session_meta`, then `task_started`), zero trusted turn contexts, terminal
events, tools, certification, or model attestation, and its exact archive-only
six-event ledger. It reconstructs the sequence-4 failure ledger from the final
ledger's same identity, authority bindings, and first four entry payloads, then
requires the reconstructed raw, state, and head hashes to equal the failure
evidence. This proves containment only; it cannot supply trusted model evidence.

The historical calibration ran `sleep 20`. App-server `inProgress` was only a
hint. The controller waited up to ten seconds for a complete current-turn
`turn_context` with the exact model and effort and an agent-origin
`commandExecution` that remains `inProgress` across two complete observations
at least one second apart. Startup probes used a 30-second deadline. After the
first complete exact observation, certified checks stayed within 200 ms and
polling ran no slower than 250 ms through pre-interrupt revalidation. The
controller excluded terminal, failed, declined, rerouted, compacted, malformed,
duplicate, truncated, or rewritten telemetry. The same turn had to confirm
interruption within five seconds.

The packaged v5 materialization schema describes the record shape, including
the evidence type, allowed control phases and limit of 192 observations.
To authenticate a recorded v5 artifact, use the archived verifier to recompute
its digest and check the original privacy, correlation, session boundary and
timing rules. Compare the verified digest with the trusted recorded digest.
[Archived v5 materialization verifier and sealer](https://github.com/gprocunier/complex-work-orchestration/blob/0bb261c8c1e9d84fecfa6c7d33b2ce6bc03bd6aa/scripts/cwo_core/native_canary_contracts.py).

The offline suite replays five verifier cases from that tree and the
provider-fake cases from the post-Stage-2 campaign tree.
[Archived provider-fake cases](https://github.com/gprocunier/complex-work-orchestration/blob/bd458b84e9ab1ef7161fe43f555c11f6ebac8c41/tests/test_run_native_pool_live_canaries.py).

The historical authorization latch used mode 0600 and moved monotonically
through its states. A protected fault changed
`active` to `containment-only` before returning. The latch's executor is
archived with the release canary in v1.37.0.

Callback observations are telemetry, not timing authority. A concurrent-pool
receipt separately binds the exact production envelope and policy digest, the
adapter implementation digest, fixed per-operation ceilings, and a 100 ms
scheduler ceiling. The frozen ceilings are 100 ms for arm, dispatch marking,
and finalize; 200 ms for check; and 250 ms for send-input, interrupt, and
close. Any observed value above its named ceiling rejects the capability.

Before every `thread/start` and `turn/start`, the live controller fsyncs a
two-phase intent to a private allocation ledger beside the final evidence.
Returned thread and turn identities are bound in separate events, and every
event is anchored into a separate locked CWO audit hash chain. The ledger uses
an owner-only directory and files, records exactly seven campaign roles, and
survives deletion of the disposable worktrees. An unresolved intent is
ambiguous allocation evidence and rejects the campaign.

The historical capacity-two release campaign has exactly seven fresh turn starts: capability
interruption, two concurrent read-only workers, two concurrent disjoint mutable
workers in disposable worktrees, and an interrupted worker while its peer
completes. No turn is resumed or salvaged. The canary path requires
the frozen `cap_two_operative_release=false` manifest field; after its evidence
was accepted, that historical release sprint changed its policy pair together.
This alias is inspection-only now. New policy and pool artifacts use the
generalized capacity fields.

## Experimental Status And Deferred Hardening

Concurrent capacity is a practical experimental capability for a trusted
same-user control plane. The released path remains bounded to three fixed
workers, explicit opt-in, one connected host process, immutable admission, and
isolated mutable worktrees or strictly shared read-only topology. Capacity
N>=4 remains non-operative.

The accepted campaign proved same-epoch application-level recovery for the
observed pre-attestation startup scaffold, with one guarded wire request, one
consumed retry token, unchanged identity and workspace, and the normal trusted
validators restored afterward. The startup-scaffold producer and its matching
tests are available with the archived calibration. Current code retains the
calibration telemetry reader and sealer.
[Archived calibration and witnesses](native-live-route-holds.md#historical-calibration-and-activation-preview).

The following work is deliberately deferred and tracked separately:

- transport-level exactly-once guarantees below the app-server API;
- atomic serialization with concurrent session-log ingestion;
- exhaustive rejection of every harmless unknown JSONL extension;
- recursive inclusion of the complete historical proof DAG in each campaign;
- broader optimization and refactoring beyond the currently released cohort.

These limitations do not relax wrong-model, control-loss, mutation-attribution,
ambiguous-dispatch, terminal-boundary, or second-failure rejection.

## Topology

Every mutable child needs a distinct clean Git worktree and non-overlapping
integration target paths. The integration checkout is monitored and must remain
clean during worker execution. Three read-only children may share one clean
worktree only when all declare no write or integration target paths.

| Surface | Single worker | Concurrent pool |
| --- | --- | --- |
| Fixed cohort | Required | Required; currently released up to three children |
| Mutable worker worktree | Isolated from integration | One distinct worktree per child |
| Shared read-only worktree | Allowed | Allowed only when every child is read-only |
| Integration target paths | Scoped, non-symlinked | Scoped and non-overlapping |
| Adapter capability receipt | Must be absent | Fresh, exact, trusted, and same-host |
| Explicit opt-in | No | `--enable-concurrency` |
| Operative release | Existing single-worker policy | Must not exceed `released_max_active_workers` |

Physical device/inode identity, canonical-path hash, Git common-directory hash,
and a complete clean baseline are captured before the pool contract is sealed.
A symlinked root or target component, incomplete comparison, dirty integration
checkout, aliased mutable worktree, or attribution ambiguity fails closed.

## Lifecycle And Scheduling

The pool lifecycle is:

```text
created -> capability-validated -> admitting -> running -> draining
        -> interrupt-pending | completed | control-failed -> closed
```

Single-worker pools skip `capability-validated`. Admission is sequential: a
child lease is acquired before that child's first adapter callback. Scheduling
uses earliest deadline with deterministic rotation for ties. `step()` invokes
at most one adapter callback and never sleeps; only the host's `run()` wrapper
sleeps. New receipts use `timing.accounting_version=exclusive-v1` and expose
mutually exclusive nanosecond counters for adapter callbacks, non-callback
control-turn invocation, coordinator work, and declared wait time. Their sum
equals `pool_wall_seconds`; `poll_overhead_seconds` is the non-callback invoke
plus coordinator buckets, so callback and wait time are never included.
Coordinator time includes pool-owned evidence reads, workspace checks,
persistence, lease operations, and other external I/O. Historical receipts
with only the original four timing fields remain readable. Timing freezes at
the terminal state boundary. The v1 scheduling contract is exactly a 1000 ms
poll interval with 1500 ms lag tolerance. Concurrent admission uses the
requested N in the conservative non-preemptive worst-case response bound:

```text
max_lifecycle_ms + N * certified_check_max_ms
  + certified_scheduler_overhead_max_ms <= 1000

250 + 2 * 200 + 100 = 750 <= 1000
250 + 3 * 200 + 100 = 950 <= 1000  # released N=3
250 + 4 * 200 + 100 = 1150 > 1000  # rejected
```

Peer-deadline protection includes both the proposed operation ceiling and the
certified scheduler overhead. After the first protected check and a full
workspace scan, a peer can advance its startup within the existing poll lag
allowance. This keeps slow scans from repeatedly delaying a ready peer.
The scheduler still enforces the maximum poll gap.

The first protected fault is latched before
interrupt and is hash-bound into pool state and receipt; later telemetry,
cleanup, or close failures can add reasons but cannot replace it. Exactly
missing or zero-byte telemetry after interrupt/close is represented only as a
quarantined, nonattesting, nonaccepting containment observation.

Each child reports cumulative usage. The coordinator rejects counter resets and
sums deltas into one aggregate hard allowance. Pool wall time, worker time, and
poll overhead are reported separately.

## Proportionality Candidate Gate

`cwo_core.native_pool_proportionality.pool_proportionality_check()` is the
model-free economic gate between canonical Beads readiness and fixed-cohort
reservation. It accepts the exact P1-13A readiness snapshot and compatible
subsets plus the corresponding validated work estimates. P1-13A seals the
exact ordered cohort-membership commitments inside the snapshot, so a new
self-hashed subset assembled from otherwise valid candidates is rejected. The
assessment binds the readiness, estimate-set, policy, and cohort hashes and
remains `candidate-evidence-only`; it cannot claim work or authorize dispatch.

The provisional policy requires every child to have at least a five-minute p90
runtime and requires gross parallel savings to exceed twice total orchestration
overhead. The model includes a conservative or higher measured fixed cost,
per-worker admission and evidence ceremony, topology, mutation, integration,
and the exact N-worker schedulability demand. Literal-command work is never
pool-eligible. Capacity is only a ceiling: the selector chooses the largest
economical compatible subset, then the highest modeled net savings, then the
P1-13A ready rank and Bead ID.

An economic exception requires a fresh, exact, non-replayable operator approval
verified by `verify_proportionality_override()`; the resulting opaque capability
is atomically consumed by one assessment application. Serialized audit
provenance is not reusable authority, and structural, literal-command,
capacity, snapshot, or schedulability failures are nonwaivable. An accepted N=3
assessment under the current policy is marked `released-capacity`. The
historical `offline-unreleased-candidate` mode remains valid under a rollback
policy whose released ceiling is below the hard ceiling. P1-13B owns render
rejection and pool-contract storage: it must re-evaluate the exact readiness
and work-estimate inputs, then bind this assessment during reservation and
contract construction before the result can participate in productive
admission.

## Rendering A Contract

Start each ordinary worker supervisor first so its private state is in
`status=created`. Once a trusted controller supplies launcher authority (none
ships yet; see [the launcher status](#readiness-first-transaction-launcher)),
productive concurrent execution uses the admission-bound version-2 path. It
revalidates the exact readiness snapshot, estimates, proportionality
assessment, fixed cohort, worktrees, capability evidence, and leases before
consuming a one-use `FixedCohortAdmissionCapability` in
`cwo_core.native_pool_admitted.run_admitted_native_pool()`.

The version-1 render request and direct coordinator surface remain available
for strict artifact validation and compatibility inspection. They are not the
admission-bound version-2 path. A version-2 admitted contract passed directly
to the coordinator is rejected with `admitted-pool-launcher-required`; a
serialized request, contract, receipt, hash, or preflight result cannot replace
the admission capability.

The callback-free rendering interface is:

```bash
python3 scripts/supervise_native_pool.py render \
  --request /path/to/private/pool-render-request.json \
  --owner-pid HOST_PID \
  --output /path/to/private/pool-contract.json
```

For a concurrent artifact, the connected host supplies its fresh capability
receipt and opts in explicitly:

```bash
python3 scripts/supervise_native_pool.py render \
  --request /path/to/private/pool-render-request.json \
  --capability-receipt /path/to/private/adapter-capability.json \
  --enable-concurrency \
  --owner-pid HOST_PID \
  --output /path/to/private/pool-contract.json
```

`HOST_PID` is the long-running process that owns admission and coordination. It
must match the capability receipt's live process identity.

The connected native adapter callbacks cannot be serialized into a subprocess.
Productive execution therefore remains a trusted host API rather than a CLI
that accepts serialized authority:

```python
from cwo_core.native_pool_admitted import run_admitted_native_pool

receipt = run_admitted_native_pool(
    reservation_receipt,
    admission_capability,
    contract,
    preflight_request,
    preflight_result,
    child_contracts,
    task_inputs,
    child_callbacks,
    claim_adapter=claim_adapter,
    live_revalidate=live_revalidate,
    pool_callbacks=pool_callbacks,
    lease_registry=lease_registry,
    capability_receipt=capability_receipt,
)
```

The task inputs enter only this trusted in-process execution API. They are not
written to the pool contract, decisions, status report, control request, or
audit summary.

## Validate, Inspect, And Interrupt

Validate any strict pool artifact, optionally with its cross-binding contract
and state:

```bash
python3 scripts/supervise_native_pool.py validate \
  --artifact /path/to/private/pool-receipt.json \
  --contract /path/to/private/pool-contract.json \
  --state /path/to/private/pool-state.json
```

Status reports absolute configured, admitted, executing, awaiting-close, and
terminal worker counts. They include per-worker and aggregate usage, remaining
hard allowance, pool/worker/poll timing, lease lifecycle, dispositions, and
canonical artifact hashes. Auditing is opt-in for read-only status inspection
and requires a Bead identity:

```bash
python3 scripts/supervise_native_pool.py status \
  --contract /path/to/private/pool-contract.json \
  --state /path/to/private/pool-state.json \
  --receipt /path/to/private/pool-receipt.json \
  --audit-file /path/to/private/audit.jsonl \
  --bead-id PROJECT-BEAD
```

Request a pool-wide interrupt by writing the coordinator's configured control
file. The request is mode 0600, canonical-hash sealed, and bound to the exact
observed state sequence and hash:

```bash
python3 scripts/supervise_native_pool.py interrupt \
  --contract /path/to/private/pool-contract.json \
  --state /path/to/private/pool-state.json \
  --output /path/to/private/pool-control.json \
  --reason "operator requested bounded stop"
```

The coordinator consumes at most one control artifact. A valid request, an
invalid request, unsafe permissions, or a symlinked control file all cause
containment. Interrupt wins after it is requested, including after completion
was observed but before the terminal comparison and close completed. A closed
or control-failed pool cannot accept a new request.

## Failure And Lease Rules

Pool-wide protected failures include control loss, callback overrun, scheduler
lag beyond policy, aggregate allowance exhaustion, integration mutation,
shared-read-only mutation, unattributable workspace activity, state watermark
change, duplicate coordinator, and capability or topology mismatch. The pool
interrupts every affected admitted child and issues only a nonaccepting receipt.
An isolated child semantic failure may preserve an independently accepted peer,
but the pool receipt remains partial and nonaccepting.

Leases remain held until terminal workspace comparison succeeds. Ordinary
completion releases them only after a hash-valid completed or closed pool
state. Control failure leaves `release-pending`; missing terminal evidence leaves
`orphaned-active`. Cleanup never guesses:

```bash
python3 scripts/supervise_native_pool.py cleanup-leases \
  --registry /path/to/private/pool-leases.json \
  --terminal-state /path/to/private/pool-state.json
```

Cleanup changes a stale lease only when its recorded owner process is dead and
the supplied terminal state is valid and identity-bound. Otherwise the lease
continues to block overlapping work.

## Rollback

Rollback does not require deleting artifacts or weakening validation:

1. Stop admitting concurrent cohorts.
2. Leave `capacity.default_max_active_workers=1` and set
   `capacity.released_max_active_workers=1` in policy through the protected
   operator-approved policy path.
3. Interrupt any active pool through its bound control file.
4. Preserve nonaccepting receipts and release-pending leases for adjudication.
5. Run one worker through the same coordinator, schemas, telemetry, and
   workspace checks.

Precommit, candidate packet construction, prompt rendering, retry, resume,
replay, outside critic review, integration, and publication stay single-flight
regardless of the pool capacity setting.
