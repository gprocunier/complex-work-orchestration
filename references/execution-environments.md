# Execution Environments

An execution environment assigns CWO roles to agent tools and model connections.
Use this operator reference to inspect those assignments and render prompts for
a selected tool. Rendering is not execution or proof that an integration works.
The first-project tutorial uses Codex; restricted and airgapped configurations
require separate verification.

## Current use and historical boundary

The standard beginner route is the [first-project tutorial](../docs/get-started.html).
Current native worker selection uses Luna high for tool calls and parsing and
Terra medium for code, patches, whole-file output and interface, visual or
computer-use work. Recorded coding escalation uses Terra high, then Sol
medium or high. See `policy/model-roles.yaml`. Historical Spark/v2
role tables, native command recipes and fallback controls below are retained for
interpreting old artifacts, not for fresh dispatch. Read the active policy and
[current supervision overview](native-supervision.md) before selecting a worker.

Restricted/OpenCode environment profiles and rendered dispatch artifacts are
integration configuration, not proof of a live end-to-end rollout. Validate the
specific harness/model/access combination; do not infer executable support from
a profile name. Explicit maintenance and repair controls remain exceptional
authority paths, not ordinary onboarding.

## Boundary

CWO records and checks the project process:

- Beads work graph and closure memory
- prompt coach sizing
- share-boundary and local-worker opt-in
- contractor packet validation
- return normalization and evaluator scoring
- architect adjudication
- validation and publish gates

Execution harnesses run bounded assignments after CWO has rendered a prompt,
packet, or dispatch envelope. A harness return is evidence, not authority.

## Profiles

Execution profiles live in `policy/execution-environments.yaml`.
Role-specific local model profiles live in `policy/model-profiles.yaml`, with
runtime shape described by `schemas/model-profile.schema.json`.
Access profiles live in `policy/access-profiles.yaml`, with runtime shape
described by `schemas/access-profile.schema.json`. They classify how a role
reaches a model or tool: Codex shell, Codex review lane, external manual CLI,
generic local OpenAI-compatible endpoint, OpenShift AI
vLLM, GLM BF16, or human specialist.

- `connected-codex`: default connected configuration. Codex owns architecture
  and integration; OpenShift AI vLLM, Claude or Gemini reviews are
  optional evidence after opt-in.
- `connected-opencode-exemplar`: v2 configuration showing how CWO renders work
  to an open harness while retaining Beads, route, evaluation, and acceptance.
- `restricted-opencode-rhoai`: restricted-zone profile using OpenCode plus
  approved providers or local OpenShift AI vLLM.
- `airgapped-rhoai`: Codex CLI is not assumed available. Use local Beads,
  OpenCode or a manual operator shell, and OpenShift AI vLLM or another local
  OpenAI-compatible endpoint.

Harness capabilities live in `policy/harness-registry.yaml`.

Think of the three profile layers this way:

- Execution environment: which harness and executor owns each CWO role.
- Access profile: what kind of access the executor has, which env var names
  configure it, and whether it can read, write, use shell, use web, or share
  externally.
- Model profile: which approved model alias or Hugging Face model ID should
  serve a CWO role.

## Why OpenCode First

OpenCode is the first open-source exemplar for v2 because it is terminal-first,
scriptable, provider-flexible, and supports local OpenAI-compatible endpoints.
The local CLI also supports non-interactive dispatch with `opencode run`,
`--format json`, `--file`, `--agent`, `--model`, `--variant`, and `--dir`.

The first adapter should render a harness dispatch artifact, not execute it by
default:

```bash
python3 scripts/render_harness_dispatch.py \
  --environment airgapped-rhoai \
  --role worker \
  --model-profile rhoai-worker-qwen2-5-coder-32b-fp8 \
  --json --detail \
  "Review command examples for execution environment wording."
```

The JSON envelope follows `schemas/harness-dispatch-envelope.schema.json`. It
includes `envelope_version=1.0`, lifecycle state `rendered`, a prompt SHA-256
that must match the rendered prompt, execution environment, harness, role,
capability requirements, timeout, selected `model_profile`, sanitized
`model_profile_details`, selected `access_profile`, sanitized
`access_profile_details`, redacted access-profile readiness, shell-quoted
suggested command, and constraints. It
must not include API keys, bearer tokens, browser cookies, kubeconfigs, or other
credential values.

## Airgapped Model Matrix

The model-profile registry is RedHatAI-first because OpenShift AI vLLM is the
documented local serving exemplar. These profiles are configuration candidates for airgapped GPU-backed
operation. Verify the exact model, hardware and workload before use; the registry
does not establish reliability or parity with proprietary frontier models. Endpoint model aliases such as `rhoai/architect` are operator
conventions; the backing Hugging Face model IDs remain recorded in
`policy/model-profiles.yaml`.

| CWO role | Connected default | Practical airgapped profile | Enterprise evaluation targets | Confidence |
| --- | --- | --- | --- | --- |
| Architect | Codex 5.6 Sol architect | `rhoai-architect-mistral-small-4-119b-nvfp4` | <ul><li><code>rhoai-architect-nemotron-3-ultra-550b-a55b-fp8</code></li><li><code>rhoai-architect-glm-5-2-fp8</code></li></ul> | High after benchmark |
| Project manager | Codex PM or smaller coordination model | `rhoai-project-manager-qwen3-6-35b-a3b-nvfp4` | <ul><li><code>rhoai-project-manager-qwen3-6-35b-a3b-nvfp4</code></li><li><code>rhoai-architect-glm-5-2-fp8</code> for summarization-heavy workloads</li></ul> | High |
| Workerbee | Codex 5.3 Spark | `rhoai-worker-qwen2-5-coder-32b-fp8` | <ul><li><code>rhoai-worker-qwen2-5-coder-32b-fp8</code></li><li><code>rhoai-architect-glm-5-2-fp8</code> for large reasoning packets</li></ul> | High |
| Review worker | Codex 5.3 Spark review-only subagent | `rhoai-reviewer-nemotron-3-nano-30b-fp8` | <ul><li><code>rhoai-reviewer-llama-4-maverick-17b-128e-fp8</code></li><li><code>rhoai-architect-nemotron-3-ultra-550b-a55b-fp8</code></li></ul> | Medium to high |
| Local secure reviewer | Local secure reviewer or Codex evaluator | `rhoai-secure-review-qwen3-6-35b-a3b-nvfp4` | <ul><li><code>rhoai-architect-nemotron-3-ultra-550b-a55b-fp8</code> for high-stakes local review</li></ul> | High after benchmark |
| Synthesis input | CWO-native synthesis plus architect adjudication | `rhoai-synthesis-qwen3-5-122b-a10b-nvfp4` | <ul><li><code>rhoai-architect-nemotron-3-ultra-550b-a55b-fp8</code></li><li><code>rhoai-architect-glm-5-2-fp8</code></li></ul> | High after benchmark |

The OpenCode configuration avoids public frontier providers when the
selected execution environment binds architect, PM, worker, review,
local-secure-review, and synthesis roles to RHOAI vLLM profiles. CWO still owns
Beads memory, dispatch rendering, validation, return evaluation, synthesis
provenance, and architect adjudication.

### Connected GLM-Primary Bridge

The default connected Codex environment binds `frontier_architect` to
`codex-5.6-sol`. Keep `frontier_architect` as the stable role key in plans,
Beads metadata, and policy references.

`connected-codex-glm-primary` is the first-pass bridge for testing an
airgap-ready hierarchy without leaving the Codex shell. The main Codex thread is
the project manager and operator surface. GLM-5.2 BF16 Thinking is bound as the
primary architect through `rhoai_glm_primary_architect`.
Codex 5.6 Sol is represented by
`codex_architecture_critic` as the internal counter-review lane.

Select it explicitly:

```bash
python3 scripts/route_work.py \
  --execution-environment connected-codex-glm-primary \
  --model-synthesis \
  --requested-role architecture \
  "<task text>"
```

The environment selection is the local architect opt-in. It does not give GLM
shell, web, or repo-write authority. The Codex PM applies changes only after
GLM architect output, evaluator/synthesis evidence, and required adjudication
are recorded. Synthesis ownership moves from `frontier_architect` to the GLM
primary architect for this environment only; the default `connected-codex`
profile remains unchanged.

### Historical v2 native-only Spark route

Spark dispatch is native-only. Use native subagents for Spark work and assert
model attestation from trusted control-plane/session metadata, never from model
self-report. A Spark packet hard-stops if actual model attestation is missing or
not `gpt-5.3-codex-spark`; do not reinterpret that mismatch as fallback
authority.

At the start of each fresh operative segment, supply trusted live capability
evidence and resolve the operative route separately from critic and peer-review
routing:

```bash
python3 scripts/route_work.py \
  --execution-environment connected-codex \
  --operative-capabilities "<trusted-capabilities.json>" \
  --operative-work-estimate "<validated-work-estimate-v2.json>" \
  --operative-fallback-fit "<strict-fallback-fit.json>" \
  --operative-context "<bead-wave-context.json>" \
  --aggregate-budget "<aggregate-budget.json>" \
  --json \
  "<task text>"
```

Fresh evidence must establish the exact Spark model, usable quota and capacity,
fresh-session and exact-attestation support, interrupt/close/wait controls, and
workspace and mutation enforcement. Missing or ambiguous telemetry is
`unknown`, not quota exhaustion. Model mismatch, control fault, contradictory
validation, security fault, and unattributed mutation are protected stops.

Only `verified-quota-exhausted` and `verified-capacity-unavailable` allow the
coach to offer live approved operative candidates plus **Wait for Spark**. The
strict fallback-fit artifact is deterministically rebuilt from the validated
work estimate, cache or same-lineage telemetry profile, current context, live
capabilities, policy, risk, sensitivity, and unchanged aggregate budget. Its
hashes make stale or changed inputs fail closed.

The recommendation order is evidence-bound: GPT-5.5 is first only for proved
substantial cache-heavy work with independent quota or cached-input accounting,
headroom, and budget; Terra is preferred for other non-Luna-shaped work; Luna
is preferred for deterministic narrow or repeatable-high-volume work. Luna may
remain the last live fallback for other work only with a degraded-task-fit
warning and acknowledgement. No current availability or price advantage is
inferred from a model name or policy declaration.

The coach never selects a fallback automatically. After the user explicitly
chooses any displayed eligible candidate and a scope, record a version-2
selection JSON with `selection_source=user-explicit-fallback`, exact model and
executor, reason, `current-bead`, `current-wave`, or `until-spark-restored`
scope, matching Bead or wave identifier where required, `selected_at`, actor,
capability/work-estimate/fallback-fit/policy hashes, the selected candidate's
evidence hash, and any required `degraded_task_fit_acknowledged=true`. Pass that
file through `--fallback-selection`. Legacy records remain inspection-readable
but cannot authorize version-2 routing.

Packet preparation, precommit, and operative release then validate the selected
fallback's exact requested model and route binding. The canary remains
Spark-specific while Spark is available. When current trusted evidence proves
Spark quota exhaustion, a fallback canary is permitted only for the exact
explicitly selected eligible model and route; its receipt and live canary
release evidence must bind that same model, work plan, packet, attempt, prompt,
and route. Capacity-only, unknown, mismatch, control, or security failures do
not open this exception. Normal
attestation, supervision, evaluation, and architect-adjudication requirements
apply unchanged. Fallback sessions share the original aggregate budget. Spark
is checked again at every fresh segment; restoration expires a
`until-spark-restored` selection, while the current running unit is never
switched mid-segment.

### Native packet and live supervisor

Build a version-2 packet with a lane profile. Explicit limits may only tighten
that profile:

```bash
python3 scripts/prepare_native_worker.py build \
  --bead-id "<bead-id>" \
  --lane implementation \
  --workdir "<repo>" \
  --allowed-path "<repo>/scripts" \
  --acceptance-check "focused tests pass" \
  --tool-calls-soft 20 \
  --tool-calls-hard 30 \
  --output "<cwo-temp>/packet.json"
```

The normal operative packet requires exact server-side tool allowlisting.
Temporary detect-and-contain activation is a separate Tech Preview and cannot
make a packet dispatchable; it is summarized after the standard path below.

Packet version 1 is historical-inspection-only. Rendering or dispatching it
fails closed. Commitment version 1 is historical-inspection-only; commitment v2
is the production precommit authority contract.

Native worker packet version 2 is the production packet contract used at the
precommit and operative-release boundaries. It records effective budget, policy
provenance, reserve-derived interrupt thresholds, required control adapter,
validation lineage, and adjudication binding.

Packet version 3 is explicitly experimental and test-only. It adds `phase`,
`phase_contract`, `recovery_contract`, and `lineage_contract` framing. It is
never dispatchable in this release.

Promotion of packet v3 requires a future explicit policy migration:
precommit compatibility, operative-release compatibility, recovery compatibility,
and rollback compatibility evidence must be equivalent and reviewed before any
deployment. This sprint does not promote packet v3.

After the fresh native worker passes its no-tools trusted attestation, create and
arm the supervisor before sending the operative task:

```bash
python3 scripts/supervise_native_worker.py start \
  --packet "<cwo-temp>/packet.json" \
  --session-id "<session-id>" \
  --session-file "<session-jsonl>" \
  --agent-id "<native-agent-id>" \
  --state-file "<cwo-temp>/supervision.json" \
  --json
python3 scripts/supervise_native_worker.py arm \
  --state-file "<cwo-temp>/supervision.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --json
```

The remaining actions must run in one uninterrupted tool-orchestration turn:

1. Call native `send_input` and retain its submission ID.
2. Record that receipt within the policy arm window.
3. Poll every second with the same control-turn ID.
4. On exit code `2`, issue native interrupt, close the worker, and record both
   receipts before returning control to the model.

Do not place an assistant/model round-trip between `send_input` and the first
poll. This is a cooperative protocol: the lead runs each poll and acts on the
result, and no shipped component enforces the cadence. Record the submission and poll with:

```bash
python3 scripts/supervise_native_worker.py mark-dispatched \
  --state-file "<cwo-temp>/supervision.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --submission-id "<native-submission-id>" \
  --json
python3 scripts/supervise_native_worker.py check \
  --state-file "<cwo-temp>/supervision.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --json
```

Do not use a long `wait_agent` call as the monitor. A stale arm window, missing
dispatch receipt, wrong control-turn ID, late first poll, or late intermediate
poll fails closed as control loss. A `check` exit code of `2`
means interrupt or control loss. Immediately issue native interrupt, close the
worker, and record both receipts:

```bash
python3 scripts/supervise_native_worker.py finalize \
  --state-file "<cwo-temp>/supervision.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --control-action interrupt-confirmed --json
python3 scripts/supervise_native_worker.py finalize \
  --state-file "<cwo-temp>/supervision.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --control-action close-confirmed --json
```

For a clean completion, record `--control-action worker-completed`. If interrupt,
close, wait, or trusted session telemetry is unavailable, stop before dispatch.
Do not substitute another model or start an automatic salvage chain.

Use `scripts/check_native_worker_session.py --packet <packet-v2>` for an
independent or retrospective session check. `--budget-profile` remains available
for historical sessions without a packet. Lookup and status rules are:

- Default sessions root is `<CODEX_HOME>/sessions` or `$HOME/.codex/sessions`.
- `--session-id` lookup prefers exactly one filename containing the session id;
  duplicate or missing matches fail.
- If no filename match exists, the checker falls back to content scan; malformed
  unrelated files are skipped.
- Exit codes: `0` for compliant/soft-limit, `2` for hard-stop/model mismatch,
  `1` for parse/input errors.
- Segments follow `task_started` -> `task_complete` boundaries.
- A short startup grace covers the interval between task submission and the first
  trusted boundary; expiry is control loss.
- The supervisor audits creation, arming, dispatch receipt, decision transitions,
  and control receipts, not every poll. The execution dashboard reports
  arm-to-dispatch latency, first-poll latency, maximum poll gap, late polls,
  actual/interrupt/hard usage, reserve stops, and hard overruns.

The end-to-end rationale and failure model are in
[Native Worker Supervision](native-supervision.md).

### Concurrent admitted pool

Every delegated native worker is supervised; there is no unsupervised mode or
opt-out. One supervised worker remains the standard path. Running two or three
workers concurrently is an experimental Tech Preview, disabled by default. It
requires explicit opt-in, a fresh same-host adapter capability receipt, a fixed
cohort, safe workspace topology, deterministic admission, and the productive
admission-bound version-2 launcher, `run_admitted_native_pool`. Capacity four
and above is blocked.

Do not run several single-worker supervisors in parallel or treat a serialized
contract, receipt, preflight result, or proportionality assessment as dispatch
authority. See [Native Supervision Pools](native-supervision-pools.md) for the
admitted host API, topology, scheduling, leases, and rollback.

### Separate activation preview

The optional `--tool-enforcement-override` input is audit-only intent for a
separate offline detect-and-contain preview. Its self-hash does not grant
authority. A packet containing that intent is rejected by dispatchable packet
validation and cannot start `supervise_native_worker.py`.

The fixed activation runner accepts only `n1-read-only`, `n2-read-only` and
`n1-mutable`. Use `--dry-run` for non-consuming validation. Live execution
is retired. `--enable-tech-preview` refuses before input reads, claims or RPCs.
[Native Worker Supervision](native-supervision.md#separate-activation-preview) ·
[Native Supervision Pools](native-supervision-pools.md#temporary-audited-tool-boundary).

### Proof-period rubric (canonical native supervisor)

- Epic proof target: hard breaches 0; compactions 0; automatic salvage 0; control-loss <2%
- First-attempt completion: >=80% with no more than one independent validation per repair root
- Sol operative exceptions: 0 outside approved self-repair
- Track aggregate budget utilization, Sol reasoning tokens, total Spark tokens/calls, elapsed time, and operator interventions vs pre-delegation work
- Delegation ROI is not yet proven

### Bootstrap policy for native execution

Policy for CWO bootstrap operative execution is in
`policy/native-worker-execution.yaml`.

- `Sol` remains architecture and adjudication control only.
- Operative workerbees use fresh native `gpt-5.3-codex-spark` sessions.
- Each operative segment starts with a no-tools attestation gate using trusted
  control-plane/session metadata.
- Every new task segment is a fresh attestation boundary.
- `resume_agent` is forbidden by default for model-pinned operative work; explicit
  waivers remain quarantined until post-resume attestation exactly matches
  Spark.
- Missing/mismatched model output is quarantined and requires fresh Spark
  redispatch.
- Durable continuation is Beads checkpoint + fresh worker, not agent resume.
- Lane budgets are enforced as implementation/validation/review/publish-report-admin
  with soft/hard tool and time ceilings. Live interruption occurs at the
  reserve-derived threshold before the hard ceiling.
- Return statuses are `completed`, `blocked`, `needs-architect-realignment`,
  `budget-exhausted`, and `model-mismatch`.
- `needs-architect-realignment` is required when two distinct soft-limit
  dimensions are exceeded in one segment (for example tools + elapsed), or when
  any hard limit is hit.
- Realignment requires completed evidence, files touched, mutation state,
  decision required, bounded options, recommendation, remaining scope, usage,
  session disposition, artifact disposition, and validation state.
- Resume path for fixes is: reinstall/reload the skill, then resume from Beads.

### Size and realign operative work

A dispatchable native packet uses semantic work-estimate contract v2. It records
separate authority and operative routes, expected diff and behavior changes,
state/schema and self-hosting risk, affected contract/CLI/policy/telemetry
surfaces, regression and command complexity, and expected reads and mutations.
Historical v1 estimates remain readable but are not dispatchable.

Command-bearing `literal-command` and `read-only-validation` profiles receive a
canonical direct-execution contract during work-plan enrichment, before the
work-plan hash or precommit receipt is created:

```json
{"mode":"direct","checked_command_specs":[]}
```

That exact object is dispatch authority for the declared argv list. Packet
validation, prompt rendering, operative readiness, and supervisor startup all
fail closed when it is absent, altered, or carries checked-command specs. The
worker prompt renders each argv with shell-safe quoting, and the supervisor
accepts only the declared commands in order with paired terminal evidence and
zero exit status. Complex or mutation-sensitive command sequences continue to
use `checked-sequence-v1`; direct mode does not replace or bypass the checked
sequence runner.

Before packet construction, preallocate the packet ID and attempt nonce and run
the numeric p50/p90 fit through the separate precommit supervisor. Its rendered
prompt contains only the work-plan hash, task class, sanitized numeric
complexity dimensions, numeric aggregate allowance, decision vocabulary, and
required p50/p90 fields. It contains no paths, selectors, source excerpts,
commands, mutation instructions, or validation commands.

```bash
python3 scripts/supervise_native_precommit.py create \
  --packet-id "<preallocated-packet-id>" \
  --attempt-nonce "<unique-attempt-nonce>" \
  --work-plan "<cwo-temp>/work-plan.json" \
  --session-id "<session-id>" \
  --session-file "<session-jsonl>" \
  --agent-id "<native-agent-id>" \
  --workdir "<target-worktree>" \
  --state-file "<cwo-temp>/precommit-state.json"

python3 scripts/supervise_native_precommit.py arm \
  --state-file "<cwo-temp>/precommit-state.json" \
  --control-turn-id "<unique-control-turn-id>"
```

Send the exact `fit_prompt` from the state through the native control surface,
then bind the submission and poll every second with the same control-turn ID.
No assistant/model round trip may occur between submission and the first poll.

```bash
python3 scripts/supervise_native_precommit.py mark-dispatched \
  --state-file "<cwo-temp>/precommit-state.json" \
  --control-turn-id "<unique-control-turn-id>" \
  --submission-id "<native-submission-id>"

python3 scripts/supervise_native_precommit.py check \
  --state-file "<cwo-temp>/precommit-state.json" \
  --control-turn-id "<unique-control-turn-id>"
```

The first observed function/custom-tool call, compaction, model mismatch,
workspace mutation, partial or rewritten JSONL boundary, lease collision, or
control loss requests immediate interruption and quarantines the attempt.
Telemetry enforces detection and interruption; it does not claim
pre-execution interception.

After a clean completion, record `worker-completed`, then `close-confirmed`,
and issue the receipt. Interrupted or control-failed attempts instead require
interrupt confirmation before close and cannot issue an accepting receipt.
Commitment v2 and the candidate packet derive identity and activity authority
only from that receipt. Any PM work-plan change requires a fresh worker, nonce,
prompt, and receipt.

The resulting candidate packet is explicitly `precommit-validated`,
structurally reviewable, and has `operative_dispatch_authorized=false`.
Operative entry points accept it only after `complex-work-orchestration-fsh.3`
adjudication is bound through a short-lived `operative-authorized` evidence
object for that exact packet, work plan, precommit receipt, and positive canary
receipt. A policy release never makes an unbound candidate dispatchable.

During execution, `scripts/cwo_core/native_progress.py` compares the commitment
with observed calls, runtime, tokens, reads, mutations, tests, and artifacts.
Early warnings return evidence and revised estimates to the PM. Within the
original objective and aggregate allowance, the PM may refine and redispatch a
smaller Spark packet, ask the current architect one bounded reasoning question,
or split material work. Operator approval is reserved for actual protected
boundaries, not routine estimation correction. Reports retain productive
artifacts and show calibration error instead of classifying all interrupted
work as waste.

### Worktree authority and closure convergence

A native worker can inherit the host shell's original cwd even when its packet
targets an isolated worktree. Treat packet `scope.workdir` as authoritative:
run every command there and bind mutation baselines, allowed paths, and receipts
to that same worktree. Agent-reported cwd is not evidence of the write target.

Activate closure pressure when acceptance or independent validation starts.
While it is active, continue the current work unit instead of creating a routine
repair child, and record one disposition: `retain`, `correct`, `quarantine`,
`defer`, or `close`. Scaffold this state explicitly:

```bash
python3 scripts/scaffold_workgraph.py \
  --closure-pressure-active \
  --closure-action continue-current-work-unit \
  --closure-disposition correct
```

The convergence ledger and replay are append-only. Historical unknowns remain
null; replay must not rewrite old receipts to fit a newer schema.

New ledger records can include `delivery_accounting` with a `classification` of
`initial-delivery`, `correction`, `mixed`, or `unknown`. Use the same
`original_ref` for a requirement or delivery across its first acceptance
decision and later corrections. For correction or mixed work, record the
`discovery_source` and reuse one `corrective_pass_id` in each record of that
pass. Record `first_acceptance_outcome` only for an observed first attempt.
The report calculates a first-pass rate when every known delivery has a
consistent first outcome. Tool counts, tokens, and elapsed time remain usage
measurements.

```bash
python3 scripts/replay_epic_convergence.py \
  --input "<ledger-or-summary-a.json>" \
  --input "<ledger-or-summary-b.json>" \
  > "<cwo-temp>/convergence-summary.json"
python3 scripts/render_execution_status_report.py \
  --convergence-summary "<cwo-temp>/convergence-summary.json" \
  --format terminal
```

The report presents absolute counts for productive, validation, attestation,
fit, monitoring, recovery, PM, architect, and unknown calls, plus each replay
target's result. Main-thread model and effort detection supplies an advisory
recommendation only. The user-selected effort remains authoritative; CWO must
not halt or change effort solely because the recommendation differs.

### Checked command execution

Use a structured checked-command specification for nested source, quoting,
pipes or redirects, generated arguments, and mutation-sensitive commands:

```bash
python scripts/run_checked_command.py command-spec.json --output command-result.json
```

The wrapper performs preflight and execution in one invocation. It uses literal
argv with `shell=False`, or materializes exact typed shell/Python source,
validates it, hashes it, and executes those same bytes. Nested JSON and regular
expressions receive deterministic preflight. A `command-construction-failed` result detected before execution with zero
mutation is recoverable and does not quarantine source.
Hash mismatch, scope or security violation, unattributed mutation, or execution
without evidence requires quarantine. The result hashes file contents and records
`mutation_observation: workspace-only` when both workspace snapshots finish.
The scan covers visible entries under the workspace root except for Git, Beads,
audit, and Python cache directories. It records symlink targets without following
them. Out-of-workspace writes and changes reversed between snapshots are unobserved.
An incomplete pre-execution scan blocks launch and an incomplete post-execution scan
requires quarantine. After launch, an incomplete observation leaves
`mutation_started` unknown (`null` in JSON).

Checked execution requires Linux child supervision. The supervisor settles the
command and its remaining descendants before the post-execution scan. An
unconfirmed cleanup requires quarantine. Use OS containment for untrusted
commands or when the check must enforce a filesystem boundary. The schemas are
`schemas/checked-command-spec.schema.json` and
`schemas/checked-command-result.schema.json`.

### Session and artifact disposition

A stopped worker and its output are separate decisions. The session disposition
records whether the worker may continue; the artifact disposition records what
may happen to the work already produced.

- Model mismatch rejects the artifact. It is never validation-eligible.
- Context compaction quarantines the session and requires architect adjudication
  of the artifact.
- A budget-only overrun quarantines the session but may send the artifact to one
  fresh independent validation attempt.
- A passed independent validation accepts the artifact. A failed attempt rejects
  it and ends the path; CWO must not start an automatic salvage chain.

Both dispositions and the validation attempt state are emitted by
`scripts/check_native_worker_session.py`, required in newly generated native
worker returns, and included in the execution report dashboard.

### Exceptional Sol break-fix

This procedure applies when the Sol architect must repair a self-hosting CWO
orchestration incident. Obtain operator approval for that exact exception in the
current interaction and record it before work begins. Routine coding escalation
uses a separate worker attempt with the ordinary routing controls.

```bash
python3 scripts/authorize_sol_breakfix.py \
  --allow-sol-breakfix \
  --operator-approval-ref "current interaction" \
  --bead "<incident-bead>" \
  --incident-kind self-hosting-orchestration \
  --scope "<bounded incident repair>" \
  --expires-after-bead "<incident-bead>" \
  --waiver-reason "<why native Spark cannot safely repair its own harness>"
```

The authorization is warning-bearing, audited, forbidden as an automatic
fallback, and invalid for convenience, speed, quota substitution, or ordinary
feature work. It expires when the named Bead closes. A fresh native Spark lane
must independently validate the result before publication.

### Enterprise Evaluation Targets

For medium enterprise and larger disconnected work, the registry includes two
large-cluster profiles that are deliberately marked as candidates:

- `rhoai-architect-nemotron-3-ultra-550b-a55b-fp8` uses
  `RedHatAI/NVIDIA-Nemotron-3-Ultra-550B-A55B-FP8-dynamic` for deep
  architecture, security/malpractice review, and synthesis.
- `rhoai-architect-glm-5-2-fp8` uses `zai-org/GLM-5.2-FP8` for long-context
  architecture, large work-graph briefings, PM summarization, and synthesis.
- `rhoai-architect-glm-5-2-bf16-thinking` uses the GLM-5.2 BF16 endpoint for
  thinking-enabled primary architecture tests and synthesis input.
- `rhoai-reviewer-llama-4-maverick-17b-128e-fp8` uses
  `meta-llama/Llama-4-Maverick-17B-128E-Instruct-FP8` for multimodal or
  general review work. It is not the primary x-high architecture substitute.

These candidates are deployment-neutral. Record the actual accelerator, fabric,
topology, vLLM flags, context window, smoke-test results, and representative CWO
packet results for the cluster being promoted. Do not turn one lab topology into
a public category name.

Before promoting either enterprise evaluation target, record evidence for:

- `nvidia-smi topo -m`
- `nvidia-smi topo -p2p w`
- CUDA `p2pBandwidthLatencyTest`
- NCCL `all_reduce_perf` for the intended 8-GPU or 16-GPU shape
- vLLM startup with exact model, context, parser, and tool-call flags
- `/v1/models` and `/v1/chat/completions` smoke tests
- representative CWO architect and synthesis packets
- evaluator scoring and architect adjudication

Use enterprise candidate environments only after that benchmark gate is
satisfied. Until then, keep `airgapped-rhoai` as the reasonable practical
default.

### Profile Resolution

`scripts/render_harness_dispatch.py` resolves the role binding first:

1. The execution environment chooses the bound harness and agent for the role.
2. A bound `model_profile` supplies the model alias and default variant.
3. The access profile records the access class and configured env var names.
4. `--model-profile` can choose another approved profile explicitly.
5. `--model` is an operator override and disables model-profile details for
   that dispatch, while the role's access profile still records the access path.
6. `--model` and `--model-profile` are mutually exclusive.

The internal and local model-profile renderer creates a prompt, hash, suggested
command, and reviewable envelope. External executor bindings require the
[approved contractor packet workflow](external-contracting.md#dispatch-flow).
For a ChatGPT Pro master review, [prepare the approved packet for the Chrome plugin](chatgpt-pro-browser.md) in Codex CLI or the ChatGPT desktop app. Astra and ChatGPT Pro share the lead’s OpenAI provider family. [Panel selection](model-roles-and-second-opinions.md#choose-a-second-opinion-panel)

## Harness Decision Matrix

| Harness | CWO fit | Initial decision |
| --- | --- | --- |
| Codex CLI | Best-tested connected architect and integration shell. | Keep as default connected adapter. |
| OpenCode | Non-interactive CLI, JSON output, agents, provider flexibility, local OpenAI-compatible support, permission controls. | First v2 open-source exemplar. |
| Hermes Agent | Persistent/self-hosted agent with provider routing and vLLM support. | Later candidate after memory-loop governance review. |
| Goose | CLI, desktop, API, MCP, ACP, recipes, many providers, local model support. | Strong second-wave candidate. |
| OpenHands | CLI, headless, and containerized agent with LiteLLM and JSONL. | Later controlled-runtime candidate due runtime weight and approval risk. |
| Aider | Mature terminal pair-programming and OpenAI-compatible support. | Narrow coding helper adapter. |
| Cline | Strong IDE-local workflow and OpenAI-compatible configuration. | Human IDE workflow, not first scripted harness. |
| Pi | Minimal customizable harness with print/JSON/RPC/SDK modes. | Experimental; needs external sandbox and permission story. |

## Airgap Notes

In an airgapped zone, Codex CLI should not be treated as available. CWO still
has value if the local checkout includes the helper scripts, Beads is available,
and an approved open harness or manual operator shell can run the rendered
dispatch envelopes. OpenShift AI vLLM is the preferred local serving exemplar
because it can place model serving inside the controlled platform boundary, but
the generic OpenAI-compatible local profile remains available for other stacks.

## Lifecycle

CWO owns execution lifecycle state. A rendered harness dispatch starts at
`rendered` and can later move through `accepted`, `running`, `completed`,
`failed`, or `rejected` when a future adapter records those transitions. Until
that adapter exists, `scripts/render_harness_dispatch.py` only renders the
envelope and suggested command. Concurrent execution against the same Bead is
disabled by default unless a future profile explicitly allows it.

## Acceptance

Before promoting this beyond v2:

- `policy/harness-registry.yaml` and `policy/execution-environments.yaml`
  validate cleanly.
- `policy/model-profiles.yaml` records role substitution, public Hugging Face
  model IDs, confidence, deployment boundaries, and vLLM endpoint assumptions.
- `policy/access-profiles.yaml` records Codex, external, browser, local,
  RHOAI, GLM, and human access classes without credential values.
- `schemas/execution-environment.schema.json` and
  `schemas/harness-dispatch-envelope.schema.json` match runtime fields.
- `schemas/model-profile.schema.json` matches runtime model-profile fields.
- `schemas/access-profile.schema.json` matches runtime access-profile fields.
- `scripts/render_harness_dispatch.py` renders versioned OpenCode artifacts
  with lifecycle state, capability requirements, model profile metadata, and no
  execution by default.
- Tests cover profile references, OpenCode exemplar assumptions, secret-free
  dispatch artifacts, and repository validation.
- Public docs explain Codex as a default environment, OpenCode as the v2
  exemplar, and OpenShift AI vLLM as the local serving exemplar without
  implying any external sharing in airgapped mode.
