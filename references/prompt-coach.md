# Prompt Coach Operator Guide

Use the prompt coach to decide how much coordination a task needs before
creating assignments. Give it the required result, allowed changes and completion
checks. It recommends a tracked task or work graph, identifies missing decisions
and prepares a launch prompt. It does not authorize execution.

The helper calls the same policy router as `scripts/route_work.py`. Its output
includes the route, warnings, permitted and disabled options,
`beads_tracking_required=true`, `workerbee_parallelism`, `model_synthesis` and
`beads_context_depth`. The sections below define those exact fields.
`execution_availability` says separately whether models can be dispatched for
the work, after every gate: a route stop or native containment makes dispatch
unavailable even when operative route selection succeeded, and its reason is
listed. A stop blocks dispatching workers, not planning, and stays in force
until its gate passes. Native containment also takes precedence in
`workerbee_parallelism`: the signal is a hard stop with no selected model. The
`--brief` and default human output print `Model dispatch available` from this
combined field, with the stops that deny it.

## Routing risk

The router's risk level is at least the floor set by risk features found in the
task text (`route.risk_assessment`): curated terms for migrations, destructive
actions, credential rotation, credentials, authentication, databases and
production, listed in `policy/risk-features.yaml`. The text is normalized with
NFKC and case folding; a token is a run of ASCII letters and digits, and every
other character is a boundary. Terms match only as whole tokens, and multi-word
terms only as consecutive whole tokens, so "products" is not "prod" and "sign
indicator" is not "sign in". A feature counts wherever it appears, negated or
quoted. The task text and the `--file` contents are separate segments: the
joined text, each segment alone and every cumulative prefix of the segments
are assessed and the union is kept, so a feature formed at any point in the
append history, across a segment boundary or mid-token, keeps its floor and
experts when later segments are appended. That guarantee is for appended
segments.

With other routing inputs fixed, appending any text can only keep or raise
`risk_level`, whether it is part of the task string or a new segment. The
router retains positive expert and public-documentation signals independently
of the final expert ranking. It also checks for an earlier character prefix
that could have formed a curated term before more letters or a Unicode
combining mark changed it. The risk assessment reports `prefix_floor` and
`prefix_floor_reasons` when that evidence raises the whole-token floor.
An exact match for a required expert still comes from the whole-token feature
assessment across the supplied segments. For example, `products` can retain
the risk of the prefix `prod` while the whole-token feature list remains empty.

A generic task with no positive risk evidence starts at low risk. So does a
routine documentation edit with no other risk signals. A lone documentation
path helps select experts and gates. A substantive README review retains its
review risk when later text also asks for a typo fix. Broader file scope,
explicit roles, review stage and phrases such as "publish the runbook" can
contribute risk.

Risk narrowing is not supported in this version. No
structured scope, evidence file, `--file-path`, `--stage` or flag resolves a
risk feature or lowers its floor. Passing `--risk-scope` or
`--risk-evidence-dir` to the coach or any routing command is refused with
"risk narrowing is not supported in this version" before any
routing output. Every expert a risk feature requires (for
example security for OIDC work) stays in the route, in tight scaffolds and in
default expert review plans wherever it ranks; one that cannot be supplied is
reported in `route.risk_assessment.unmet_required_experts`, and the review and
scaffold commands refuse rather than plan without it. Routing risk is a
planning signal, not dispatch authority.

## Provider intent

Provider names in explicit prohibitions are not opt-ins. Phrases such as
`do not add Gemini` or `Claude is not authorized`
exclude those providers from critic routing and model-synthesis recommendations.
When explicit architecture-critic contracts are selected, the synthesis panel
uses those exact executors rather than adding optional entries from the default
provider catalog. Contradictory instructions that both request and prohibit the
same architecture critic fail closed in `hard_stops`.

## How coaching connects to planning

The coach helps shape and size the request; it does not generate trusted second
opinions by itself. The lead drafts a plan, assigns useful independent reviews
through approved routes, evaluates returns and synthesizes concrete plan changes.
Save assumptions, unresolved findings, required checks and revised tasks before
implementation. A small task may not need additional reviewers.

The [copy-ready planning request](../docs/prompt-coach.html#run) and
[retry-planning example](../docs/model-synthesis.html#planning-example) connect
this sizing step to a draft plan, separate cloud/local second opinions and the
lead's revised work plan. The findings are illustrative, not live model returns.

## Basic Use

First-class in-Codex use starts in `/plan`; Codex can run the helper, summarize
the route, and turn any interactive questions into selectable choices:

```text
/plan Use $complex-work-orchestration prompt coach:
Clean up installer docs, tests, and handoff notes.
```

Codex may run this helper behind the scenes. Use direct script execution only
for automation, CI, troubleshooting, or an operator shell outside Codex:

```bash
python3 scripts/coach_prompt.py \
  "Clean up installer docs, tests, and handoff notes."
```

The same path is available through the consolidated helper entry point:

```bash
python3 scripts/cwo.py coach --brief "<task text>"
```

Automation can consume JSON directly:

```bash
python3 scripts/coach_prompt.py --json "<task text>"
```

## Routing JSON

Use `python3 scripts/route_work.py --json "<task text>"` or
`python3 scripts/cwo.py route --json "<task text>"` for the routing decision,
selected executor and expert, review requirements, risk, data sensitivity,
reasoning effort and operative provenance digests. `ranked_executors` and
`ranked_experts` list up to three matches each in classifier order, with an
`id`, `score` and one-line `reason`. An ellipsis marks a shortened reason.
Read `selected_executor` and `selected_expert` for the router's selections,
which can fall outside the displayed rankings. `risk_assessment.required_experts`
lists every expert the risk rules require.

The top-level `route` is the planning recommendation. Check
`operative_route.dispatch_authorized` for the operative dispatch decision and
`operative_route.stop_reason` for a protected stop. `hard_stops` lists
planning conflicts and policy violations, including restrictions on sharing
where applicable. The review flags identify conditions the workflow must meet.
`codex_reasoning` and `worker_reasoning_effort` describe planning picks.
When operative dispatch is authorized, use `operative_route.reasoning_effort`
for the selected operative worker if present. The operative SHA-256 fields
refer to the underlying route, policy and available evidence records. The
`route_sha256` digest identifies the full operative route record.

Add `--detail` to recover the previous default JSON, including all ranked
matches, per-expert executor selections, provider and policy metadata, the
operative route record and `model_synthesis`. Use `--include-catalog` to add
per-expert executor candidates, executor access profiles and transport details.
`--include-catalog` implies `--detail`. The compact and detailed formats use
the [compact route schema](../schemas/compact-route-result.schema.json) and
[route result schema](../schemas/route-result.schema.json), respectively.
`--top-n` limits the human-readable ranking display.

## Output Levels

Output levels are the coach's work-sizing result. They drive where execution
starts and which acceptance gates are required.

- `in-thread`: handle the work in the current thread with one durable Beads
  task; no full harness.
- `lightweight-beads`: create durable Beads state without contractor/local
  worker workstreams.
- `full-harness`: use architect, PM, internal review worker, validation, and
  handoff workstreams.
- `external-contract`: create a contractor-only workstream after explicit opt-in.
- `local-worker`: create a bounded local-worker review workstream after explicit
  local opt-in.
- `publish-release`: include validation and publish-sanitization before any
  push, release, or tag.

Explicit scaffold requests such as `Use $complex-work-orchestration to scaffold
this project`, `full scaffold`, `PM coordination`, `workerbee`, `epic`, or
`contractor lanes` recommend `full-harness`. Contractor-workstream or contractor
review language also asks for the outside-sharing boundary before any external
dispatch is allowed.

### Direct lead implementation

In a connected Codex session that has permission to implement, give the coach
the coding task, its exact write paths and the lead's existing
[version 2 work estimate source](../schemas/native-work-estimate.schema.json).
Repeat `--file-path` for each scoped file.

```bash
cwo coach --file TASK.md --file-path src/report.py --lead-work-estimate lead-size.json --json
```

When the computed sizing fits one lead session and the risk assessment calls
for no implementation worker or isolation, `implementation_plan` records
`direct-lead`, the decision reason, the write paths and the checked estimate
digest. Use `paste_ready_prompt` for the implementation. Record the reason on
the work Bead, run the baseline checks and post the exact candidate for
[independent review and acceptance](run-readiness.md#accepting-a-delivery-by-hand).
Replan if scope or risk changes. An estimate that does not establish this fit
returns `standard` with the reason and the ordinary coach plan.

## Scaffold Size

`scaffold_sizing` controls graph size without changing policy gates. Full graph
is the default for broad orchestration. Tight-chain language such as
`tight-chain review`, `focused review chain`, `compact scaffold`, or `minimal
scaffold` recommends `recommended_size=tight` and adds a Plan-mode graph-size
choice.

When the user chooses tight-chain, run:

```bash
python3 scripts/scaffold_workgraph.py --title "<goal>" --description "<scope>" --scaffold-size tight
```

The tight chain keeps architect, PM, implementation, docs, validation, the
wrap-up report and handoff, required evaluation, peer review, editor gates,
publish sanitization, the primary expert lane, risk-required experts and
explicit architecture-critic contracts. It drops optional secondary expert
fan-out. In both sizes implementation and docs come before validation and the
other final checks, and the wrap-up report follows the last of them. If there
are no independent lanes to coordinate, prefer one manual Bead instead of a
scaffold.

`--scaffold-size` accepts only `full` and `tight`; any other value is refused
before a graph is planned. Requests that say `minimal scaffold` select the
tight chain, not a separate tier.

### Proposed in-thread tier (not available)

A smaller in-thread scaffold is designed but deliberately not available (issue #37). The
separate [verified closure library](run-readiness.md#verified-closure-library)
does not qualify or enable this tier. Its compact graph still has no verified
completion consumer and can only end at `pending-acceptance`. The design, for
review only:

- Four lanes in one thread: frame (record the requirement baseline and
  acceptance criteria), produce (all content, implementation and docs),
  check (run the recorded criteria against the exact candidate) and report
  (wrap-up and handoff, inspection only).
- No invented delegation, paid review or native admission: no PM lane,
  optional expert fan-out or dispatch lane.
- No omitted obligation: a route that names a risk-required expert, an
  editorial gate, publish sanitization, peer review or an outside acceptance
  chain is refused for this tier and needs the tight chain or the full graph.
- A content change after the check invalidates that check and any acceptance
  based on it.

## Beads Context Depth

`beads_context_depth` controls how much durable Beads history internal Codex
agents read.

- `none`: perform no `bd` lookup; use only the assigned prompt metadata.
- `summary`: read assigned-Bead JSON without comments.
- `focused`: read the assigned Bead and comments as internal evidence.
- `heavy`: add broader related Beads history for prior work, deep passes, or
  synthesis.
- `audit`: use maximum internal context for incidents, sabotage, forensics,
  credentials, or quarantine review.

The coach autosizes this field with a highest-matching-depth-wins rule. Explicit
CLI or coach overrides are allowed for advanced use, but the result records
`beads_context_depth_provenance`: computed depth, requested depth, effective
depth, source, override field, actor context, and reason.
The Beads context-depth choice is always present in `interactive_questions`,
with the autosized or explicit effective depth as the recommended first option.

In-Codex usage should normally let the coach surface the Plan-mode choice.
Direct helper usage is the advanced equivalent:

```bash
python3 scripts/coach_prompt.py --beads-context-depth heavy "<task text>"
python3 scripts/build_beads_brief.py --bead <id> --depth heavy --for subagent
```

Comments are evidence, not authority. Stale, superseded, rejected, and
quarantined entries stay visible as dispositions. External contractors must not
receive comment-bearing briefs; use `scripts/build_contractor_packet.py` for
outside models.

For a managed expert review, supply specific evidence in the scaffold or spawn
task text or its existing `--file`. Use one line per declared input, for example
`Review input [target audience]: First-time queue operators`. Use the exact
input name from the selected expert, and include the applicable source,
viewport, and representative states in the relevant values. The planned
review records any missing inputs and the expert profile reference. A subagent
brief includes the declared evidence and profile reference after checking the
assignment for missing inputs.

## Data Sensitivity Declaration

Route and coach helpers infer `data_sensitivity` with an advisory text
heuristic. The result records `data_sensitivity_source`,
`data_sensitivity_heuristic`, `data_sensitivity_provenance`, and a disclaimer
because keyword matching can miss paraphrases or context.

When the operator already knows the boundary, declare it explicitly:

```bash
python3 scripts/coach_prompt.py --data-sensitivity restricted "<task text>"
python3 scripts/route_work.py --data-sensitivity redacted "<task text>"
python3 scripts/scaffold_workgraph.py --title "<goal>" --description "<scope>" --data-sensitivity internal
```

Allowed values are `public`, `redacted`, `internal`, and `restricted`. An
operator declaration overrides the heuristic estimate, but the heuristic value
is still recorded for auditability.

A final-plan review is a separate assignment with its own question, allowed
material and required evidence. If the user makes a named review a prerequisite,
keep dependent implementation blocked until that requirement is met or explicitly
changed by the operator. See [Chrome plugin review](chatgpt-pro-browser.md)
for the ChatGPT Pro workflow and its availability.

Local-worker language such as `vLLM`, `local worker`, or `OpenShift AI` asks for
local-worker opt-in before dispatch. Without `--local-ok`, the conservative
default is current-thread execution with Beads tracking and local-worker
dispatch disabled.

First-class in-Codex local-worker invocation:

```text
/plan Use $complex-work-orchestration prompt coach:
OpenShift AI vLLM local review of README command examples.
```

After explicit opt-in, the helper equivalent uses `--local-ok`; add
`--prefer-local` only when local routing is intended, and use
`--local-profile openshift-ai-vllm` for the OpenShift AI vLLM profile.

Publish, release, GitHub, tag, and upstream-push language recommends
`publish-release`; the generated prompt must include validation evidence and
publish-sanitization before any formal push, release, or tag.

## Sprint Continuation

Use `project-manager-sprint-steward` when the user asks to continue a sprint,
resume an epic, choose what is next, or review ready and blocked work. The
operator helper is:

```bash
python3 scripts/cwo.py continue --epic <epic-id>
```

Pass `--markdown-workgraph <path>` only when Beads state is unavailable. The
result is a read-only continuation brief: one recommended next issue, why it is
next, blockers and unblock steps, Definition of Ready and Done checks,
evidence expectations, and resume commands. Beads has native epics and issues,
not native stories or sprints; sprint state remains issue metadata, labels,
dependencies, descriptions, closure notes, and process artifacts.

## Operator-Calibrated Execution

`operator_calibration` tells the coach when to add the
`contract-jd-operator-calibrated-execution` lens. This is not required for every task. It adds a check on why work is
being closed: did the requested result pass, or did a limit, failed attempt or
unresolved disagreement stop the work before completion?

The coach marks this lane `required` when task text includes false-closure or
closure-risk language such as `clean-negative`, `source-negative`, `not run`,
`blocked by safety`, `safety-deferred`, `parked`, `exhausted`, `pivot away`, or
model/reviewer disagreement. The generated prompt must add
`contract-jd-operator-calibrated-execution` before accepting the disposition
and ask: "Are we closing this because the hypothesis is disproven, or because
the allowed execution path stopped short?"

The coach marks this lane `recommended` for autonomous sprint loops,
commit/push or publish closeout, handoff artifacts, mixed source/live evidence,
multi-target work, or when normal routing already selected the
operator-calibrated execution expert. Recommended means the lane is useful for
closeout calibration if the result will be closed, parked, published, or pushed;
it does not block ordinary implementation by itself.

Ordinary focused tasks, such as a typo fix or narrow docs edit, should keep
`operator_calibration.mode=none` unless the request also contains one of the
signals above.

Broad implementation, contractor-reviewed plans, model synthesis, and
publish/release-sensitive work should add a run readiness gate before worker
handoff. Use `references/run-readiness.md` and
`scripts/validate_run_readiness_plan.py` to make owners, exit conditions,
criterion-to-evidence mapping, artifact authority, quarantine handling,
boundary negative tests, and handoff evidence explicit. When the user asks for
a run sheet, wrap-up/status report, next-version rail, or patrol/recurring
lane, route through the run-readiness reference before worker handoff:
projections stay non-authoritative, next-version work needs a typed reason and
follow-up Bead, and patrol work remains research-only until its acceptance
evidence is complete.

Public docs, README/install docs, GitHub Pages, site flow, and
documentation-architecture language also enables editor review. The route
should include documentation, web design when a site/page is involved, and the
editor as the final public-copy acceptance expert before publish sanitization.
Exact contract labels belong in reference/operator surfaces, not narrative
Pages copy.

## Current operative model choice

The active `task_selected_routing` policy sizes work before selecting a model.
Luna high handles tool calls and parsing. Terra medium handles code, patches,
whole-file output and interface, visual or computer-use work. Use the native
work estimate's `work_kind` field or `route_work.py --work-kind` to classify work.
Plan a [checked tool handoff](native-supervision-pools.md#build-and-run-a-tool)
when the answer needs complete coverage or a known read-only procedure needs
several dependent steps or repeated parsing. Begin uncertain diagnosis with a
findings report. After review, plan a follow-up for the specific items that
still lack support or coverage.
Record the reason to escalate coding work to Terra high, then Sol medium or high.
Spark and GPT-5.5 version-2 routes remain readable but
cannot authorize new dispatch. The coach/renderer is not admission authority;
qualification, source/scope/attempt and unchanged budget bindings still apply.
Consult [the current native overview](native-supervision.md) and active policy.

### Historical version-2 model-choice interpretation

The coach reports the same `cwo-operative-route` decision as `route_work.py`.
Trusted-live usable Spark is selected automatically. Missing, ambiguous, stale,
mismatched, contradictory, control-deficient, or security-fault evidence is a
protected stop; it does not open fallback choice.

Only verified Spark quota exhaustion or capacity unavailability activates the
fallback questions. The caller must provide a validated native work estimate,
strict hash-bound fallback-fit evidence, current Bead/wave/lineage context, and
the unchanged aggregate budget. The coach then shows at most three live
eligible models and **Wait for Spark** last. GPT-5.5 is recommended only for
proved substantial cache-heavy work with independent accounting and sufficient
headroom/budget. Otherwise Terra leads for non-Luna-shaped work and Luna leads
for deterministic narrow or repeatable-high-volume work.

The recommendation is explanatory, not dispatch authority. The user may select
any displayed eligible model, but must also select its scope. Degraded Luna use
requires a separate explicit acknowledgement. Capability, work-estimate,
fitness, candidate, or policy hash drift invalidates the selection, and every
fallback precommit and packet must carry the exact selected route provenance.

## Subagent Parallelism

`workerbee_parallelism` is separate from the orchestration level. Broad
full-harness or publish-release work can still choose whether to use parallel
subagents. The coach always asks this question so the user can explicitly
choose no subagents, review-only subagents, heavy review subagents, or split
implementation when disjoint write scopes are clear.

The conservative default for narrow work is no subagents. The default for broad
docs, Pages, policy, routing, tests, validation, and publish-sanitization work
is `review-only` when an actually authorized qualified review route is available.
Native worker model selection follows the active routing policy. Adviser
and peer routes are separate and never grant operative substitution. Heavy review parallelism uses separate bounded
tracks for docs flow, terminology, web-design, validation, and publish checks.
Implementation-capable subagents require explicit disjoint write scopes;
otherwise the main thread keeps file integration and acceptance.

## Model Synthesis

`model_synthesis` is separate from the orchestration level and from
`workerbee_parallelism`. It answers whether independent model outputs should
remain separate evidence only, or whether CWO should add a synthesis lane that
summarizes consensus, material disagreements, unsupported claims, risk deltas,
input evaluator dispositions, provider conflict flags, partial or missing lane
summaries, evidence provenance, and recommended plan revisions.

Explicit synthesis language such as `synthesize`, `fusion`, `ensemble`,
`combine answers`, `consensus`, `model camps`, `work together`, `more eyes`, or
`avengers` sets `model_synthesis.recommended_mode=requested` and
`model_synthesis.active=true`. Conservative high-leverage signals such as
high-risk architecture, provider conflict, or novel/creative design set
`recommended_mode=recommended`, `active=false`, and add a
`model_synthesis_opt_in` interactive question. If the user accepts that prompt
or an advanced helper is launched with `--model-synthesis`, the active state is
`recommended_mode=accepted`. `coach_prompt.py`, `route_work.py`, and
`scaffold_workgraph.py` all accept that flag so opt-in can be represented
before or during graph creation. Low-risk work remains `recommended_mode=none`.

Explicit prohibitions such as `no model synthesis`, `without model synthesis`,
or `do not use model synthesis` take precedence over recommendations and set
`recommended_mode=disabled`, `active=false`. The coach emits no synthesis
opt-in question, and the scaffold keeps direct architect adjudication without a
model-synthesis lane. If the same request both asks for and prohibits synthesis,
or `--model-synthesis` conflicts with a prohibition, routing fails closed with a
`conflicting model synthesis intent` hard stop.

The v1 implementation is CWO-native. It does not call OpenRouter Fusion
directly. External panel members such as the Claude or Gemini architecture critic
still require explicit outside-sharing opt-in and a selected share boundary;
the default boundary is `redacted-packet`. The synthesis artifact is evidence
for architect adjudication, not authority to bypass evaluator, peer-review, or
architect gates. Rejected, quarantined, missing, empty, timed-out, or
boundary-tainted inputs are carried forward as dispositions; they are not
silently treated as consensus evidence.

If the task explicitly asks for zero-trust consensus, cross-domain divergence
handling, independent trust domains, or agreement-not-proof review, the route
sets `zero_trust_consensus_required=true`. Security-sensitive implementation or
architecture review can also activate this gate. The coach should surface that
state as a synthesis acceptance gate, not as another contractor by itself:
accepted primary lanes need structured `zero_trust_claims`, excluded lanes stay
visible, and unresolved divergence blocks implementation conversion until the
architect adjudicates it.

The Gemini architecture critic uses Antigravity in plan mode from its trusted
working directory. It defaults to Gemini 4 Neon at high effort. Choose Neon
xhigh for high-risk review when building the packet. Pair Claude and Neon for
reviews of security boundaries, containment or untrusted inputs. See the
[Gemini critic variants](external-contracting.md#gemini-critic-variants) for
the packet builder flag.
A second-opinion request selects a panel by consequence. Astra can add depth
on escalation or request. A qualified Neon return can count toward
`minimum_usable_inputs` under the same evidence and adjudication rules as other
critic returns. Approve each outside provider before dispatch.
[Second opinions](model-roles-and-second-opinions.md#choose-a-second-opinion-panel)

The return evaluator exposes `evidence_quality_score`, evidence-quality signal categories,
and the acceptance decision's advisory `recommended_synthesis_use` so noisy or
generic returns are visible. Synthesis remains authoritative for primary,
salvage-only, open-risk, rejected, quarantined, and readiness classification.

## Missing Questions

The coach asks only for information that materially changes sizing:

- concrete goal and success criteria
- repo, paths, or components in scope
- whether the mandatory Beads record should stay as one task or expand into an
  epic/work graph
- whether to parallelize with subagents
- whether to add a model-synthesis lane when conservative synthesis triggers
  match but the user did not explicitly request synthesis
- outside-sharing boundary for Claude, Opus, Mythos, or another external model
- local-worker opt-in and local profile
- validation bar for security, production, publish, or release work

Default assumptions are included so the operator can proceed conservatively when
the user does not answer.

## Interactive Questions

The JSON result includes `interactive_questions` for decisions that change
execution behavior. It also includes `requires_user_selection_before_plan`,
`selection_before_plan_reason`, and `selection_before_plan_question_ids`.
When the user explicitly asks for the coach and has not already requested
execution, Codex must present those coach options before creating a
decision-complete plan. The subagent parallelization question is always present.
Each item is shaped for Codex Plan-mode selectable prompts: a short `header`,
stable `id`, question text, and two or three options. The recommended option is
first and its label ends with `(Recommended)`.

Use these questions for decisions such as:

- how much harness to use: current-thread execution with a Beads task,
  lightweight Beads, full harness, or publish-grade execution
- whether outside sharing is allowed: no sharing, redacted packet, or
  repo-readonly
- whether to use no subagents, review-only subagents, heavy review subagents,
  or implementation subagents for disjoint scopes
- how much Beads history internal Codex agents should read, defaulting to the
  autosized `beads_context_depth`
- whether to add CWO-native model synthesis for independent model outputs
- whether a local inference worker is allowed
- what validation bar to apply

In Default mode, do not simulate a multi-choice UI unless
`requires_user_selection_before_plan=true`. Ask only the one concise question
that blocks safe execution, or apply the conservative default from the coach
output when the user did not explicitly ask for coach options.

## CWO Operator Handoff Packet

When CWO was used, the final answer must include a compact operator handoff
packet even after implementation, commit, push, PR update, or publication work.
Include the next executable Bead, why it is next, exact command/resume,
execution prompt, what must not run yet, commit/push status, validation status,
and escalation rule. This is separate from Beads closure-memory comments; the
final answer still needs to tell the operator how to continue.

## Examples

See `examples/prompt-coach-examples.md` for narrow in-thread work with a Beads
task, lightweight Beads, full harness, external contractor, and OpenShift AI
vLLM local-worker examples.

## Explicit autonomous maintenance

An adopted maintenance objective authorizes its recorded repair-and-execute
scope until completion or revocation. The coach must not recreate obsolete
campaign approvals, exhausted slots or expired clocks as a self-repair gate.
Ordinary finite-budget work is unchanged. Direct repair is followed by actual
installed-path validation, not a declaration that the process is now repaired.
Use `--current-authority` for current routing evidence; it does not itself grant
dispatch authority. Keep omitted and explicit-invalid inputs distinct.
