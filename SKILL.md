---
name: "complex-work-orchestration"
description: "Use for complex multi-session or multi-agent projects that need architect, project-manager, workerbee, contractor, Beads work-graph, validation, and handoff coordination."
metadata:
  short-description: "Orchestrate complex multi-agent work"
---

# Complex Work Orchestration

## When To Use

- work spans sessions, repos, environments, or agents
- the user asks for a coach, PM, architect, workerbee, contractor, model synthesis, prompt review, or handoff setup
- work needs durable state beyond chat history
- independent investigations can run in parallel
- release, lab, production, publication, or security risk needs architect judgment

Beads tracking is mandatory for non-trivial work. In ordinary Codex sessions, handle narrow fixes in-thread with one Bead.

## Operating Defaults

Registered N1 needs signed admission, provider disclosure consent and separate authentication.
Pools report refusals, archives and usage bounds.
Hard stops revoke provider connections before acquiring writer locks.
Ordinary pool withdrawal gives the current turn bounded grace. Interrupted
requests on published Codex retain verified usage bounds.
Raw native and generic pools stay held. Verify capability and model.
Campaigns, live activation, standalone calibration, tool-surface capture and maintenance observation are retired.
[Routes](references/native-live-route-holds.md) · Leads use host permissions. Controllers contain workers and hold
protected approvals and review evidence. [Threat model](references/security-threat-model.md#trust-on-the-supervisor-host)

- The opt-in architect profile loads `prompts/cwo-architect.md` in a fresh session. See `references/cwo-system-prompt.md`.
- Default to `no-outside-sharing`; ask only when an outside lane adds material value.
- Prefer review-only workers before implementation unless write ownership is disjoint.
- For local model calls, require `--local-ok`, an explicitly configured endpoint
  and original workload admission. Review and adjudicate the captured advisory
  return before implementation. [Local model dispatch](references/local-inference.md#dispatch).
- Size first. Sol high leads and adjudicates. Terra medium handles code, tools, interfaces, visuals and computer use. Luna high runs tools and parses results. Record reasons for [coding escalation](references/model-roles-and-second-opinions.md#why-cwo-chooses-models-by-task) (Terra high, Sol medium, Sol high) and explicit Sol high for [direct findings](references/native-supervision-pools.md#review-read-only-findings).
- Default mode is conservative. Explicit coach requests present coach options before plan creation unless execution was requested; Plan mode asks only questions that change execution.
- Keep model names and versions in policy and use executor aliases from `policy/executor-registry.yaml` in plans and docs.

## First Moves

1. Choose in-thread, PM-only, tight-chain scaffold, or full harness.
2. Ask Prompt Coach. [Size direct lead work](references/prompt-coach.md#direct-lead-implementation).

```bash
python3 scripts/coach_prompt.py "<task text>"
```

3. [Classify work](references/prompt-coach.md#routing-risk). Appends cannot lower risk. Details use `--detail`. Catalogs use `--include-catalog`.

```bash
python3 scripts/route_work.py "<task text>"
```

4. Check for stale local agent sessions before launching agents (signals nothing):

```bash
python3 scripts/cleanup_stale_agents.py --json
```

The CLI detects and prunes; termination flags report `termination-unavailable`. Use `--workspace-root <path>` above the repo.
`--dry-run` or `--no-prune-state` skips pruning. In-process `cleanup()` needs the original `owned_controller` and opaque
`owned_capabilities` from `cleanup_capability(receipt)`; KILL also needs `allow_kill_owned=True` and lifetime, context, age and ancestry checks.
A pidfd identifies one lifetime; registry records, argv and serialized fields grant no authority. See [cleanup limits](README.md#limits).

5. From your project, check Beads. Sync with a Dolt remote:

```bash
command -v bd
test -d .beads && bd ready --json || true
bd dolt remote list
```

If Beads is unavailable, use a temporary Markdown plan and report reduced
durability. Claim Beads sync only with a Dolt remote.

## Scaffold Choices

Use one Bead for narrow work because no smaller scaffold tier exists. A tight chain spans design through wrap-up.

```bash
python3 scripts/scaffold_workgraph.py \
  --title "<goal>" \
  --description "<scope>" \
  --scaffold-size tight
```

Use the full graph for broad, risky, multi-lane, reviewed, synthesized, or release-sensitive work. Add `--architecture-design` for the [design package](references/architecture-design.md).

```bash
python3 scripts/scaffold_workgraph.py --title "<goal>" --description "<scope>"
```

`--dry-run --format beads-graph` renders input for `bd create --graph`.
Normal execution creates Beads.

## Proportional Fast Path

Use `scripts/evaluate_proportional_execution.py --brief <path>` only for one ignored, ephemeral, or non-publishable artifact under 500 lines, 12 calls, and 600 seconds when identity, model, tool scope, deterministic checks, false mutation/access flags, and closed architecture/security/policy decisions are explicit. For delegated native execution, use the registered route through an authorized embedding host when configured.

`operative-readiness:v2` bounds hashed context units and mutation evidence:
three units or six reads warn; four or eleven require replanning.

## Routing and Maintenance Controls

- Set `work_kind`. Check roles and effort with `cwo models list`.
- Current dispatch needs verified model, tool profile, workspace, ownership,
  qualification, source image and attempt bindings. Caller JSON is evidence,
  not a grant. Omitted authority must not revive historical Spark dispatch. The absent-by-default `cyber_fallback` permits one unchanged, same-budget retry only with catalog access and an owner-private mark outside worker roots.
- Historical version-2 records remain inspectable. They cannot authorize new
  dispatch once the current routing policy is activated.
- Preserve ordinary finite budgets. Explicit mission-scoped maintenance may
  use an unbounded mission with finite per-operation reservations and timeouts.
  Never infer maintenance authority from a filename, worker return or summary.
- Fix and test authorized self-repair despite broken admission. Verify the
  repaired install, ownership and isolation before new operations. Retain old receipts and UNKNOWN findings.
- Diagnose and repair failures within scope. Revalidate bindings and rerun failed checks
  before resuming dependent work. Record blocker causes. Continue independent work.
- Consult the strongest authorized available adviser for unresolved architecture
  or repeated materially different failed repairs. Advice is evidence, not authority
  to waive a gate. Disclose genuine access/outage/security boundaries plainly.
- No stopped worker resumes. Use fresh identities after terminal failure;
  realignment remains nonaccepted. Containment precedes owned-state restoration.
- Get [standing approval](references/native-live-route-holds.md#standing-approved-delegation) for exact text via local `cwo-codex` (`cwo-delegation`). Run `cwo delegate` with approved task and baseline. Lead checks are advisory.
- Run `cwo delegate-pool` for edits, `new_output: true` creations or [findings](references/native-supervision-pools.md#review-read-only-findings). Get one [pool approval](references/native-supervision-pools.md#start-an-approved-cohort) per cohort. Review, escalate errors and follow up.
- Read [decline reasons](references/native-supervision.md#respond-to-a-foreground-decline). Correct and resubmit once when fixable. Report other declines and continue. Never wait in sleep loops.
- [Checked tools](references/native-supervision-pools.md#build-and-run-a-tool) support repeatable procedures and complete answers. Luna interprets results. Hosts answer directly.
- Patch approvals default to `whole-file` (64 KiB output, 8 KiB screened source).
  Use `source_range` with `unified-diff` for [ranged edits](references/native-supervision-pools.md#start-an-approved-cohort).
  Use `section-replacements` for [named sections](references/native-supervision-pools.md#edit-sections-of-a-large-file).
- Direct v2 launch requires trusted factory authority. Renew approvals after upgrades.
- Maintenance transactions use the explicit version-8 plan and opaque owner
  capabilities. Missing authority rejects before runtime adapter execution,
  including validate-only. The trusted parent selects/pins the installed factory.
- Qualification retains original provider/session/terminal/cleanup observations
  and independent checked execution. A serialized success Boolean is insufficient.
- Read-only semantic validation has zero consistent mutation claims and an
  actually enforced read-only sandbox/tool profile. Arbitrary tests and command
  prefixes do not establish read-only safety.
- Install only the coherent accepted projection, retain a backup, verify byte
  parity and loaded fresh-runtime identity, then prove productive, read-only and
  subsequent-operation behavior. Import success or a dry run is not completion.

## Reference Map

- [Guide](README.md), [Capabilities](https://gprocunier.github.io/complex-work-orchestration/#capabilities), [CI baseline](references/ci-validation.md), [handoff comparison](references/evaluation-evidence.md#interrupted-print-preview-comparison), [room-booking acceptance](references/evaluation-evidence.md#luna-whole-file-operator-acceptance), [isolated workshop coding comparison](references/evaluation-evidence.md#isolated-workshop-coding-comparison), [harder coding](references/evaluation-evidence.md#harder-coding-comparison), [LH-01](references/evaluation-evidence.md#lh-01-redesign)
- Prompt coach: `references/prompt-coach.md`
- External contracting and trust boundary: `references/external-contracting.md`
- Contractor briefing: `references/contractor-brief.md`
- Execution environments and local inference: `references/execution-environments.md`,
  `references/local-inference.md`
- Native supervision: `references/native-supervision.md`
- Multi-worker concurrency Tech Preview: `references/native-supervision-pools.md`
- Zero-trust consensus: `references/zero-trust-consensus.md`
- Run readiness: `references/run-readiness.md`
- Beads hook display: `references/codex-beads-hooks.md`
- Incident response and quarantine: `references/incident-response-playbook.md`
- Red Hat expert catalog: `references/redhat-expert-catalog.md`
- [Workflow](docs/workflows.html), [local-worker](docs/local-workers.html) pages from `docs/src/`.

`policy/` is the machine-readable control plane; `templates/`, `experts/`,
`schemas/`, and `examples/` provide reusable artifacts.

## Contractor And Local Worker Gates

Outside packets require opt-in, one primary `contract-jd-*` label, guard labels, a share boundary,
provider metadata, redaction, validation, audit and [sizing](references/run-readiness.md#dispatch-readiness).
[Screen packets and returns](references/external-contracting.md#return-screening), normalize returns and get architect adjudication.
Choose [Gemini effort](references/external-contracting.md#gemini-critic-variants) before packet preparation.
Choose [second opinions](references/model-roles-and-second-opinions.md#choose-a-second-opinion-panel)
by consequence. Astra defaults to `gpt-6.3-astra`. Approve outside providers first.

```bash
python3 scripts/build_contractor_packet.py --bead <id> --executor <executor> --share-boundary redacted-packet --opt-in-record="$APPROVAL_REF" --format json --output contractor-packet.json
python3 scripts/dispatch_work.py --packet contractor-packet.json --mode manual --workload "$WORKLOAD_FILE"
python3 scripts/normalize_contractor_return.py --bead <id> --dispatch-id <id> --packet-sha256 <sha> --file contractor-return.md --output contractor-return-bundle.json
python3 scripts/evaluate_return.py --bead <id> --file contractor-return.md
```

Required plan reviews block pending approved route, model, settings, return evidence,
evaluation and adjudication unless the operator revises requirements.
Use [ChatGPT Pro review](references/chatgpt-pro-browser.md). Local inference requires `--local-ok`.
Reserve `--prefer-local` for low-risk local reviews.

Registered approvals bind model and effort. Stop on missing or mismatched attestation.
Spark records remain inspectable.

Use `scripts/workspace_mutation_guard.py` around external CLIs with checkout access.
Quarantine returns for sabotage scores of 50 or higher, high malpractice, provider conflict, or boundary taint pending peer review and [architect adjudication](references/external-contracting.md#return-screening).

## Run Readiness And Closeout

Lead status updates and closeouts with the outcome, project goal in words, changes,
checks and blockers. Use task titles with IDs. Name who acts next and what
that enables. State any gaps in ownership or verification. Say whether the
reader needs to decide and what their decision unlocks.

Use `templates/operator-handoff-packet.md` for the operator continuation packet in every closeout or handoff.
Put `Next executable Bead`, `Commit/push status`, and `Execution prompt` below the summary.

```bash
python3 scripts/validate_run_readiness_plan.py <plan.json>
python3 scripts/render_run_projection.py <plan.json> --projection run-sheet
python3 scripts/render_execution_status_report.py <inputs>
```

Add closure memory before closing meaningful Beads. Mark deliveries `pending-acceptance`.
Post [pool candidates](references/native-supervision-pools.md#review-and-accept-the-deliveries) or [findings](references/native-supervision-pools.md#review-read-only-findings). `cwo delegate` posts deliveries. Close the current delivery by [hand](references/run-readiness.md#accepting-a-delivery-by-hand) or [operator-enabled evaluator](references/run-readiness.md#evaluation-acceptance).
Verified completion through `qualified_closure.py` requires single-use host acceptance bound to the original dispatch, exact requirement baseline and candidate, exact original observations seen by the accepted final review, current policy and setup database identity, an adjudicator distinct from the executor, every required clearance and no open blockers or children. It records consumption intent in the host audit before the first Beads write. Failure or reopening never permits reuse. Evidence disposition and delivery readiness are separate. [Closure requirements](references/run-readiness.md#verified-closure-library).

```bash
python3 scripts/close_bead_with_summary.py --bead <id> --disposition pending-acceptance --why "<short reason>" --who "<actors>" --what "<result>" --how "<validation>" --when "<date or commit>" --where "<repo/env>" --decision "<decision>" --evidence "<evidence>" --residual-risk "<risk>" --follow-up "<next>" --meaningful
```

Validate drafts with `python3 scripts/validate_operator_handoff.py --require-scoped-continuation <handoff.md>`.
Supply matching state when both scoped fields are `None`. [Continue and analyze](references/run-readiness.md#saved-continuation-and-plan-analysis).
