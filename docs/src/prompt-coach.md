---
title: "Turn your request into a workable plan | CWO"
description: "Use the Complex Work Orchestration prompt coach to size Beads, validation, contractors, local workers, and publish gates."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Start the planning process {.eyebrow}

# Turn your request into a workable plan {#page-title}

Prompt Coach is the starting point for planning your own project: define success, size the whole job and choose useful help. The [practice example](./get-started.html) already provides a small workflow; you do not need a separate coaching step to try it. {.callout}

Prompt Coach shapes the brief; the lead turns it into a plan. For consequential choices, approved models can give independent second opinions. The lead checks and synthesizes those findings, revises the plan and saves the tasks. Coaching itself does not call reviewers or authorize implementation. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#planning-loop">How coaching connects to planning and review</a>
<a href="#run">Copy a multi-model planning request</a>
<a href="#levels">Choose how much coordination the task needs</a>
<a href="#questions">Set the choices that change the plan</a>
<a href="#local">Decide whether a local model is useful</a>
<a href="#defaults">What happens when you do not opt into extra routes</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="planning-loop">

## From your request to a reviewed plan

<ol class="action-list">
<li><strong>Define and size.</strong> State the result, permitted changes and completion checks. Estimate preparation, implementation, reviews, integration, validation and handoff, not just model calls. Planning-only work estimates those later stages without starting them.</li>
<li><strong>Draft the plan.</strong> The lead identifies options, assumptions, dependencies and tests. A small task may stay in one thread with one Beads record. Larger work can use a work graph: a saved set of tasks and dependencies.</li>
<li><strong>Get second opinions when useful.</strong> Give each approved reviewer the same starting design and a focused question. For a managed expert review, supply evidence for each input named by the selected expert, such as <code>Review input [target audience]: First-time queue operators</code>. The plan records missing inputs. The managed handoff requires the evidence. Save each reviewer’s findings before sharing the other reviews.</li>
<li><strong>Synthesize and revise.</strong> Check evidence, resolve important disagreements and record which findings change the plan. Save unresolved questions and required tests with the work.</li>
<li><strong>Execute only when permitted.</strong> A reviewed plan supplies the next tasks; it does not grant new model calls, file changes or publication rights.</li>
</ol>

See the [retry-planning example](./model-synthesis.html#planning-example): two second opinions change an unconditional retry proposal into a plan with explicit server requirements and failure tests. Continue with [the project workflow](./workflows.html#contract) once the plan is accepted.

</section>

<section id="run">

## Copy a multi-model planning request

In a fresh CWO session, ask for the prompt coach before creating the work graph. Use `/plan` when you want to compare options before execution. Adapt this request to your project and the reviewers you actually want.

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" data-language="text" tabindex="0" role="region" aria-label="Example planning request" data-theme="github-dark-default"><code><span class="line"><span>/plan Use $complex-work-orchestration prompt coach:</span></span>
<span class="line"><span>Plan retry handling for our job-submission client. One user request must not create duplicate jobs.</span></span>
<span class="line"><span>Planning only: do not modify files or deploy.</span></span>
<span class="line"><span>Compare no automatic retries with retries backed by server-side duplicate protection.</span></span>
<span class="line"><span>Size preparation, two second opinions, synthesis and validation, not just the model calls.</span></span>
<span class="line"><span>Also estimate implementation and handoff, but do not start them. Agree the review allowance before either reviewer is called.</span></span>
<span class="line"><span>Have the coordinating Codex model draft the initial plan.</span></span>
<span class="line"><span>I authorize a Claude Opus reviewer to receive only a redacted design brief.</span></span>
<span class="line"><span>I also opt in to a configured local vLLM reviewer receiving that same brief.</span></span>
<span class="line"><span>Use only available, approved routes; report a missing route rather than substitute a model.</span></span>
<span class="line"><span>Ask each reviewer independently where the plan can create duplicate jobs and what check would expose it.</span></span>
<span class="line"><span>Use model synthesis: keep the findings separate, evaluate their evidence, investigate disagreements and revise the plan.</span></span>
<span class="line"><span>Save the assumptions, required tests, unresolved questions and implementation tasks.</span></span>
<span class="line"><span>Stop after the reviewed plan. Do not implement, publish or make extra reviewer calls.</span></span></code></pre>

Codex may run this helper behind the scenes. Use direct script execution only for automation, CI, troubleshooting, or an operator shell outside Codex. This shorter example shows the helper interface; it does not request the two reviews in the full planning prompt above.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/coach_prompt.py</span><span class="shiki-style-ab138001542cb31f"> --json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "Plan retry handling for a job-submission client without duplicate jobs."</span></span></code></pre>

This is an example request, not evidence of a dispatch. Replace the reviewers and sharing approval with choices you actually intend. If a required route is unavailable, keep that review blocked; do not treat the prompt as proof that the model can be called.

Read the recommended coordination level, proposed reviewer or worker route, missing decisions and warnings. The output also reports whether model dispatch is available after every gate, and names any stop that blocks it; a stop blocks dispatching workers, not planning. The output also includes a launch prompt you can give Codex after resolving those decisions.

With the same scope and routing settings, adding text to a task can keep or raise its risk level. The router keeps earlier risk evidence even when the added context changes its expert recommendations. Tasks without positive risk evidence start at low risk.

Explicit coach requests also carry `requires_user_selection_before_plan` and `selection_before_plan_reason`. When that gate is true, present the coach options before creating a decision-complete plan.

</section>

<section id="levels">

## Choose how much coordination the task needs

The coach may recommend one tracked task in the current thread, a set of linked tasks, or a larger graph with implementation, review and validation. Outside review, local models and publication add their own permission and validation requirements.

Graph size is a separate choice: `--scaffold-size tight` keeps the required stages while omitting optional specialist branches. A full graph is appropriate when broad work has independent responsibilities to coordinate.

When an interface, migration or ownership change needs a durable design before implementation, scaffold the work graph with `--architecture-design`. The option adds a design lens and package template to the existing architect Bead. See [where to record the design](./workflows.html#beads-graph).

Use the smallest arrangement that can deliver the result, check it and save a useful handoff. Add review or other stages when the task’s risk or acceptance requirements justify them.

<div class="tile-grid">
<article>

### In-thread

Work in this conversation and save one Beads task.

</article>
<article>

### Lightweight Beads

Save linked tasks without separate assignments for every project role.

</article>
<article>

### Coordinated project (`full-harness`)

Separate assignments for planning, implementation, review, validation and handoff.

</article>
<article>

### External Contract

An outside-model assignment after you approve the recipient and material to share.

</article>
<article>

### Local Worker

A focused local-model review after explicit opt-in, evidence checks and the lead’s decision.

</article>
<article>

### Publish Release

Run required checks and remove private or temporary content before an explicitly approved push, tag or release.

</article>
</div>
</section>

<section id="questions">

## Set the choices that change the plan

In Plan mode, Codex can turn the coach's `interactive_questions` into selectable prompts. In Default mode, Codex should ask only a blocking concise question or apply the conservative default unless the user explicitly asked for coach options.

For a complete main-thread helper flow, see the [Workflows guide](./workflows.html).

<div class="callout"><strong>Decisions to settle:</strong> task size, whether to use subagents, which material may leave the project, whether to compare independent reviews, whether local inference is allowed and which checks define completion.</div>
<div class="callout">
<strong>Selection gate:</strong>
If <code>requires_user_selection_before_plan=true</code>, wait for
the user choice before producing the implementation plan unless
the user already asked Codex to proceed.
</div>
<div class="callout">
<strong>Architect critique:</strong>
A prompt such as “Use the Claude and Gemini architecture critics
as independent second opinions on the Codex architect design”
should surface the outside-sharing boundary. With explicit
opt-in, the coach can route one redacted architecture packet per
selected critic. The outside-sharing question appears
automatically when explicit external-model or contractor cues
exist; otherwise the user can request external review directly.
The Claude command uses the model and effort configured in the
executor registry; the manual invocation can run under an
optional host-local account set in trusted local policy (see
<a href="./external-contracting.html#packet">outside review</a>).
The Gemini architecture critic defaults to Gemini 4 Neon at high
effort. When building the packet, choose Neon xhigh for high-risk
review. Pair Claude and Neon for security, containment or
untrusted-input reviews. <a href="./model-synthesis.html#critics">Compare the critic options</a>.
</div>
<div class="callout"><strong>Multiple reviews:</strong> preserve each reviewer’s findings, check their evidence and summarize agreements, disagreements and missing support. The lead decides which findings change the plan; see <a href="./model-synthesis.html">model synthesis</a>.</div>
<div class="callout"><strong>Check why work is being closed:</strong> did the deliverable meet its requirements, or did time, permissions or a failed attempt stop the work? The coach’s <code>operator_calibration</code> setting adds this review when the request indicates false-completion risk or conflicting evidence. It is not required for every small task.</div>
<details>
<summary><strong>Operator Reference: Model Synthesis Fields</strong></summary>

Explicit fusion, ensemble, model-camp, "more eyes", or synthesis language sets `model_synthesis.recommended_mode=requested` and `active=true`. High-risk architecture, provider conflict, or novel design work sets `recommended_mode=recommended` until the user opts in; accepted opt-in uses `recommended_mode=accepted`. Advanced helper usage can pass `--model-synthesis` to `coach_prompt.py`, `route_work.py`, or `scaffold_workgraph.py` to record that accepted state consistently. The lane records evaluator dispositions, provider conflict flags, partial or missing lane summaries, and recommended plan revisions for architect adjudication. This is CWO-native synthesis, not direct OpenRouter Fusion dispatch.

A second-opinion request selects a panel by consequence. Qualified Neon findings can count toward `minimum_usable_inputs` under the shared evidence and adjudication rules. Evaluated returns expose `evidence_quality_score` and advisory `recommended_synthesis_use` so generic advice is visible; synthesis remains authoritative for primary, salvage-only, open-risk, process-held, rejected, quarantined, and readiness classification.

</details>
<div class="callout"><strong>Focused review:</strong> include the assigned reviewer and required checks. Add other reviewers when they address a separate need. The exact compact-graph option is <code>--scaffold-size tight</code>.</div>
<details>
<summary><strong>Operator Reference: Scaffold Size</strong></summary>

`scaffold_sizing` records whether the graph should be full or tight. Tight-chain is for focused review work where the primary expert lane and required gates are enough.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/scaffold_workgraph.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --title</span><span class="shiki-style-fccf53bf0d08ec6a"> "&lt;goal>"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --description</span><span class="shiki-style-fccf53bf0d08ec6a"> "&lt;scope>"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --scaffold-size</span><span class="shiki-style-fccf53bf0d08ec6a"> tight</span></span></code></pre>

</details>
<div class="callout">
<strong>Beads context depth:</strong>
Context depth controls how much durable Beads history internal
agents read before they work. Use the autosized default unless the
task clearly needs less history or a heavier audit pass.
</div>
<details>
<summary><strong>Operator Reference: Beads Context Depth</strong></summary>
<code>beads_context_depth</code> sizes how much durable Beads
history internal Codex agents read. <code>none</code> performs no
Beads lookup, <code>summary</code> reads the assigned Bead without
comments, <code>focused</code> includes assigned-Bead comments,
<code>heavy</code> adds broader related history, and
<code>audit</code> is for incidents, sabotage, forensics, or
quarantine review. The coach records provenance for computed,
requested, and effective depth. The Context option is always present in
<code>interactive_questions</code>, with the autosized depth as
the recommended default.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/build_beads_brief.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$BEAD_ID</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --depth</span><span class="shiki-style-fccf53bf0d08ec6a"> focused</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --for</span><span class="shiki-style-fccf53bf0d08ec6a"> subagent</span></span></code></pre>

~~~{=html}
Comment-bearing briefs are internal only. Outside contractors use
<code>build_contractor_packet.py</code>.
</details>
~~~
<details>
<summary><strong>Operator Reference: Data Sensitivity</strong></summary>
Routing infers <code>data_sensitivity</code> with an advisory text
heuristic and records <code>data_sensitivity_source</code>,
<code>data_sensitivity_heuristic</code>, and
<code>data_sensitivity_provenance</code>. Keyword matching can
miss paraphrases or context, so operators should declare known
boundaries explicitly.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/coach_prompt.py</span><span class="shiki-style-ab138001542cb31f"> --data-sensitivity</span><span class="shiki-style-fccf53bf0d08ec6a"> restricted</span><span class="shiki-style-fccf53bf0d08ec6a"> "&lt;task text>"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/route_work.py</span><span class="shiki-style-ab138001542cb31f"> --data-sensitivity</span><span class="shiki-style-fccf53bf0d08ec6a"> redacted</span><span class="shiki-style-fccf53bf0d08ec6a"> "&lt;task text>"</span></span></code></pre>

</details>
<div class="callout">
<strong>Subagents:</strong>
Broad docs, Pages, policy, routing, test, validation, and
publish-sanitization work should surface a
subagent-parallelism choice. Narrow work can stay in the main
thread; broad review can use bounded review-only workers.
</div>
<details>
<summary><strong>Operator Reference: Subagent Parallelism</strong></summary>

The coach always asks whether to parallelize with subagents and records the answer in `workerbee_parallelism`. Native worker selection follows the task. Luna high handles tool calls and parsing. Terra medium handles code, patches, whole-file output and interface, visual or computer-use work. Coding escalation uses Terra high, then Sol medium or high, with a recorded reason. The coach is not admission authority; qualification and the approved budget still apply. Historical Spark records remain readable but do not grant new dispatch. Do not silently substitute another model. A separately selected local or contractor route follows its own profile and approval boundary. Implementation subagents still require explicitly disjoint scopes.

</details>
<div class="callout">
<strong>Publication work:</strong>
README, install docs, and GitHub Pages changes need a final
editorial review before publish sanitization. That review should
translate control-plane terms into reader-facing language unless
the page is an explicit reference.
</div>
</section>

<section id="local">

## Decide whether a local model is useful

Local-worker language such as `vLLM`, `OpenShift AI`, or `local worker` makes the coach ask for local opt-in unless `--local-ok` is already present. The recommended default is no local dispatch.

Choose a local model for a specific task it can perform and a data boundary it is allowed to use. Examples include checking a command, small diff or short log excerpt. A deterministic check may be enough without any model call. OpenShift AI is the documented serving example; other approved OpenAI-compatible local endpoints can use the generic profile.

<pre data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span>/plan Use $complex-work-orchestration prompt coach:</span></span>
<span class="line"><span>OpenShift AI vLLM local review of README command examples.</span></span></code></pre>

Codex may run the helper equivalent after explicit opt-in:

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/coach_prompt.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-ok</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --prefer-local</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-profile</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift-ai-vllm</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --requested-role</span><span class="shiki-style-fccf53bf0d08ec6a"> documentation</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "OpenShift AI vLLM local review of README command examples."</span></span></code></pre>

A local answer still needs a separate, focused assignment and a saved request. CWO writes the request record by default. To send it, opt in, configure your endpoint and stage workload admission; `dispatch_work.py --execute-local` then sends the screened request to the configured vLLM endpoint and evaluates the captured reply as advisory evidence. Check its evidence and record the lead’s decision before changing the project. See [Local models](./local-workers.html) and the [local dispatch reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/local-inference.md).

</section>

<section id="defaults">

## What happens when you do not opt into extra routes

By default, keep the work inside Codex with a Beads record. Do not dispatch outside reviewers or local models without explicit opt-in. Publication and high-risk work require their own checks; a recommendation from the coach is not permission to perform those actions.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/route_work.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "Security review the auth token and shell command handling."</span></span></code></pre>

<div class="callout">
<strong>Durability fallback:</strong> If Beads is unavailable,
the coach and scaffold can record the task or graph in a
temporary Markdown plan file. Durability is reduced, and
contractor-only filtering or automatic ready-work features are
unavailable.
</div>
</section>
</article></div></div>
