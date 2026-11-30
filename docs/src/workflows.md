---
title: "Start, review and continue project work | CWO"
description: "Task-focused procedures for starting work, using specialists, inspecting handoffs and recovering."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout">
<header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

# Start, review and continue project work {#page-title}

Define the result, choose how to get help, and check saved work before continuing after a failure or a new session. {.lede}

</header>
<details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#operator">Start with the task you need to finish</a><a href="#contract">Start larger work with the result you need</a><a href="#optional-lanes">Choose how to get specialist help</a><a href="#beads-graph">Keep prerequisites with the work</a><a href="#validate-handoff">Inspect a handoff before continuing</a><a href="#failure">When a worker stops or a review remains unresolved</a><a href="#cost">What it costs</a><a href="#case-record">Looking for the CLI review case?</a></nav></details>
<article class="doc-content" aria-labelledby="page-title"><section id="operator"><span id="candidate-e"></span>

## Start with the task you need to finish

For your own project, [start with Prompt Coach](./prompt-coach.html) to define the result, size planning through validation and decide whether second opinions would help. Follow the [multi-model planning example](./model-synthesis.html#planning-example) to see how separate findings change a draft plan before any implementation begins.

Use these procedures when a project needs more than a single edit: comparing approaches, resolving reviews, continuing from a handoff or recovering after a worker stops. The lead is the coordinating agent. It checks requirements and evidence and can act only within the permissions you gave it.

<ul class="task-links"><li><a href="#contract">Compare approaches without changing the requirements</a>: use the project prompt, then adapt the <a href="./use-cases.html#migration-evaluation">configuration-migration example</a>.</li><li><a href="#optional-lanes">Resolve a design disagreement</a>: choose a specialist route and a check that can settle the disagreement. The <a href="./use-cases.html#retry-decision">retry example</a> shows the question to resolve.</li><li><a href="#validate-handoff">Continue from accepted work</a>: inspect the handoff and prerequisite checks before taking the next task.</li><li><a href="#failure">Recover after a worker stops</a>: verify that it has stopped, inspect its files and allowance, and identify independent work that may still proceed.</li></ul></section>
<section id="contract"><span id="coach-decide"></span>

## Start larger work with the result you need

Prompt inside Codex {.input-label}

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" tabindex="0" role="region" aria-label="Agent prompt" data-language="text" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration for this project. Establish the requested result and compatibility requirements from the project files before editing. Identify acceptance checks, dependencies and writable paths before integration. Use an independent specialist review through an available authorized route. Record actual findings, decisions, checks and the next step. Do not publish, deploy, install into a live environment or share with additional outside parties.</span></span></code></pre>

**For evaluation work:** record the fixed case set, compatibility requirements, scoring and selection rule. Ask the lead to bind and invoke the [frozen-protocol check](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/frozen-protocol-lock.md) before candidate work, and record its result. A blocked check stops candidate work under that evaluation. Changed criteria require a new evaluation. Describe the evaluation as gated only when that check was actually invoked.

You supply the goal, requirements and permission. The lead records the tasks, limits each assignment, checks the results and resolves review findings. Codex supplies the agent tools; Beads stores the task state. CWO’s instructions and helpers connect that work.

</section>
<section id="optional-lanes">

## Choose how to get specialist help

Choose the question first, then check which permitted tools and reviewers are available. For managed contractor, desktop, and internal Codex reviews, size the complete request and dependent work before preparing the handoff. [Review preparation requirements](./reference.html#advanced). Review advice before using it to change the project.

<ul><li><strong>Delegate implementation or checks inside Codex:</strong> verify the exact worker, tools, host and assignment before launch. See <a href="./native-supervision.html">native delegation requirements</a>.</li><li><strong>Request an internal review:</strong> use an authorized read-only reviewer for a specific question. A successful review does not qualify that reviewer to edit files.</li><li><strong>Use an outside model:</strong> first agree what may be shared and with whom, then build and validate a brief containing only that material. <a href="./external-contracting.html#collaboration">Outside review requires explicit opt-in</a>.</li><li><strong>Use a local model:</strong> explicitly opt in and check the configured endpoint. See <a href="./local-workers.html">local-model setup</a>.</li></ul></section>
<section id="beads-graph">

## Keep prerequisites with the work

A work graph is a saved list of tasks and their dependencies. Before starting a task, inspect the accepted result it depends on. In the documentation-checking example, the new JSON report had to preserve existing behavior. A review finding delayed acceptance until an encoding failure was fixed.

<dl><dt>Requirements</dt><dd>Keep the existing human-readable report, validation function and exit-status meanings (0, 1 and 2); add an explicit JSON reporting mode.</dd><dt>Implementation and checks</dt><dd>Implement in an isolated current-source copy and check the actual CLI, not just a mocked function.</dd><dt>Independent review and owner decision</dt><dd>Record the encoding counterexample, its reproduction and correction before accepting the local result.</dd></dl>

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Inspect a task and its prerequisites" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

Use actual IDs from the project’s handoff. [Inspect the example task records](./beads-memory.html#example) before choosing a successor.

If you scaffolded the graph with `--architecture-design`, record the accepted design package version and its evidence on the existing architect Bead before closing it. The package traces current behavior from evidence and records the proposed caller workflow, interfaces, state ownership, alternatives, validation, rollout and rollback. The existing Beads dependency keeps implementation waiting until the architect task closes. See `references/architecture-design.md` in the CWO repository for a dry-run example and the versioned reframe procedure when two independent deviations reveal the same broken assumption.

### Build and run a tool

For a known read-only procedure with several dependent commands, plan a small Terra-built tool and a dependent run. Reuse a matching accepted tool when one exists. Approve the script path, sample check and command budget together. The sandbox runs the accepted script and checks the sample before reading project inputs. Let the host return a list, count or table directly, or ask Luna to interpret the output. Begin open-ended diagnosis with Luna findings and build a tool when the steps become repeatable.

[See which dependent tasks wait and which independent work may continue.](./native-supervision.html#recovery)

</section>
<section id="validate-handoff">

## Inspect a handoff before continuing

<ol><li>Confirm the project directory and current source changes.</li><li>Read the accepted behavior, actual checks and unresolved work in <code>HANDOFF.md</code>.</li><li>Inspect the named task IDs and prerequisite states.</li><li>Rerun the relevant checks before starting dependent work.</li></ol>

When the handoff includes a saved run ID, use its resume command to check the current inputs again. If the run is waiting for coach selections, resolve them and update the saved coach JSON before rerunning the command. Before implementation or handoff, use the read-only `cwo analyze` report to check the saved plan for disagreements. [Find the saved run and plan commands](./reference.html#saved-continuation).

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Read the saved handoff and ready work" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">pwd</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> status</span><span class="shiki-style-ab138001542cb31f"> --short</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">cat</span><span class="shiki-style-fccf53bf0d08ec6a"> HANDOFF.md</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> ready</span><span class="shiki-style-ab138001542cb31f"> --json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

[Continue a project from saved work](./beads-memory.html) gives the full inspection procedure and a useful recovery path when the record is incomplete.

</section>
<section id="failure"><span id="run-readiness"></span>

## When a worker stops or a review remains unresolved

First identify the problem. For conflicting advice, record the disagreement and find a check that can resolve it. For a failed worker, verify that it has stopped, inspect what it changed and account for the allowance already used. An attempt that has ended needs a separately permitted new allowance, not a silent retry. Continue unrelated work only when its own requirements, permissions and safety checks pass.

The [retry exercise](./use-cases.html#conflicting-review) shows how a concrete test can resolve conflicting advice.

[See the task graph for an ended attempt, a waiting dependency and independent work.](./native-supervision.html#recovery)

</section>
<section id="cost"><span id="native-supervision"></span><span id="native-supervision-tech-preview"></span>

## What it costs

Records, repeated checks and specialist calls take time and model quota. A short disposable task may need only one thread, but it still needs access limits and evidence checks. Add saved dependencies, specialist reviews and handoffs when they help the task. Using fewer coordination steps is not a reason to trust the model implicitly. The [registered contained pool](./native-supervision.html#preview) can run two or three approved assignments on the original trusted host after current callback calibration and approval checks.

[Convergence reports](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md) count each corrective pass once. A correction can still be productive and produce an accepted artifact. The report shows missing or conflicting first outcomes and gives a first-pass acceptance rate only when every known delivery has a consistent recorded first outcome.

Do not substitute a delegated worker model when admission fails. [Check the execution requirements](./native-supervision.html) and continue only independently permitted work.

</section>
<section id="survives">

## What survives a session

Project files, saved task decisions and validation artifacts can be read again. An unrecorded conversation cannot be assumed to survive. [See how a new session uses the durable record](./beads-memory.html#flow).

</section>
<section id="sharing"><span id="execution-environments"></span>

## Check the sharing boundary

Additional outside review is off by default. Your normal model provider still receives selected agent context. Check permissions before adding sensitive files; the [reference](./reference.html) links the exact sharing rules.

[See where project context can go and which recipients need extra approval.](./explanation.html#privacy)

</section>
<section id="case-record">

## Looking for the CLI review case?

The finding, correction and recorded report now live in [Examples: review caught a bug in a documentation-checking command](./use-cases.html#cli-review). The procedures here explain how to operate a project, not just read that case.

</section>
<section id="invoke-codex">

## Start the project agent

The [practice example shows how to launch the agent](./first-project.html#fresh-session). When adapting those commands for your own work, use your own project directory instead of the disposable example folder.

</section>
<section id="contractor-demo">

## Historical contractor example

The [recorded contractor demo](./contractor-demo.html) retains its historical scope; it is not a current dispatch recipe.

</section>
<section id="next">

## Choose your next task

[Install CWO](./install.html) · [Update an existing setup](./reference.html#updates) · [Remove it or reset the practice project](./get-started.html#recover).

</section></article></div></div>
