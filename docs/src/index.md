---
title: "Delegate the work. Keep the definition of done. | CWO"
description: "Delegate work to AI models and keep the record of how and why it was done: the requirements, review findings, decisions and evidence behind each acceptance."
---

<div class="page-shell reference-slice page--landing"><article class="doc-content">
<section id="start" class="positioning-hero positioning-hero--intro"><div class="hero-copy"><span id="top"></span>

A Codex skill for project work {.eyebrow}

# Delegate the work.<br>Keep the definition of done.

Teams expect to know where their code came from and what checked it. As models write more of it, the reasoning is what goes missing: why it was built this way, what was ruled out, who decided it was finished. CWO keeps that trail in the project record while the work happens, so months and many sessions later you can still say how something was put together and why. {.lede}

CWO is a set of instructions and helper tools for Codex. One lead agent coordinates the work; you set the outcome and permissions. Bring in cloud models, and models you serve through vLLM on your own infrastructure, as specialist reviewers with focused questions. CWO checks what comes back, keeps the decisions later tasks depend on, and holds delivered work open until someone accepts it on the evidence. When reviewers disagree, CWO keeps the disagreement for the lead to resolve.

**No model gets implicit trust.** CWO treats public-cloud and open-weight models as untrusted contributors. The lead is not exempt. Using a model without guardrails is a choice to trust it implicitly. Limit its access, check its work and keep consequential actions within your permissions. Guardrails reduce risk; they do not make the model trustworthy.

<div class="hero-actions"><a class="button" href="./workflows.html#operator">Use CWO on your project</a><a class="button secondary" href="./local-workers.html">Use a local reviewer</a></div>

[Inspect the comparison example](./zero-trust-consensus.html#tested-example) · [Install CWO](./install.html)

New to project agents? [Try the guided practice example](./get-started.html). {.beginner-route}

</div>
</section>

<section id="ecosystem" class="ecosystem-section" aria-labelledby="ecosystem-title">

Plan, compare and decide {.eyebrow}

## Plan across models. Keep one accountable lead. {#ecosystem-title}

Choose contributors around the problem, not just one provider. The lead compares findings, works through disagreements and turns supported evidence into a plan. Cloud and open-weight models are options for approved assignments, not interchangeable permissions to run any task.

<figure class="ecosystem-figure">
<div class="interactive-diagram">
<div class="diagram-image">
<img src="./illustrations/connected-ecosystem.svg" width="1760" height="1280" alt="Cloud and open-weight model options alongside CWO's coordinate, specialist work, verify and continue stages. Text description follows." loading="lazy" decoding="async">
<span class="review-aura" aria-hidden="true"></span>
</div>
<div class="review-disclosure">
<details class="review-explainer">
<summary aria-controls="review-zero-trust"><span class="review-trigger-label">Review: why zero trust?</span><span class="review-hint" aria-hidden="true">Hover / tap: why zero trust?</span></summary>
</details>
<div class="review-popover" id="review-zero-trust" role="note" aria-labelledby="review-zero-trust-title">

### Useful work does not require blind trust. {#review-zero-trust-title}

CWO treats both public-cloud and open-weight model output as untrusted input, not authority. It limits assignments, checks evidence and uses permissions, sandboxing and supervision where the route supports them.

Think of intelligence tradecraft: an asset can be useful without being trusted. Limit access, corroborate reports and keep consequential decisions with an accountable lead.

These guardrails manage risk; they do not make a model trustworthy or guarantee safety. [Understand the checks and limits](./zero-trust-consensus.html).

</div>
</div>
</div>
<figcaption>Model and provider examples illustrate the potential architecture, not an observed all-model run or a list of models verified to work together. The lead keeps the decision. <a href="./illustrations/connected-ecosystem.svg">Open the full-size diagram</a> · <a href="./illustrations/SOURCES.md">Logo sources</a>.</figcaption>
</figure>
<details class="diagram-description"><summary>Read the architecture diagram in text</summary><ol><li>You define the goal, requirements and permissions. One CWO lead plans and assigns the work.</li><li>Cloud options include OpenAI, Anthropic and Google; open-weight families include Z.AI, Moonshot, NVIDIA, Mistral and Qwen through configured local or private endpoints such as vLLM. Names identify their owners, not endorsements or guaranteed support.</li><li>Specialists can research, build or review through their approved routes. Findings are checked, disagreements resolved and the lead decides what can be accepted.</li><li>Accepted work and decisions are retained; unresolved findings remain visible. Architecture and review do not themselves authorize worker execution.</li></ol></details>
</section>
<section id="supervised-execution" class="ecosystem-section" aria-labelledby="execution-title">

Execution, supervision and delegation {.eyebrow}

## Turn the plan into supervised work. {#execution-title}

Native delegation means assigning work to another Codex agent. First size the whole assignment, verify the exact worker and its limits, and start monitoring before sending the task. Registered single-worker execution requires a signed workflow, explicit provider disclosure consent and separate production authentication. The registered contained pool runs two or three approved, independent assignments on one trusted host. Each worker has its own login, a read-only checkout and provider-only network access; a registered writer places each approved output. Legacy pool routes and live campaigns are retired. Live activation, dedicated worker tool-surface capture and maintenance observation production are retired. Fanout means running independent assignments in parallel, not giving several agents uncontrolled access to the same files.

Luna high handles tool calls and parsing. Terra medium writes code. CWO records the reason for coding escalation to Terra high, then Sol medium or high. Users with Daybreak Blue access can add an optional cyber fallback role: on marked security work, a cyber-policy refusal allows one fallback attempt on the model set in policy. Other refusals and errors stop.

<figure class="ecosystem-figure">
<div class="diagram-image"><img src="./illustrations/supervised-delegation.svg" width="1760" height="1640" alt="CWO scopes tasks, starts supervision before launch, delegates one task or a qualified parallel group, verifies results and accepts or holds work. Text description follows." loading="lazy" decoding="async"></div>
<figcaption>Every delegated native worker is supervised. A group of two or three workers runs only through the registered contained pool, with exact approval and fresh callback checks on the original trusted host. A pool worker can propose a patch to one existing file in its signed assignment. Outside and local-model reviews have their own requirements. <a href="./illustrations/supervised-delegation.svg">Open the full-size diagram</a> · <a href="./native-supervision.html">Read the delegation guide</a>.</figcaption>
</figure>
<details class="diagram-description"><summary>Read the supervision diagram in text</summary><ol><li>Size the full job, including execution, review and validation. Give each task an owner, permitted changes, checks and limits.</li><li>Confirm the model, tools, workspace, time and usage allowance. Save control state and register monitoring before dispatch. Parallel workers need approved capacity and separate write ownership.</li><li>The supervisor checks observed identity, tools, actions, changes, progress, usage and lifecycle, not just a success claim. It can interrupt when a required check fails; verify that its processes and resources have actually stopped.</li><li>The lead inspects actual changes, tests and review evidence before accepting the result. Accepted results can unblock dependent tasks; unresolved results keep those tasks waiting.</li><li>After a fault, stop at the required scope and verify cleanup. Unrelated work may continue only if its own permission, dependency and remaining-budget checks pass. Stopped attempts are terminal; a successor needs a fresh allowance and its own launch checks.</li></ol></details>
</section>
<section id="planning" aria-labelledby="planning-title">

From request to reviewed plan {.eyebrow}

## Get second opinions before the first patch. {#planning-title}

[Start with Prompt Coach](./prompt-coach.html): define the result, size the whole job and choose which questions need another model. The lead drafts a plan, gets separate reviews when they are worth the cost, then synthesizes the findings into specific changes, not a vote.

<div class="decision-problems">
<div>

### The initial plan: “retry twice.”

You want a job-submission client to recover from timeouts without creating duplicate jobs. Retrying sounds reasonable, but a timeout does not tell you whether the server already created the job.

</div>
<div>

### Two second opinions change the plan.

A cloud reviewer challenges that assumption. A local vLLM reviewer asks what happens after a client restart. The revised plan must check server-side duplicate protection and test lost replies and restarts before enabling retries.

</div>
</div>

[Follow the initial plan, review findings and revised work plan](./model-synthesis.html#planning-example) · [Copy the planning request](./prompt-coach.html#run).

Illustrative planning example, not recorded model responses. The lead checks the findings; review does not authorize implementation. {.scope-note}

</section>
<section id="durable-memory" class="ecosystem-section" aria-labelledby="durable-memory-title">

Durable project memory {.eyebrow}

## Keep project decisions beyond the conversation. {#durable-memory-title}

In a long conversation, **compaction** summarizes earlier messages to fit the model’s working context. Details can fall out of view. A fresh session may not have that conversation at all.

**[Beads](https://beads.gascity.com/) is the task database CWO uses for durable project memory.** It stores tasks and dependencies. CWO uses task notes and linked records to preserve accepted decisions, open questions and the permitted next action. Code, tests and saved reports remain in project files.

~~~{=html}
<!-- diagram:durable-recovery -->
            <figure class="memory-flow">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/durable-recovery-narrow.svg" width="360" height="1380">
                <img src="./diagrams/durable-recovery.svg" width="1120" height="780" alt="Recover project context after compaction flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Save task state and decisions in Beads, and retain files and evidence outside the conversation. After compaction or a restart, read those records, verify the current project and continue only permitted work. Illustrative workflow, not an automatic capture guarantee or an observed compaction test.</figcaption>
            </figure>
            <!-- /diagram:durable-recovery -->
~~~

After compaction or a restart, CWO reads the relevant task records and evidence, checks the current files and remaining limits, then continues permitted work. It preserves accepted work rather than silently starting over.

This is recovery from saved project state, not perfect model recall. Missing or stale records still need investigation; unsaved details cannot be recovered by assumption. {.scope-note}

[See what to save and how to recover](./beads-memory.html#compaction).

</section>

<section id="multi-model">

Local models. Separate findings. Checked decisions. {.eyebrow}

## Make specialist review change the decision.

A useful second review identifies something to check, not just another answer to read. The component tests below are small automated tests of individual CWO helpers, using deliberately written responses. They show response handling and claim comparison, not live model conversations.

<div class="decision-problems"><div>

Component tests · deliberately written responses {.evidence-label}

### A local answer must be usable before it counts.

One test accepts a complete structured local response. Another rejects an advertised model mismatch before sending the review request. An incomplete final answer is withheld and represented by a hash, not reused as a review.

Separate tests check whether a local finding may support the project decision directly. These are distinct component checks, not a single live endpoint run.

[Inspect the local-response tests](./use-cases.html#local-review-checks) · [Use your vLLM endpoint](./local-workers.html)

</div><div>

Comparison test · deliberately written claims {.evidence-label}

### Two inputs describe different encryption settings.

The test supplies AES-256-GCM and AES-128-CBC for the same setting. CWO retains both claims and reports the disagreement; required comparison leaves the combined review blocked pending resolution. Matching claims produce information, not a verdict that the setting is correct.

The lead still needs to inspect the implementation. This test is not a local-versus-cloud conversation or a completed investigation.

[Inspect the claim-comparison test](./zero-trust-consensus.html#tested-example)

</div></div>

Beyond these tests, CWO can send a screened local review request to a configured vLLM endpoint after workload admission and evaluate the captured reply as advisory evidence. Policy configures the second-opinion critics: Claude and Gemini architecture critics, a Codex review and a local model. An authorized ChatGPT Pro review can run unattended through @Chrome in Codex CLI or the ChatGPT desktop app. Comparing separate review responses requires an explicitly invoked Python API; it is not an automatic stage of every review. Different models can contribute useful evidence; adding models does not guarantee better answers. [Understand model and source diversity](./explanation.html#diversity).

</section>

<section id="keeps">

## Keep the decision connected to the work

<ol class="strengths"><li><div>

### An evaluation changes halfway through

Save the test cases, scoring and selection rule before comparing approaches. Repair a broken test runner without quietly changing what it measures. The protocol validator checks these recorded fields when invoked; it does not detect every change in intent.

~~~{=html}
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/frozen_protocol.py#L427-L551">Inspect the protocol validator</a></div></li><li><div>
~~~

### Reviewers give conflicting advice

Check what each reviewer actually inspected and what supports each finding. Invoke the structured helper to compare explicit claims when the inputs meet its rules; keep unresolved findings visible. Agreement alone is not a correctness check.

~~~{=html}
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/synthesis.py#L719-L872">Inspect claim comparison and its conditions</a></div></li><li><div>
~~~

### One worker fails, but other work may continue

Record the failure, verify that the worker has stopped, and check its files and remaining allowance. Continue unrelated work only if it is still permitted and safe. A stopped attempt is not silently restarted.

~~~{=html}
<a href="./native-supervision.html#recovery">See what to check after a worker stops</a></div></li><li><div>
~~~

### Compaction or a new session hides earlier details

Save the accepted behavior, tests and task dependencies. CWO reads that record and checks the current files before starting work that relies on it.

~~~{=html}
<a href="#durable-memory">See how project memory survives the conversation</a></div></li></ol></section>
~~~
<section id="continuity">

Recorded agent work {.eyebrow}

## What review and a fresh session changed.

<dl><dt>A review found a failure the tests missed</dt><dd>A documentation-checking command was extended to produce JSON reports. Its first change passed eight tests. Independent review found a filename-encoding failure; the lead reproduced it, fixed JSON escaping and added a test that runs the actual command. <a href="./use-cases.html#cli-review">Inspect the finding and correction</a>.</dd><dt>A fresh session preserved the accepted behavior</dt><dd>One session fixed a Python program that checks server names and port numbers. A fresh session read the saved requirements and tests before adding its terminal command; eleven project tests passed. <a href="./use-cases.html#multi-session">Inspect the continuation record</a>.</dd></dl>

These small local cases demonstrate review and continuation, not native concurrency or comparative productivity. The continuation record describes an earlier tutorial run; the current split presentation has not had a new two-session agent run.

</section>
<section id="walk">

Workflow designs to adapt {.eyebrow}

## Apply the same discipline to a larger decision.

[Compare configuration converters against unchanged requirements](./use-cases.html#migration-evaluation), or [design retries that do not create duplicate jobs](./use-cases.html#retry-decision). These specifications identify the problem, existing CWO components and checks an integrated demonstration would need. Neither has been run end to end.

</section>
<section id="fit">

## What CWO adds to Codex and Beads

Codex can plan, edit, use tools and delegate. Beads stores tasks and their dependencies. CWO connects them through instructions for planning, reviewing and continuing project work. Its opt-in architect profile supplies replacement base instructions for a fresh session. CWO helpers check assignments and execution on supported routes.

A prompt tells an agent what to do; an enforced control can prevent a forbidden action. CWO uses both, but its instructions cannot replace the host’s tool permissions or sandbox. [See the code-backed capabilities and ecosystem comparison](./explanation.html).

Use the structure when a changed assumption, disputed review or fresh session could invalidate later work. Skip it for a short disposable task you can finish and verify in one conversation. Records, specialist calls and rechecks consume time and model quota.

<details class="supporting-flow"><summary>See the compact requirements-to-decision flow</summary>

~~~{=html}
<!-- diagram:purpose-preserving -->
            <figure class="decision-flow">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/purpose-preserving-narrow.svg" width="320" height="550">
                <img src="./diagrams/purpose-preserving.svg" width="480" height="550" alt="Check the result against the agreed requirements flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Set requirements and permissions before build and review. Check each finding against its evidence. The lead accepts work that meets the requirements and keeps unanswered questions open. The lead decides within your granted authority; decisions outside it remain yours. Illustrative workflow, not an observed concurrent execution trace.</figcaption>
            </figure>
            <!-- /diagram:purpose-preserving -->
~~~

</details></section>
<section id="choose"><span id="routes"></span><span id="first-step"></span><span id="crawl"></span>

## Take the route that fits your work

<dl><dt>Already using agents</dt><dd><a href="./workflows.html">Choose a task</a>: compare approaches without changing the requirements, resolve conflicting reviews, check a handoff or recover after a worker stops.</dd><dt>Want to inspect the evidence first?</dt><dd><a href="./use-cases.html">Explore the examples</a>. Proposed workflows, authored exercises and observed work are labeled separately.</dd><dt>New to project agents</dt><dd><a href="./get-started.html">Set up CWO and try the practice example</a>, then continue it in a fresh session.</dd></dl><span id="run"></span><span id="reference"></span>
<!-- pages-source-revision -->
</section>
</article></div>
