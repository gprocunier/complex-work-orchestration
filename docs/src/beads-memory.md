---
title: "Continue a project from saved work | CWO"
description: "Inspect files, task dependencies, closure evidence and checks before starting a fresh session’s next task."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

# Continue a project from saved work {#page-title}

Save decisions outside the conversation, recover them after compaction or a restart, and check the current project before continuing. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#why">Check what is complete and verified</a><a href="#compaction">Recover after compaction</a><a href="#what-to-save">Know what to save</a><a href="#hooks">Restore task context with supported hooks</a><a href="#example">Inspect the actual work record</a><a href="#flow">What the next session can recover</a><a href="#checks">Verify before changing anything</a><a href="#closure">Keep the decision with its evidence</a><a href="#context-depth">Give the next assignment enough context</a><a href="#sharing">Back up task records separately</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="why">

## Check what is complete and verified

A new session needs the current files, accepted decisions and next ready tasks. Beads stores tasks and dependencies; comments and linked artifacts explain what was checked and accepted. Save those details so another person or agent can verify the same starting point.

Start with the checkout, `HANDOFF.md`, task IDs and linked evidence. Finish this check with one of three answers: the next task is ready, a named prerequisite is missing, or the requested work is complete.

</section>
<section id="compaction">

## Read saved records after compaction or a restart

Compaction summarizes a long conversation so it fits the model’s working context. Earlier details may no longer be available there. Starting a fresh session creates a similar continuity problem: the next agent needs the project state, not an assumed memory of the last conversation.

**Durable memory means records kept outside that conversation.** Beads is the task database CWO uses: task status and dependencies identify the work, while notes, comments and linked evidence preserve decisions. Project files hold the actual code, tests, reports and handoff. Neither store replaces the other.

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

<ol class="action-list"><li><strong>Record as work proceeds.</strong> Keep requirements, accepted decisions, checks and remaining work with their task. Link the files and reports that support the decision; do not wait for compaction to write them down.</li><li><strong>Read the relevant project record.</strong> After compaction or a restart, recover the current task, its prerequisites, accepted evidence, unresolved questions, remaining budget and attempt limits. A stopped attempt remains stopped.</li><li><strong>Compare the record with the current project.</strong> Inspect the current checkout and source revision, compare them with the saved record, and rerun the checks the next task depends on. Continue only work whose prerequisites and permissions still hold. If records are missing or disagree, investigate and name the block rather than inventing continuity.</li></ol>

This workflow reduces reliance on the conversation, but it cannot reconstruct decisions that were never recorded. The diagram illustrates the intended recovery process; it is not a new observed compaction trial.

</section>
<section id="what-to-save">

## What belongs in the project record?

<dl><dt>Beads: the task and decision record</dt><dd>Requirements and acceptance criteria; owners, status and dependencies; what was accepted and why; unresolved risks; the next permitted action; and links to supporting files and checks.</dd><dt>Project files: the work and its evidence</dt><dd>Code and tests, the source revision, validation reports and an explicit handoff. Record the commands and results needed to check the accepted behavior again, not just “tests passed.”</dd><dt>What not to treat as current authority</dt><dd>An old conversation summary, a ready task, a closed-task label or an outdated report. Each can help locate evidence; none alone proves that the current checkout is ready or permits a new action.</dd></dl>

The [closure helper reference](./reference.html#durable-memory) lists the fields for saving a meaningful task decision. Save a compact, verifiable record, not every message from the chat.

</section>
<section id="hooks">

## How context gets back into the session

When configured and supported by the installed Codex and Beads versions, Beads hooks (commands run at session or conversation events) can supply or refresh project context. CWO’s configuration helper emits startup, prompt and pre/post-compaction hook commands. That configuration is not proof that every host executes every event correctly.

Hooks do not manufacture missing decisions or replace the explicit read-and-verify step above. Use the commands below to inspect the actual task record. Internal assignments can receive a selected task brief; outside reviewers must use a brief checked against the approved sharing boundary.

[Inspect hook setup and support limits](./codex-beads-hooks.html) or [look up task brief and closure controls](./reference.html#durable-memory).

</section>

<section id="example">

## Inspect the actual work record

The documentation-audit CLI case saved separate tasks for its requirements, implementation and independent review. Its database is local and is not included in the source checkout. Read the [saved case handoff](https://github.com/gprocunier/complex-work-orchestration/blob/main/examples/release-readiness/HANDOFF.md) for the portable record; use task IDs from your own project for live Beads commands.

If a command extends past the edge of its code block, scroll within the block to read it. Copy the complete command, not only the visible part. {.code-hint}

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Inspect saved project state" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/your/project</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">pwd</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> status</span><span class="shiki-style-ab138001542cb31f"> --short</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">cat</span><span class="shiki-style-fccf53bf0d08ec6a"> HANDOFF.md</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> list</span><span class="shiki-style-ab138001542cb31f"> --all</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> ready</span><span class="shiki-style-ab138001542cb31f"> --json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

Replace the directory and task ID with the actual project values. **Expected:** the source, handoff and task agree on accepted behavior, current changes and remaining work. An empty ready list can mean prerequisites are incomplete or the authorized scope is already complete. Do not infer permission from a task being ready.

<div class="callout"><strong>If the records disagree:</strong> stop dependent work, inspect the named source and checks, and record the uncertainty. Do not reconstruct a confident story from the old conversation.</div></section>
<section id="flow">

## What the next session can recover

<details class="supporting-flow"><summary>See the compact two-session view</summary>

~~~{=html}
<!-- diagram:beads-memory -->
            <figure class="flowchart">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/beads-memory-narrow.svg" width="320" height="450">
                <img src="./diagrams/beads-memory.svg" width="680" height="450" alt="What persists between sessions flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Session A saves files, tests, task decisions and remaining work. Session B reads those records and checks the current files before continuing. The branches show saved information, not concurrent workers.</figcaption>
            </figure>
            <!-- /diagram:beads-memory -->
~~~

</details></section>
<section id="checks">

## Verify before changing anything

Use the project’s own README and saved commands. For the CLI case, from the CWO source checkout containing this change:

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Recheck the release-readiness case" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> unittest</span><span class="shiki-style-fccf53bf0d08ec6a"> discover</span><span class="shiki-style-ab138001542cb31f"> -s</span><span class="shiki-style-fccf53bf0d08ec6a"> tests</span><span class="shiki-style-ab138001542cb31f"> -p</span><span class="shiki-style-fccf53bf0d08ec6a"> test_documentation_cli.py</span><span class="shiki-style-ab138001542cb31f"> -v</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/check_documentation.py</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

Expected: eleven focused tests pass; the new report has `version: 1`, `ok: true` and an empty `errors` list. Rerun these checks rather than relying on an old report. Then confirm the next task’s prerequisites.

</section>
<section id="closure">

## Keep the decision with its evidence

Before closing an important task, record what changed, what behavior was accepted, which checks ran, who accepted it and what remains. In the CLI case, review found a real-process encoding failure that an in-memory test missed. The fix used default JSON escaping and a forced-ASCII subprocess test; it did not weaken the Unicode requirement.

The [task-closure reference](./reference.html#durable-memory) lists the exact helper fields for saving that decision.

</section>
<section id="context-depth">

## Give the next assignment enough context

Give the next assignment its requirements, direct dependencies, relevant files and decisive checks, not the entire project history. Include the source revision and anything that remains uncertain.

Internal agents can receive relevant task history. Outside reviewers receive only a [brief checked against the approved sharing boundary](./external-contracting.html#packet), not the full work record.

</section>
<section id="sharing">

## Back up task records separately

Local-only storage is not remote backup. With a Dolt-backed project, configure and verify a remote separately if you need shared recovery. Inspect current Beads setup before assuming records are synced.

[Read the workflow prerequisite step](./workflows.html#beads-graph) or [look up exact controls](./reference.html#durable-memory).

</section><nav class="next-action" aria-label="Next task"><a class="button" href="./workflows.html#operator">Return to operating tasks</a></nav></article></div></div>
