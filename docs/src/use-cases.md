---
title: "See how CWO handles difficult project decisions | CWO"
description: "Explore consequential decision workflows, then inspect observed review and continuation records."
---

<div class="page-shell reference-slice page--examples"><div class="reading-layout">
<header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./use-cases.html">Examples</a></nav>

# See how CWO handles difficult project decisions {#page-title}

Start with the kind of example you need: automated tests of individual CWO helpers, recorded agent work, or larger workflow designs you can adapt. Each example states what was actually run and what it does not establish. {.lede}

</header>
<details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#workshop-handoff-comparison">Workshop handoff comparison</a><a href="#planning-example">Plan with two second opinions</a><a href="#local-review-checks">Local-response component tests</a><a href="#claim-comparison">An automated test of conflicting review claims</a><a href="#migration-evaluation">Compare converters without removing the cases they fail</a><a href="#retry-decision">Retry a job request without creating a duplicate</a><a href="#cli-review">Review caught a bug in a documentation-checking command</a><a href="#multi-session">A change that survives a fresh session</a><a href="#conflicting-review">Scripted exercise: show why retrying can create duplicate jobs</a><a href="#lab-operations">Scripted exercise: restore configuration after a failed health check</a><a href="#research-artifact">Scripted exercise: write a recommendation from supported facts</a><a href="#docs-workflow">Documentation project</a> <a href="#run-fixtures">Run the three scripted exercises without a model</a></nav></details>
<article class="doc-content" aria-labelledby="page-title"><section id="examples"><span id="where-it-fits"></span><span id="simple-use-cases"></span>

## Choose the evidence you want to inspect

<dl><dt>Implementation behavior</dt><dd>The component tests below are small automated tests of individual helpers. They check how CWO handles local-model responses and conflicting claims using deliberately written inputs. They do not call live providers.</dd><dt>Recorded agent work</dt><dd>The <a href="#cli-review">documentation-command review</a> and <a href="#multi-session">two-session configuration-validator exercise</a> show actual review and continuation at small scale.</dd><dt>A design for your project</dt><dd>The <a href="#migration-evaluation">migration</a> and <a href="#retry-decision">retry</a> workflows specify work still to be demonstrated. Neither has been run end to end. Later runnable exercises use deliberately written retry, rollback and memo inputs, not live specialist conversations.</dd></dl>

### Workshop handoff comparison {#workshop-handoff-comparison}

Plain Codex fanout and CWO-assisted review each ran on the same six cases from a simulated workshop handoff on November 28, 2026.

<table class="data-table" aria-labelledby="workshop-handoff-comparison">
<thead>
<tr>
<th scope="col">Measure</th>
<th scope="col">Plain Codex fanout</th>
<th scope="col">CWO-assisted review</th>
</tr>
</thead>
<tbody>
<tr><th scope="row">Planted issues caught</th><td>3 of 3</td><td>3 of 3</td></tr>
<tr><th scope="row">Controls passed</th><td>3 of 3</td><td>3 of 3</td></tr>
<tr><th scope="row">Elapsed time</th><td>44.3 s</td><td>114.2 s</td></tr>
<tr><th scope="row">Input tokens</th><td>386,519</td><td>915,129</td></tr>
<tr><th scope="row">Output tokens</th><td>2,992</td><td>9,942</td></tr>
</tbody>
</table>

Both reviews recorded zero misses, false positives and inconclusive cases. The CWO-assisted review took longer and used more tokens for the same scores. With one run per workflow, the findings apply only to this pair.

[Read the case decisions and measurement details](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/evaluation-evidence.md#workshop-handoff-comparison).

</section>
<section id="planning-example">

Illustrative planning example · not a live model run {.evidence-label}

## Two second opinions change a retry plan before coding starts

The lead proposes “retry twice.” A cloud reviewer challenges the assumption that a timeout means no job was created. A local vLLM reviewer asks what survives a client restart. Synthesis turns those questions into a prerequisite server check, a conditional retry design and lost-reply/restart tests (not a majority vote).

[Read the initial plan, separate findings and revised tasks](./model-synthesis.html#planning-example), then [adapt the planning request](./prompt-coach.html#run). The findings are authored to explain the process; they are not returns from real reviewers.

</section><section id="local-review-checks">

Automated component tests · deliberately written inputs · no live model call {.evidence-label}

## A local answer must be usable before it becomes review evidence

These are separate tests of existing components, not stages from a fabricated single run.

<ul><li><strong>Usable response:</strong> <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_local_dispatch.py#L968-L1020">The successful-response test</a> checks a complete GLM-5.3 response, normalized review text and removal of private reasoning.</li><li><strong>Wrong advertised model:</strong> <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_local_dispatch.py#L1699-L1715">The exact-model test</a> asserts that preflight fails before the chat request is sent.</li><li><strong>Incomplete response:</strong> <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_local_dispatch.py#L1179-L1203">The invalid-final test</a> withholds an answer cut short by its length limit, saves a hash for investigation and produces no normalized return.</li><li><strong>Eligible local finding:</strong> <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_model_synthesis.py#L305-L318">The input-eligibility test</a> uses accepted local and cloud input records and checks that the local input can be primary evidence (meaning it may support synthesis directly, not act as the lead or gain edit permission).</li></ul>

Checks vary by profile; these fixtures do not qualify your endpoint or attest deployed model weights. [Follow the approved local-review sequence](./local-workers.html).

</section><section id="claim-comparison">

Automated claim-comparison test · deliberately written claims {.evidence-label}

## Two inputs describe different encryption settings

The fixture supplies accepted records claiming AES-256-GCM and AES-128-CBC for the same cipher setting. The helper reports disagreement and recommends escalation; when comparison is required, the enclosing synthesis is blocked pending resolution. The neighboring matching-claims test produces an informational result, not validation.

No model produced these inputs and no actual encryption configuration is established. The lead must check the implementation to resolve the claim. [Inspect the test, invocation boundary and limits](./zero-trust-consensus.html#tested-example).

</section><section id="migration-evaluation">

Proposed demonstration · not executed {.evidence-label}

## Compare converters without removing the cases they fail

You need to convert configuration files to a new format without losing required settings. Compare two converters using the same synthetic files, including invalid inputs and compatibility cases.

**What can go wrong:** one converter fails a difficult input. Removing that file may make its tests pass, but no longer tells you whether it meets the original requirements.

~~~{=html}
<!-- diagram:example-migration -->
            <figure id="example-migration" class="memory-flow example-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/example-migration-narrow.svg" width="360" height="1510">
                <img src="./diagrams/example-migration.svg" width="1020" height="900" alt="Compare converters without changing the requirements flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Proposed demonstration (not executed). Save cases, compatibility requirements, scoring and the selection rule. Explicitly invoke the check before both converters use the same baseline. A runner repair must preserve that baseline and be rechecked. Changed cases or rules must not continue the old evaluation; intentionally revised requirements start a separate evaluation while preserving the original evidence. The comparison may find that neither converter qualifies. Existing component regressions are not this integrated converter comparison.</figcaption>
            </figure>
            <!-- /diagram:example-migration -->
~~~

<dl class="decision-spec"><dt>Save before testing</dt><dd>Save the case set, compatibility requirements, scoring and selection rule before either converter runs.</dd><dt>Decision to make</dt><dd>Fix the converter under the original requirements. If you want to change the requirements, begin a separate evaluation and keep the earlier result.</dd><dt>What CWO checks</dt><dd>The <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/frozen_protocol.py#L427-L551">frozen-protocol validator</a> compares recorded evaluation fields and the files used for execution when invoked. It can reject a changed case set or threshold before candidate work. It cannot infer an unrecorded change in intent.</dd><dt>How to test this</dt><dd>A full demonstration would need three checks: the original evaluation continues unchanged; a test-runner repair leaves the evaluation unchanged; an attempted requirements change is rejected before either converter runs.</dd><dt>Expected result</dt><dd>A compatibility report explaining which converter meets the original rule (or why neither does).</dd></dl>

The [existing protocol regressions](https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_frozen_protocol.py) test the checking component, not this complete migration. No converter implementation, integrated fixture or agent-led migration result is supplied here.

To use this design, [start an evaluation task](./workflows.html#contract) with your actual files, requirements and allowed repairs. There is no runnable migration demo command on this page.

</section>
<section id="retry-decision">

Proposed demonstration · not executed {.evidence-label}

## Retry a job request without creating a duplicate

Your client submits a job. The server creates it, but the reply never reaches the client. Retrying may create a second job; giving up may leave the client unsure whether the first exists.

**What the reviewers disagree about:** one says to retry after a temporary failure; another warns that repeating a write can duplicate its effect. The missing fact is whether the service makes repeated submissions behave like one submission. That property is called **idempotency**.

<dl class="decision-spec"><dt>Define the required behavior</dt><dd>One user submission must not create duplicate jobs. Describe what the server does when it creates the job but loses the reply.</dd><dt>Separate the claims</dt><dd>Record each recommendation, what it assumes about duplicate prevention and what evidence supports that assumption. Keep rejected, missing and unresolved advice visible.</dd><dt>What CWO checks</dt><dd>CWO checks which review inputs may be used and can <a href="https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/synthesis.py#L719-L872">compare explicit claims</a> when the required source and claim fields are present. The lead must still verify the service guarantee; arbitrary review prose is not automatically converted into proven claims.</dd><dt>How to test this</dt><dd>Build a deterministic server simulator that counts created jobs when the reply is lost. Compare ordinary retries with retries backed by a defined duplicate-prevention guarantee.</dd><dt>Expected result</dt><dd>Client behavior, regression tests and a saved decision naming the exact service guarantee that makes the retry policy safe.</dd></dl>

No integrated simulator/client demonstration or live multi-provider review is supplied here. The [smaller runnable retry exercise below](#conflicting-review) includes an attempt-and-effect diagram based on authored inputs. It does not simulate a lost reply or demonstrate duplicate prevention, and it is not evidence from independent providers.

For your own design, [choose a permitted specialist route](./workflows.html#optional-lanes) and agree on the test that will settle the question. Reviewer confidence cannot supply a missing service guarantee.

</section>
<section id="cli-review">

## Review caught a bug in a documentation-checking command

**Observed local work:** a Python command checks documentation links, including links to older pages and sections. The task was to add a JSON report other tools could read while preserving its human-readable report, list-of-errors API and exit-status meanings (0, 1 and 2).

The first implementation passed eight tests. Independent review noticed that a missing `café.md` link would crash JSON output when the process’s output encoding was ASCII. The lead reproduced that failure, changed JSON escaping, and added an actual subprocess regression. The resulting strings stay intact when a consumer decodes the report.

<blockquote>

**Observed finding:** the Unicode test used an in-memory string stream, so it could not expose the encoding failure of a real process.

</blockquote>

~~~{=html}
<!-- diagram:example-encoding -->
            <figure id="example-encoding" class="memory-flow example-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/example-encoding-narrow.svg" width="360" height="1300">
                <img src="./diagrams/example-encoding.svg" width="1020" height="900" alt="The test missed the process-output boundary flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Recorded local CLI maintenance. A missing café.md diagnostic fits an in-memory Unicode text stream, but unescaped JSON fails at a real process’s ASCII stdout boundary. Default JSON escaping makes the transport ASCII-safe; decoding restores the original filename. The added subprocess regression checks the actual process under forced ASCII, including status and decoded text. This depicts the historical finding and correction, not a new agent run.</figcaption>
            </figure>
            <!-- /diagram:example-encoding -->
~~~

<div class="artifact">

Actual CLI output after correction {.eyebrow}

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Actual machine-readable report" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/check_documentation.py</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

Recorded output {.input-label}

<pre tabindex="0" role="region" aria-label="Observed CLI output" data-language="json" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-d6f50f15d04b4a1d">{</span><span class="shiki-style-140a21b5d2a01208">"version"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-ab138001542cb31f">1</span><span class="shiki-style-d6f50f15d04b4a1d">, </span><span class="shiki-style-140a21b5d2a01208">"ok"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-ab138001542cb31f">true</span><span class="shiki-style-d6f50f15d04b4a1d">, </span><span class="shiki-style-140a21b5d2a01208">"errors"</span><span class="shiki-style-d6f50f15d04b4a1d">: []}</span></span></code></pre>

Eleven focused tests passed, including forced-ASCII JSON output, exact Boolean types, human subprocess compatibility and usage errors. [Inspect the work record and reproduction commands](https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/examples/release-readiness/RECORD.md).

</div>

**Execution scope:** observed local CLI maintenance with independent internal specialist review. It does not demonstrate supervised native-worker execution or native concurrency. The saved handoff is prepared; fresh-agent continuation of this case has not yet been observed.

[Inspect task prerequisites](./workflows.html#beads-graph) · [Read the recorded task decisions](./beads-memory.html#example).

</section>
<section id="multi-session"><span id="durable-work-log"></span><span id="complex-use-cases"></span>

## A change that survives a fresh session

The supplied Python program checks whether a service configuration has a valid server name and port number. Session one fixes its validation. Session two starts without the earlier conversation and adds a terminal command, preserving the requirement that boolean values are not valid port numbers.

Initiating prompt; full runnable steps in Start Here {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration. In a disposable project, fix the validator first and record its accepted behavior. Create a dependent CLI task but leave it unstarted. Save task IDs, exact checks and a readable handoff. Continue in a fresh session using only project files and Beads. No production access or publication.</span></span></code></pre>

**Task split:** keep the list-of-errors API and repair only the validator in session one. CWO saves two linked tasks. Session two checks the accepted validator before adding the CLI. This small exercise stays in the main thread; it does not need a delegated worker.

~~~{=html}
<!-- diagram:example-recovery -->
            <figure id="example-recovery" class="memory-flow example-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/example-recovery-narrow.svg" width="360" height="1450">
                <img src="./diagrams/example-recovery.svg" width="1020" height="880" alt="What survives a fresh session flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Recorded earlier two-session exercise. Session 1 accepts the validator: booleans are not ports, and the list-of-errors API stays intact. Beads records that acceptance and the waiting CLI task; project files retain code, tests and HANDOFF.md. Session 2 reads both, verifies current acceptance, then adds the CLI. Missing or stale evidence requires investigation first. The current split presentation has not had a new equivalent two-fresh-session agent run; no automatic memory transfer is claimed.</figcaption>
            </figure>
            <!-- /diagram:example-recovery -->
~~~

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Validator: accepted; booleans are not ports.</span></span>
<span class="line"><span>CLI: depends on accepted validator; same error interface.</span></span>
<span class="line"><span>Evidence: tests, diff, task records, HANDOFF.md.</span></span>
<span class="line"><span>Authority: disposable local project only.</span></span></code></pre>

The excerpt shows the intended dependency, not actual task IDs. In the earlier recorded run, two fresh sessions produced the checker, 11 passing project tests and two completed linked tasks. Additional contract checks ran independently afterward. [Read the execution versions and limits](https://github.com/gprocunier/complex-work-orchestration/blob/main/examples/first-project/VALIDATION.md).

**Recovery:** if the next session cannot establish acceptance, recheck files/tests and task records before implementing the CLI; mark missing evidence honestly. **Not worth it:** a throwaway one-line conversion with no meaningful continuation.

</section>
<section id="conflicting-review">

## Scripted exercise: show why retrying can create duplicate jobs

One proposal says to retry every request after temporary failures. Another warns that a repeated write can create the same job twice. These are authored proposals written for the exercise, not returns from real reviewers.

Initiating prompt {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration to review our retry design in a synthetic fixture. Compare “retry all transient failures” against “never replay non-idempotent writes.” Reproduce the counterexample; do not call a real API. Preserve both proposals, evidence and the owner’s decision. Do not implement until the acceptance invariant is settled.</span></span></code></pre>

**Decision:** does the service prevent repeated requests from creating duplicate jobs? This fixture assumes it does not. The test counts the resulting jobs so the decision rests on the behavior, not a vote between reviewers.

~~~{=html}
<!-- diagram:example-retry -->
            <figure id="example-retry" class="memory-flow example-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/example-retry-narrow.svg" width="360" height="1510">
                <img src="./diagrams/example-retry.svg" width="1020" height="680" alt="When a retry repeats the effect flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Scripted exercise (deliberately authored inputs; no live service or reviewer calls). Each POST attempt adds a write effect before the stop decision. Retrying gives two attempts and two effects. Stopping gives one effect but leaves the caller uncertain. The GET trace has two attempts and no write effects. Here 503 means temporary failure and 200 means success; these are scripted statuses, not network observations.</figcaption>
            </figure>
            <!-- /diagram:example-retry -->
~~~

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Invariant: a POST must not silently produce two effects.</span></span>
<span class="line"><span>Proposal A, POST: 2 attempts, 2 effects (rejected).</span></span>
<span class="line"><span>Proposal B, POST: 1 attempt, 1 effect (ambiguity surfaced).</span></span>
<span class="line"><span>Bounded GET retry: 2 attempts, 0 write effects (permitted).</span></span>
<span class="line"><span>Decision: retry reads; do not replay ambiguous writes.</span></span></code></pre>

**Concrete output:** a decision record with its assumption, counterexample, accepted policy and rejected policy. The executable fixture asserts each count. This is not a complete HTTP retry library.

**Recovery:** if later evidence proves server-side idempotency, reopen that assumption in a new bounded task; do not erase the earlier evidence. **Not worth it:** a retry-free offline transformation with no disputed effect.

</section>
<section id="lab-operations"><span id="execution-profile-fit"></span>

## Scripted exercise: restore configuration after a failed health check

A configuration file can be correctly structured while the service fails to start. Before a rollout, define how to check service health and how to restore the previous configuration if that check fails.

Initiating prompt {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration to prepare a lab-only configuration change. Identify the execution host and exact writable paths before any mutation. Stage the candidate, preserve the prior bytes, define a health check and rollback trigger, then verify restored state after a failed check. No production hosts, privilege escalation, deployment or remote access is authorized.</span></span></code></pre>

**Operator decision:** name the real lab host and approve any actual service action in a separate task. CWO must not infer production authority from an infrastructure-flavored prompt.

~~~{=html}
<!-- diagram:example-restore -->
            <figure id="example-restore" class="memory-flow example-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/example-restore-narrow.svg" width="360" height="1230">
                <img src="./diagrams/example-restore.svg" width="1020" height="740" alt="Restore configuration and check the result flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Scripted temporary-local-file exercise (intentionally simulated health failure). Previous values, including port 8080, stay in a Python object in memory, not a durable backup file. The fixture stages port 8081, writes active.json, then forces a false health result. It serializes the saved values back, rereads the file and compares parsed JSON content. This does not establish byte-exact recovery or real service health; temporary files are cleaned up when the exercise ends.</figcaption>
            </figure>
            <!-- /diagram:example-restore -->
~~~

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Boundary: temporary local files only; no network requests.</span></span>
<span class="line"><span>Stage: port 8081, prior port 8080 preserved.</span></span>
<span class="line"><span>Health: intentionally simulated failure.</span></span>
<span class="line"><span>Recovery: restore prior content, reread active.json.</span></span>
<span class="line"><span>Acceptance: restored_port=8080; rollback_verified=true.</span></span></code></pre>

**Concrete output:** a run record and verified restoration of the parsed configuration values. Unlike the stronger real-work prompt above, the fixture saves previous values only in memory and does not assert byte-for-byte restoration. Its temporary files are removed at the end. It does not prove service restart, remote reachability, a real health check, or lab deployment.

**Recovery:** failed rollback stops the affected operation; retain the backup and evidence, do not continue dependent rollout. **Not worth it:** inspecting a static file without any intended change.

</section>
<section id="research-artifact">

## Scripted exercise: write a recommendation from supported facts

A team must choose an error-output format. Its source notes contain a requirement, a reproducible fact and an unsupported speed claim. The memo should use the first two and explicitly exclude the speed claim, even if it sounds persuasive.

Initiating prompt {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration to turn the supplied synthetic notes into an output-format decision memo. Trace every material claim to a note, run the available representation check, and exclude unsupported performance assertions. Produce decision.md plus claim-sources.json. Keep unresolved client compatibility as a human decision. Do not invent research, contact external sources, or publish.</span></span></code></pre>

**Decision:** confirm that downstream clients accept the output format. The memo links its recommendation to the requirement and reproducible fact, and records why the unsupported claim was excluded.

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>N1: clients need a list of messages (requirement).</span></span>
<span class="line"><span>N2: JSON round-trips the nested list (checked).</span></span>
<span class="line"><span>N3: JSON is always faster (unsupported, excluded).</span></span>
<span class="line"><span>Decision: JSON preserves the required shape (N1, N2).</span></span>
<span class="line"><span>Remaining: client compatibility, not an invented speed claim.</span></span></code></pre>

**Concrete output:** the memo text and source mapping are returned in fixture JSON. The automated check verifies that representation. The source notes are deliberately written test inputs, not findings from external research.

**Recovery:** contradictory/new sources reopen only the affected decision, preserve earlier provenance, and rerun the corresponding check. **Not worth it:** paraphrasing one uncontroversial paragraph with no retained deliverable.

</section>
<section id="docs-workflow">

## How a documentation project can use these records

This documentation project is a maintainer example, not independent proof of CWO’s quality. It began with a specific mismatch: policy selected Luna first while reader pages still described Spark as the normal worker. Setup instructions also lacked a complete first project and fresh-session continuation. The work needed source checks, useful instructions and actual reader-path validation, not just new wording.

Initiating prompt for a documentation project {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Use CWO to rebuild the human documentation around adoption. Audit current implementation and classify every document before editing. Give one editor ownership of the integrated copy. Build a complete novice project and a direct experienced-operator route. Map material claims to source evidence, preserve historical qualification, keep old URLs useful, and verify examples plus the rendered site. Do not change runtime policy or publish.</span></span></code></pre>

**Decision:** choose the source revision and what may be published. Check product claims against implementation. Track source review, an initial connected set of pages, independent review, remaining edits and final validation as dependent tasks. A positive review does not establish that a tutorial was executed.

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span>Decision: one canonical first-project sequence; README summarizes and links.</span></span>
<span class="line"><span>Source: active task-selected policy, installer/profile code and actual tests.</span></span>
<span class="line"><span>Maturity: exact host qualification is required; historical Spark records stay historical.</span></span>
<span class="line"><span>Artifact: README + reader pages + runnable examples + maintainer ownership map.</span></span>
<span class="line"><span>Compatibility: retain 16 page routes and 139 existing IDs.</span></span>
<span class="line"><span>Observed defect: four links existed in the repo but failed under the Pages subpath.</span></span>
<span class="line"><span>Correction: explicit source links plus a regression for the published-root boundary.</span></span></code></pre>

Check the rewritten pages against their owning source, follow the tutorial through both sessions, run claim/link/example checks and inspect desktop, mobile and keyboard use. Keep internal audit records out of public navigation. If a link or command fails, preserve the earlier evidence, fix that defect and rerun the relevant check. This much coordination is unnecessary for a single typo.

</section><section id="run-fixtures"><span id="acceptance"></span>

## Run the three scripted exercises without a model

These exercises require only Python 3, Git, and a CWO source checkout. You do not need Codex authentication, Beads, an installed skill, or a model call. Choose a new source-only evaluation folder. If `~/cwo-example-source` already exists, use another name or inspect that checkout instead of deleting it.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> --version</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-ab138001542cb31f"> --version</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> clone</span><span class="shiki-style-fccf53bf0d08ec6a"> https://github.com/gprocunier/complex-work-orchestration.git</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-example-source"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-example-source"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> examples/worked-evidence/run_examples.py</span><span class="shiki-style-ab138001542cb31f"> --check</span></span></code></pre>

**Expected:** JSON with the retry effect counts, `rollback_verified: true`, and a memo excluding `N3`, the deliberately unsupported speed claim. All three exercises run in temporary local storage without model calls; generated temporary files are removed after their contents are captured in output. On failure, inspect the failing assertion; do not use production access to make a demo impressive.

For the actual agent exercise, use [Start Here](./get-started.html). For advanced controls, use [Guides](./workflows.html) and [Reference](./reference.html).

</section>
</article></div></div>
