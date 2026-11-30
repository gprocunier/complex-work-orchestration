---
title: "Compare model reviews and decide what to change | CWO"
description: "How Complex Work Orchestration collects second-opinion critics from separate provider camps, evaluates each return, synthesizes the evidence and keeps final adjudication with the lead."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Plan with second opinions {.eyebrow}

# Compare model reviews and decide what to change {#page-title}

Use this when independent reviews could expose different failure modes. Several models agreeing does not prove a result correct or authorize a change. {.callout}

CWO keeps reviews separate, checks their evidence, then summarizes what agrees, what conflicts and what is missing. This is **model synthesis**. The lead (called the architect in the exact controls) decides which findings to accept; that decision is **adjudication**. The lead adjudicates; the reviewers do not reach a consensus or vote. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#planning-example">Example: two second opinions change a plan</a>
<a href="#why">Use local and cloud reviewers</a>
<a href="#critics">Second-opinion critics by provider camp</a>
<a href="#pipeline">From separate reviews to a recorded decision</a>
<a href="#input-quality">Decide which reviews can support the decision</a>
<a href="#example">Example: conflicting retry recommendations</a>
<a href="#adjudication">Record what was accepted and why</a>
<a href="#use-it">When To Use It</a>
<a href="./zero-trust-consensus.html">Zero-Trust Consensus</a>
<a href="./external-contracting.html#multi-expert-review">Contracting Flow</a>
<a href="./reference.html#deep-dives">Reference Index</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="planning-example">

## Plan retries without creating duplicate jobs

Illustrative planning example · authored findings, not live model responses {.evidence-label}

**The request:** make a job-submission client recover from timeouts, while ensuring that one user request cannot create two jobs. The [copy-ready Prompt Coach request](./prompt-coach.html#run) sizes the work and asks for two separate second opinions before implementation.

<div class="callout">

### Initial plan from the coordinating model

“After a timeout, retry the submission up to twice.”

**The hidden assumption:** no reply means no job was created. If the server committed the job but its reply was lost, that assumption fails.

</div>

### Give two reviewers the same starting brief

Each receives the requirement, initial plan, known API behavior and open questions, but not the other reviewer’s conclusions. The following findings are authored to explain the workflow; they do not claim that either model was called.

<dl class="decision-spec">
<dt>Cloud second opinion: challenge the design</dt><dd>The Claude architecture critic could flag the lost-reply case: the server may already have created the job. Ask for the server guarantee or a test that makes repeated submissions create only one job.</dd>
<dt>Local vLLM second opinion: challenge recovery</dt><dd>A configured open-weight reviewer could ask whether the client keeps the same request identifier after a restart. A newly generated identifier could defeat duplicate protection. Add that as a requirement to investigate, not a verified service fact.</dd>
</dl>

### Synthesize findings into decisions, not a vote

<ul class="check-list">
<li><strong>Change the plan:</strong> remove unconditional retries. The <a href="./use-cases.html#conflicting-review">scripted retry-and-effect-count exercise</a> shows why this assumption needs a check; it does not establish your API’s behavior.</li>
<li><strong>Keep an open question:</strong> does this server recognize repeated submissions with the same identifier, and what happens when the payload changes or the identifier expires? No reviewer’s confidence can answer that without evidence.</li>
<li><strong>Add validation:</strong> test a lost reply, a repeated submission and a client restart. Count created jobs, not just successful client responses. The restart finding is a proposed new test, not a claim that the existing exercise covers it.</li>
</ul>

### The revised work plan

<ol class="action-list">
<li><strong>Check the server contract first.</strong> Verify whether a stable request identifier actually prevents duplicate jobs. Record the guarantee, its limits and the evidence.</li>
<li><strong>Choose the retry policy from that result.</strong> If the guarantee is established, plan to save the identifier before the first send and reuse it across retries and restarts. If it is not, do not automatically resubmit an unknown-outcome request; plan how to report and check its status.</li>
<li><strong>Implement and test the chosen behavior.</strong> Give the implementation task the accepted conditions and failure tests. Review the result before enabling retries.</li>
</ol>

**What changed:** two second opinions turned a retry count into a design decision, a prerequisite investigation and concrete tests. Save the original proposal, evaluated findings, reasons for each decision and revised tasks in Beads and project files. Unresolved server behavior blocks the dependent retry implementation, not unrelated authorized work.

In a real run, outside and local reviews require their own opt-in, available routes and response checks. Evaluate each return before synthesis; preserve missing or rejected reviews and any mandatory holds. More models do not guarantee better answers. See [which inputs may support a decision](#input-quality) and [how to assign outside reviews](./external-contracting.html#multi-expert-review).

</section>

<section id="why">

## Use different models to challenge the same assumptions

Bring an approved local vLLM reviewer and a cloud specialist to the same question. Preserve their independent findings, then check which evidence changes the decision. Eligible local reviews can support the final project decision directly; local does not mean automatically trusted. [Configure the local-review path](./local-workers.html).

The lead is usually the coordinating Codex agent. It may accept routine results only within your granted authority. Decisions reserved to you, or requiring human adjudication under the task or policy, stay with a human. The agent can prepare evidence and record that decision; it cannot approve it for you.

Reviewers can notice different problems: an unclear setup step, an unsafe permission assumption or an untested failure case. Give each a specific question and preserve its findings before showing it other reviews.

A return is a reviewer’s answer and supporting evidence. Check each return before combining it. A useful observation may still rest on missing context, unsupported evidence or actions the reviewer was not allowed to take.

</section>

<section id="critics">

## Second-opinion critics from separate provider camps

Give each critic the same proposal and capture the assessments independently. The lead then compares and adjudicates the findings. [Choose reviewers by consequence](./reference.html#second-opinions) or [see why CWO assigns models by task](./explanation.html#why-model-choice). The [synthesis policy](https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/synthesis-policy.yaml) defines evidence eligibility. The [executor registry](https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/executor-registry.yaml) and model roles policy define identities and effort for the available routes.

<table class="data-table">
<caption>Available review routes</caption>
<thead>
<tr>
<th scope="col">Camp</th>
<th scope="col">Reviewer</th>
<th scope="col">How it runs</th>
</tr>
</thead>
<tbody>
<tr>
<th scope="row">Codex</th>
<td><code>frontier_architect</code> (synthesis owner) and an internal Codex review worker, including Astra on escalation or request</td>
<td>The lead owns synthesis. A saved Codex architecture critique can be included in the synthesis report with its exact digest and an advisory hold.</td>
</tr>
<tr>
<th scope="row">Anthropic</th>
<td><code>claude_architecture_critic</code></td>
<td>A manual Claude CLI command given the screened, redacted packet. Routes, the prompt coach and contractor packets use the model and effort set for this executor in policy. A host can optionally run the critic under a separate local account: set <code>transport.run_as</code> in trusted local executor policy, with <code>user</code> naming an existing non-root account and <code>executable</code> the absolute path to that account’s Claude CLI. The host needs an existing noninteractive sudo grant for the account.</td>
</tr>
<tr>
<th scope="row">Google</th>
<td><code>gemini_architecture_critic</code></td>
<td>Gemini 4 Neon at high effort by default. Select Neon xhigh for high-risk review. Antigravity (<code>agy</code>) runs in plan mode from the configured trusted directory. Use a directory without checkout contents for a redacted packet. Qualified findings can count as primary evidence under the shared synthesis rules.</td>
</tr>
<tr>
<th scope="row">Local</th>
<td><code>rhoai_glm_architecture_critic</code></td>
<td>A thinking-enabled model on an OpenShift AI vLLM endpoint, sent through the <a href="./local-workers.html">local model path</a>.</td>
</tr>
<tr>
<th scope="row">OpenAI</th>
<td>ChatGPT Pro reviewer</td>
<td>A master-plan review through the <a href="./external-contracting.html#chatgpt-pro">Chrome plugin in Codex CLI or the ChatGPT desktop app</a>. See the <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/chatgpt-pro-browser.md">Chrome plugin workflow</a>. Sol, Astra and ChatGPT Pro share the OpenAI provider family.</td>
</tr>
</tbody>
</table>

Pair Claude and Neon when the review touches security boundaries, containment or untrusted inputs, including return screening, outside handoffs and the pool writer. Screening and enforcement determine what evidence the lead can use and which actions are allowed. [Select Gemini effort when building the packet](./external-contracting.html#gemini-critic-variants).

Every outside critic needs explicit opt-in, an approved packet within the sharing boundary, a working CLI or app and an authorized login. Preparing a packet does not send it. When both outside critics are requested, create one contractor-only Bead per critic and dispatch both from the same initial proposal. An embedding host can record original Codex and Antigravity critic completions from a read-only process it launched; peer review and adjudication still apply. An end-to-end live critic panel has no passing record. [Assign the critic reviews](./external-contracting.html#multi-expert-review).

</section>

<section id="pipeline">

## From separate reviews to a recorded decision

Local and cloud reviewers contribute to the same project decision process, using route-specific checks.

~~~{=html}
<!-- diagram:model-synthesis -->
            <figure id="model-synthesis" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/model-synthesis-narrow.svg" width="360" height="1640">
                <img src="./diagrams/model-synthesis.svg" width="1020" height="1160" alt="Separate reviews, one recorded decision flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative planning workflow (not a concurrency trace). Assign reviewers separate bounded questions and retain each original return and evaluation. Compare eligible findings while preserving held or excluded inputs separately. The lead records one decision; neither agreement nor a review grants implementation authority. Branches do not prove statistical independence or simultaneous execution.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>The lead prepares the plan, approved material and separate review questions. Reviewer A and reviewer B receive distinct bounded assignments through their permitted routes; the branches do not imply simultaneous execution or statistical independence.</li><li>Retain each original answer and evaluate it separately for evidence, scope and required holds. Keep each evaluation with the matching return; do not combine unchecked text into an accepted answer.</li><li>Compare eligible findings, retaining agreement, disagreement and assumptions. Held or excluded returns remain separate and are not silently promoted. The comparison helper must be explicitly invoked when required; dispatch does not automatically perform synthesis.</li><li>One lead resolves material differences using source checks or tests and records what changes and why. A review, agreement or passing comparison does not grant new implementation, spending, sharing or publication permission.</li></ul></details>
            <!-- /diagram:model-synthesis -->
~~~

<ol><li><strong>Assign:</strong> give each reviewer a focused question and approved material; preserve its findings before sharing the other reviews.</li><li><strong>Evaluate each return:</strong> check its evidence, quality, permitted actions and applicable response contract.</li><li><strong>Classify and compare:</strong> identify reviews that may be used, must wait for further review or must be excluded. When structured comparison is needed, explicitly run the offline synthesis report with compatible claim fields.</li><li><strong>Investigate and decide:</strong> check material disagreements against implementation or tests, then retain the lead’s decision and resulting work. The architect decides within the granted authority.</li></ol>

Neither input eligibility nor model agreement establishes correctness or permission to act.

</section>

<section id="input-quality">

## Decide which reviews can support the decision

Individual returns go through the return evaluator. The offline synthesis report, `python3 scripts/evaluate_synthesis.py --inputs critic-inputs.json --candidate CANDIDATE --scope SCOPE`, combines the exact received returns with their recorded evaluations for one candidate and scope. Add `--adjudications` for bound adjudication records, `--route` to carry the route’s consensus and provider-conflict flags, or `--zero-trust-required` to require claim comparison. Embedding hosts can call `evaluate_synthesis_inputs` directly. The operator or integration must run it explicitly; it makes no model requests, and a route flag requiring comparison is not evidence that it ran. `status: ready` means the supplied records meet the synthesis policy, not that implementation is approved. [Input list format and options](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/zero-trust-consensus.md).

CWO records a status for each review before combining findings: accepted, accepted-with-modification, salvage-only, open-risk, missing, timed-out, process-held, rejected, quarantined or boundary-tainted. These exact labels distinguish usable evidence from missing, limited or unsafe inputs.

Synthesis can proceed with some lanes missing, and the report says which. It is blocked when fewer than two accepted or accepted-with-modification inputs remain, or when every external input is quarantined or boundary-tainted.

<div class="callout">
<strong>Salvage-only means useful but limited.</strong>
A return may provide wording ideas, alternate framing, or risk
prompts without counting toward the minimum usable primary inputs.
Evidence quality and applicable holds determine eligibility across providers. To count an accepted, unheld salvage-only return as primary, request <code>"synthesis_use": "primary"</code> for it and supply an accepting adjudication bound to its dispatch, return digest, exact candidate and scope, with evidence for the accepted findings. Finish any required peer review first. The helper checks the declared provider against the dispatch record. A return whose dispatch record has unknown or conflicting provenance is never a primary input.
</div>

A **boundary-tainted** review used material or actions outside its approved assignment, for example claiming to inspect files that were not shared. Do not blend it into accepted evidence. Reject it or isolate it for review before deciding whether any finding is usable.

Keep disclosed provider-policy limits with the review. If provider conflict requires peer review, hold implementation until that review and the lead’s decision are recorded. The evaluator marks this `implementation_blocked`; a pending review is not the same as a substantively unsafe return. See [provider-policy handling](./malpractice-sabotage.html#provider-policy).

For security-sensitive decisions, CWO can require [comparison of explicit claims across trust domains](./zero-trust-consensus.html). A trust domain groups sources that may share the same provider or operating assumptions; it is not proof of statistical independence. Unresolved material differences must be decided before findings become implementation work.

</section>

<section id="example">

## Example: conflicting retry recommendations

One reviewer recommends retrying a failed job submission. Another warns that the server may have created the job before its reply was lost. Record the competing assumptions, then check whether repeated submissions can create duplicate jobs. The number of reviewers backing either design cannot settle that service behavior.

<div class="reference-table compact" role="table" aria-label="Synthesis contradiction example">
<div role="row">
<span role="cell">Required behavior</span>
<span role="cell">Keep the requirement that one user submission must not create duplicate jobs.</span>
</div>
<div role="row">
<span role="cell">Unsupported recommendation</span>
<span role="cell">Do not accept unconditional retries without a service guarantee or a test that supports them.</span>
</div>
<div role="row">
<span role="cell">Lead’s decision</span>
<span role="cell">Choose a policy only after checking the service guarantee and duplicate-job case. The <a href="./use-cases.html#conflicting-review">authored retry exercise</a> makes this check concrete.</span>
</div>
</div>
</section>

<section id="adjudication">

## Record what was accepted and why

Save the agreements, disagreements, unsupported claims and missing reviews. For each material finding, record the supporting evidence, the lead’s decision and any resulting plan change. Keep provider identity and unresolved holds with that record; the summary does not authorize release.

An adjudication record is bound to one dispatch, return digest, candidate and scope. It accepts, accepts with changes, rejects or quarantines that evaluated return for synthesis use. It can clear return-tripwire holds and the packet-only GO hold. Peer-review, provider-conflict and risk-review holds clear only through a recorded peer review. Role labels on inputs, such as `architect_adjudicated`, grant nothing.

<ul class="check-list">
<li>The combined review summary reports findings; the lead makes the decision.</li>
<li>Outside models provide evidence; they do not gain authority.</li>
<li>Research claims need source locators, citation spans or excerpts, contradiction handling, and reflection before they become usable synthesis input.</li>
<li>Zero-trust consensus reports where claims from separately counted sources disagree; agreement is not validation.</li>
<li>Accepted findings become plan changes only after architect adjudication.</li>
<li>Process-held findings stay visible as open-risk evidence until peer review or architect adjudication resolves the hold.</li>
<li>Keep rejected findings and findings held apart for investigation in the record, including why they were excluded.</li>
</ul>
</section>

<section id="use-it">

## When To Use It

Use synthesis for high-risk architecture, security-sensitive planning, publication work, provider-conflict review, airgapped model substitution choices, or any task where independent critiques are expected to materially improve the plan. Do not use it for narrow edits where one Beads task and focused validation are enough.

Outside review routes include the Claude and Gemini critics through the [multi-expert review flow](./external-contracting.html#multi-expert-review) and the [ChatGPT Pro desktop review](./external-contracting.html#chatgpt-pro); local review uses the [local model path](./local-workers.html). Continue with the [multi-expert review flow](./external-contracting.html#multi-expert-review), use [Zero-Trust Consensus](./zero-trust-consensus.html) when structured cross-domain claim comparison is needed, or use [Reference](./reference.html#experts) for exact executor IDs and helper commands.

</section>
</article></div></div>
