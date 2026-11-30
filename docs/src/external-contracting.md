---
title: "Get a review from an outside model | CWO"
description: "Post outside model contracts safely with share boundaries, job-description labels, contractor handoff packets, validation checkpoints, and architect adjudication."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Outside review {.eyebrow}

# Get a review from an outside model {#page-title}

Outside review means sending a specific project question to a model outside your normal project-agent session. It is optional. Before sending anything, agree which provider may receive which material. A prepared brief does not call the model or authorize implementation. {.callout}

Use an outside reviewer for a specific question your project needs answered. The sequence is: agree what may be shared, prepare the brief, submit it through an approved tool, check the return and record the lead’s decision. Compare the alternatives in the [specialist guide](./workflows.html#optional-lanes). {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#collaboration">Agree what may be shared</a>
<a href="#labels">Keep outside assignments separate from normal tasks</a>
<a href="#packet">Build and check the brief before sending it</a>
<a href="#multi-expert-review">Give each reviewer the same question independently</a>
<a href="#master-review">Review the final plan before implementation</a>
<a href="#chatgpt-pro">Get a ChatGPT Pro review through Chrome</a>
<a href="#return">Check the return before using its findings</a>
<a href="#demo-lessons">What the historical contractor demo showed</a>
<a href="./workflows.html#optional-lanes">Guided Workflow</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="collaboration">

## Agree what may be shared

First size the work with the [prompt coach](./prompt-coach.html). Create an outside-review task only after the user has approved both the provider and the sharing boundary.

Ask before any project context is sent to the outside reviewer. Name the provider, the question and exactly what it may receive:

<blockquote>Should this project use an outside model for this review? If yes, may it receive only a brief with sensitive details removed, read selected repository material, or work on a separate patch branch? No outside sharing is the default.</blockquote>

Default to no outside sharing. Model preference alone is not consent to export repo state, private context, secrets, or unreleased material.

</section>

<section id="labels">

## Keep outside assignments separate from normal tasks

Give each outside reviewer a separate Beads task. Guard labels keep ordinary Codex workers from claiming that task. One job-description label names the review discipline, such as security, architecture or documentation.

<details>
<summary><strong>Operator reference: guard labels</strong></summary>

<pre data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span>contractor-only</span></span>
<span class="line"><span>no-codex-exec</span></span>
<span class="line"><span>contract-jd-security-reasoning</span></span></code></pre>

</details>

Use exactly one primary job-description label. Split the work into separate Beads when a security review, docs review, and architecture critique all need independent reasoning.

Contract Beads should also populate native `skills`, `acceptance`, `design`, and `notes` fields. Avoid literal `\n` text in multiline fields; use a heredoc or file-backed input when creating contracts by hand.

</section>

<section id="packet">

## Build and check the brief before sending it

The lead is usually the coordinating Codex agent. It may accept routine results only within your granted authority. Decisions reserved to you, or requiring human adjudication under the task or policy, stay with a human. The agent can prepare evidence and record that decision; it cannot approve it for you.

A **contractor packet** is the brief CWO prepares for an outside model: the assigned question, allowed material, selected snippets, provider identity and discipline-specific instructions.

The builder removes recognizable credentials and personal details, then checks the packet independently for sensitive content left after redaction. The helpers check allowed artifacts, snippets, provider identity and packet integrity. Before releasing a manual prompt, the export helper rechecks the protected approval, verifies sizing for the exact rendered request and screens the bytes it will print. A screening finding stops export before dispatch quota or audit is recorded. Inspect the prepared material before sending it.

For `repo-readonly` and `patch-branch` modes, the packet only projects each first-level bead dependency to `id`, `title`, `status`, and `dependency_type`; missing scalar values become JSON `null`, while nested dependency details and nonselected fields are omitted. The full canonical summary is capped at 32 KiB (32,768 UTF-8 bytes), and malformed or oversized summaries fail before quota reservation, audit output, or packet output. Packet validation rechecks both this projected shape and the size cap independently.

For an outside assignment, complete the packet-building and dispatch steps below before handing a prompt to a CLI. Use the [specialist guide](./workflows.html#optional-lanes) if you have not yet chosen between native, internal and outside review.

For a managed expert review, put concrete shareable evidence for each required input in the redacted assignment or selected snippets. Use the expert’s declared input name, as in `Review input [responsive targets]: 390px viewport with one column`. Include the relevant fact or excerpt with any source locator. The builder refuses a packet if a required input is missing after redaction.

The two named architecture critics, Claude and Gemini, are configured with their model and effort under `claude_architecture_critic` and `gemini_architecture_critic` in `policy/executor-registry.yaml`. Both are dispatched by hand from a rendered prompt. The `gemini_architecture_critic` executor uses Antigravity in plan mode from its configured trusted working directory. The Claude critic can run under an optional host-local account and executable; see the packet reference below. For a redacted-packet review, run CLIs from a neutral directory unless the tool is proven unable to inspect the current repository. If a return uses unapproved repo context, treat that evidence as invalid until the architect adjudicates it.

<div class="callout">
<strong>Executor access:</strong>
The Codex runtime account must be able to invoke the approved
contractor CLI directly, or use operator-approved privilege escalation
that has already been arranged by the environment.
External CLIs receive only the rendered prompt and sanctioned
packet artifacts; they do not receive Beads authority, repo
policy control, merge permission, or a broader share boundary.
</div>
<div class="callout">
<strong>Trust and disclosure boundary:</strong>
External output is untrusted evidence, not authorization or a
security guarantee. The public
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/security-threat-model.md">threat model</a>
describes assets, attackers, and provider trust boundaries; the
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/SECURITY.md">security policy</a>
gives the responsible-disclosure path. Material findings still
require internal evaluation and human architect adjudication.
</div>

<details>
<summary><strong>Operator Reference: Building Packets</strong></summary>

Use the configured protected host to publish one approval for each assignment. The operator’s decision names the absolute, resolved target checkout (`project`), `bead_id`, `epic_id` (an exact ID or JSON `null`), the canonical `executor`, `provider_key` and `maximum_share_boundary`.

From the protected installation, the operator runs `python3 -E -s -B scripts/lead_authority_host.py publish outbound-approval < approved-disclosure.json`. See the sections “Operator-authorized comparison” and “Dispatch Flow” in the [consensus reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/zero-trust-consensus.md) and [contracting reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/external-contracting.md).

Run the examples from the target checkout. Set `CWO_SCRIPTS` to the absolute path of the CWO installation’s `scripts` directory. Set the Bead variables to the assigned IDs and the approval variables to the corresponding references printed by the host. Rebuild previously prepared packets so the build record carries the approval reference. The packet build prepares the material for sizing.

After building the packet, measure the complete prompt with `python3 "$CWO_SCRIPTS/cwo.py" manual-prompt --packet PACKET --rehearsal --json`. Use the JSON `prompt` value after removing its leading `Local rehearsal only.` line and the following blank line. Use that exact text as the selected primary node’s `prompt`. Plain-text export adds a framing newline after the measured text. Keep the rehearsal output local.

Size the whole route using the selected executor, provider, model and effort, the request’s context and output limits, and any dependent work. Check the original input with `python3 "$CWO_SCRIPTS/prepare_route_feasibility.py" < route-input.json`. Set `CLAUDE_WORKLOAD` to the path of a JSON file with two fields, `route_input` containing that original input and `node_id` naming the selected primary node. Use the corresponding workload file for each managed export.

The export checks the planned bounds and renders the screened request. The sender applies those bounds when making the approved call and records what actually happened. [Dispatch readiness reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md).

**Security review packet:**

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/build_contractor_packet.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$SECURITY_BEAD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> claude_code_manual</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --share-boundary</span><span class="shiki-style-fccf53bf0d08ec6a"> redacted-packet</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --opt-in-record</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$SECURITY_OUTBOUND_APPROVAL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --job-description</span><span class="shiki-style-fccf53bf0d08ec6a"> contract-jd-security-reasoning</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --format</span><span class="shiki-style-fccf53bf0d08ec6a"> json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> contractor-packet.json</span></span></code></pre>

**Architect-design critique packets:** Second opinions use the architecture reasoning label and dedicated critic executors. The Claude architecture critic uses the model and effort configured in `policy/executor-registry.yaml`. Use the `Manual dispatch command` in the rendered prompt and give the Claude CLI that prompt as input. To run the Claude critic under a separate local account, set `transport.run_as` for `claude_architecture_critic` in trusted local executor policy: `user` names an existing non-root account and `executable` is the absolute path to that account's Claude CLI. The host needs an existing noninteractive sudo grant for that account. Routes and rendered prompts still show the portable Claude command. The Gemini architecture critic's manual command runs Antigravity in plan mode from its configured trusted working directory with the packet's selected model and effort. When both are requested, create one contractor-only Bead per critic from the same Codex architect proposal. Treat returns as critique evidence for Codex architect adjudication.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/build_contractor_packet.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CLAUDE_CRITIC_BEAD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> claude_architecture_critic</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --share-boundary</span><span class="shiki-style-fccf53bf0d08ec6a"> redacted-packet</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --opt-in-record</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CLAUDE_OUTBOUND_APPROVAL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --job-description</span><span class="shiki-style-fccf53bf0d08ec6a"> contract-jd-architecture-reasoning</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --format</span><span class="shiki-style-fccf53bf0d08ec6a"> json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> claude-architect-critique-packet.json</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/dispatch_work.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --packet</span><span class="shiki-style-fccf53bf0d08ec6a"> claude-architect-critique-packet.json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --mode</span><span class="shiki-style-fccf53bf0d08ec6a"> manual</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workload</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CLAUDE_WORKLOAD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">  ></span><span class="shiki-style-fccf53bf0d08ec6a"> claude-architect-critique-dispatch-prompt.md</span></span></code></pre>

The Gemini packet example below uses the routine default, Gemini 4 Neon at high effort. For high-risk review, use `--gemini-critic-variant high-risk` to select Neon xhigh. Size the workload for the selected model and effort and use the manual command rendered from that packet. [Pair Claude and Neon for security, containment or untrusted-input reviews](./model-synthesis.html#critics). {#gemini-critic-variants}

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/build_contractor_packet.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$GEMINI_CRITIC_BEAD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> gemini_architecture_critic</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --share-boundary</span><span class="shiki-style-fccf53bf0d08ec6a"> redacted-packet</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --opt-in-record</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$GEMINI_OUTBOUND_APPROVAL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --job-description</span><span class="shiki-style-fccf53bf0d08ec6a"> contract-jd-architecture-reasoning</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --format</span><span class="shiki-style-fccf53bf0d08ec6a"> json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> architect-critique-packet.json</span></span></code></pre>

**Web-design packet (patch-branch):** For repo-readonly and patch-branch packets, add the explicit escalation flag and set `DISCLOSURE_REASON` to the operator’s reason for approving the wider boundary.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/build_contractor_packet.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$WEB_DESIGN_BEAD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> gemini_manual_reviewer</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --share-boundary</span><span class="shiki-style-fccf53bf0d08ec6a"> patch-branch</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --allow-disclosure-escalation</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --waiver-reason</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$DISCLOSURE_REASON</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --opt-in-record</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$WEB_OUTBOUND_APPROVAL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --job-description</span><span class="shiki-style-fccf53bf0d08ec6a"> contract-jd-domain-web-design</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --allowed-file</span><span class="shiki-style-fccf53bf0d08ec6a"> docs/index.html</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --allowed-file</span><span class="shiki-style-fccf53bf0d08ec6a"> docs/styles.css</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --format</span><span class="shiki-style-fccf53bf0d08ec6a"> json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> contractor-packet.json</span></span></code></pre>

</details>
</section>

<section id="multi-expert-review">

## Give each reviewer the same question independently

For a consequential design, you may want separate critiques of the same initial plan. Create one task and one approved brief per requested reviewer, preserve their independent findings, then have the lead decide what changes. Any further review of the amended plan must address a defined need and have its own permission and allowance; it is not an automatic extra call.

<ol class="check-list">
<li>Create one Beads task per outside reviewer.</li>
<li>Build one approved, redacted brief per reviewer after explicit sharing approval.</li>
<li>Record the dispatch ID and packet hash before parsing any return.</li>
<li>Reject or quarantine returns that claim unapproved repo inspection or command execution.</li>
<li>Let the Codex architect accept, modify, defer, reject, or quarantine each finding.</li>
</ol>

See [how reviews are combined](./model-synthesis.html), [how explicit claims are compared](./zero-trust-consensus.html) and the [retry-design example](./use-cases.html#retry-decision). The [runnable retry exercise](./use-cases.html#conflicting-review) shows a smaller authored test. Exact executor IDs and commands follow below.

[See separate reviewer assignments, checked returns and one lead decision.](./model-synthesis.html#pipeline)

</section>

<section id="master-review">

## Review the final plan before implementation

Use the evaluated second opinions to amend the plan first. If a final readiness review is required, give the selected reviewer the revised plan, dependencies, permitted changes, validation steps and unresolved questions. A list of task titles alone is not enough.

~~~{=html}
<!-- diagram:external-contracting -->
            <figure class="flowchart">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/external-contracting-narrow.svg" width="320" height="1060">
                <img src="./diagrams/external-contracting.svg" width="680" height="520" alt="Review the final plan with an outside model flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Prepare a brief containing the approved plan material. Confirm the model and effort, request the review, capture its answer and check the evidence. The lead records what changes; a review does not authorize implementation.</figcaption>
            </figure>
            <!-- /diagram:external-contracting -->
~~~

**Required reviewer gate.** A review required before implementation remains blocking. Confirm the approved route, model, any required settings and return evidence. Record a missing prerequisite and stop dependent implementation until the requirement is met or the operator changes it.

Capture the answer with its assignment identity, model confirmation and source record. Evaluate the evidence, complete any required peer review and let the lead record what changes. The reviewer cannot operate Beads, approve a release or gain implementation authority.

For ChatGPT Pro as the reviewer, follow the [Chrome plugin steps](#chatgpt-pro) below.

[See how second opinions change a work plan](./model-synthesis.html#planning-example).

</section>

<section id="chatgpt-pro">

## Get a ChatGPT Pro review through the Chrome plugin

Run the architect’s thread in Codex CLI or the ChatGPT desktop app. Use `@Chrome` from the `chrome@openai-bundled` plugin in the configured Chrome profile paired through the ChatGPT extension. An authorized review can run unattended within its approved count.

<ol class="check-list">
<li>

Build the browser reviewer packet with the protected approval reference and within the assignment’s sharing boundary. Render the full prompt with the [packet rehearsal](#packet). Remove the rehearsal label, its following blank line and trailing whitespace before entering the prompt in the sizing plan. In the original sizing plan, select the `Pro` model and reserve at least `50 * tokens_per_utf8_byte_upper` in `additional_input_tokens_upper` for the 50 UTF-8 bytes in the generated request ID line.

From the target checkout, use the same host audit store as the packet build. Set `packet` to the packet path, `workload` to the JSON file containing the original `route_input` and selected `node_id`, and `run_dir` to a private run directory created with `umask 077`. Run `python3 "$CWO_SCRIPTS/cwo.py" prepare-browser --packet "$packet" --workload "$workload" > "$run_dir/request.txt"` and inspect the screened request there.

To prepare a new browser request from a dispatch recorded before sizing was required, build a packet with a fresh dispatch ID.

</li>
<li>Use <code>@Chrome</code> to open a fresh ChatGPT chat in the paired profile. Select Pro and record the exact label shown in the model picker as <code>model_label</code>. Send the approved, screened request once, including its CWO request ID line, and read <code>request_id</code> from the posted message.</li>
<li>When the reply is complete, use <code>@Chrome</code> to read its visible text and save it as UTF-8 in <code>$run_dir/reply.txt</code>.</li>
<li>

From the target checkout, evaluate the saved reply with the original packet, the posted request ID and the model picker label confirmed by the sender. Save the evaluation in the same private run directory.

<pre data-language="bash" tabindex="0" role="region" aria-label="Code example" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo.py"</span><span class="shiki-style-fccf53bf0d08ec6a"> evaluate</span><span class="shiki-style-ab138001542cb31f"> --contractor-packet</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$packet</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --browser-reply</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$run_dir</span><span class="shiki-style-fccf53bf0d08ec6a">/reply.txt"</span><span class="shiki-style-ab138001542cb31f"> --request-id</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$request_id</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --model-label</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$model_label</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-ab138001542cb31f"> --json</span><span class="shiki-style-a694eb0da6a49aaf"> ></span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$run_dir</span><span class="shiki-style-fccf53bf0d08ec6a">/evaluation.json"</span></span></code></pre>

For a candidate-bound packet, also pass `--candidate` and `--candidate-root`.

</li>
<li>Complete any required peer review and the lead's adjudication before using the findings.</li>
</ol>

CWO links the dispatch, the private reply and the evaluator record in the host audit; the reply text stays in the private run directory. The legacy CDP browser transport and share URL or HTML intake are retired. If an assignment requires this reviewer and the route or evidence is unavailable, record the missing prerequisite and get the operator's decision before dependent implementation. Exact commands and flags are in the [ChatGPT Pro Chrome plugin workflow](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/chatgpt-pro-browser.md).

</section>

<section id="return">

## Check the return before using its findings

For a managed manual return, use the same host audit store that prepared the dispatch. Set `packet` to the exact packet used for that dispatch and `RETURN_RUN_DIR` to a private directory outside the target checkout.

Capture the workspace from the target checkout before the approved call. The guard checks tracked files by default. Add `--include-untracked` to both guard commands when new files must also be checked.

<pre data-language="bash" tabindex="0" role="region" aria-label="Code example" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/workspace_mutation_guard.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --snapshot</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/before.json"</span></span></code></pre>

Use the CLI and sharing boundary approved for the assignment. For advisory Antigravity reviews, give `--add-dir` the absolute path to the approved packet directory containing the screened prompt. Use `agy --print` or its short form `agy -p` with a short inline instruction such as `Read contractor-dispatch-prompt.md and output only the contractor return template.`

For protected Gemini capture, the embedding host sends the exact `manual_prompt` string from the JSON dispatch export as the Antigravity input and records the JSON output and original two-step transcript. [Use the capture in a protected comparison](./zero-trust-consensus.html#domains).

Save the reviewer’s original reply as `contractor-return.md` in `RETURN_RUN_DIR` and record the assignment identity and confirmed model. Compare the workspace from the target checkout after the call.

<pre data-language="bash" tabindex="0" role="region" aria-label="Code example" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/workspace_mutation_guard.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --compare</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/before.json"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/mutation-report.json"</span></span></code></pre>

The reviewer uses the required contractor return template. Normalize the reply before evaluating it. Normalization records the exact reply bytes against the recorded dispatch. Evaluation uses the original packet and the same unedited reply to check the answer format, evidence and sharing boundary.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/normalize_contractor_return.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --contractor-packet</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$packet</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --file</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/contractor-return.md"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workspace-mutation-report</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/mutation-report.json"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/contractor-return-bundle.json"</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/evaluate_return.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --contractor-packet</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$packet</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --file</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/contractor-return.md"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workspace-mutation-report</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$RETURN_RUN_DIR</span><span class="shiki-style-fccf53bf0d08ec6a">/mutation-report.json"</span></span></code></pre>

A useful report of a failed check can be accepted as evidence. The evaluator reports delivery readiness as `unknown` without an issued observation tied to the independent requirement baseline and exact candidate. Use `--report-json` with the evaluation command to inspect both decisions. Use `--json` for the hash-bound evaluator payload used in file-based peer review and synthesis.

**Return screening.** The evaluator checks the structure of the answer alongside its existing risk checks. It flags instructions aimed at the lead or its tools, directives to change the assignment or skip review or validation, and unsupported completion claims. Record the source or check behind each material claim and identify any checks that were unavailable. Preserve a held return for [architect adjudication](./malpractice-sabotage.html#quarantine) and keep its findings out of implementation until the hold is resolved. Refresh earlier evaluations before reusing them in synthesis. {#return-screening}

<div class="callout">
<strong>Expected return language:</strong>
new packets bind an English return contract into the packet hash.
Evaluation checks Unicode controls, mixed-script words,
normalization-only sabotage patterns, unexpected scripts, and
low English likelihood. Uncertain prose is routed to review;
high-confidence or combined evasion signals can quarantine the
return. Legacy packets keep the policy default.
</div>
<div class="callout">
<strong>Quarantine rule:</strong>
A return that reaches the production sabotage quarantine
threshold is isolated. Evidence-quality problems have separate
malpractice review and rejection thresholds. Keep affected
findings out of implementation until the architect adjudicates
them. Use the canonical
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/incident-response-playbook.md">incident-response playbook</a>
for suspected sabotage, malpractice, or quarantine handling.
The <a href="./malpractice-sabotage.html">Guardrails deep dive</a>
explains why those returns stay isolated until adjudication.
</div>
<div class="callout">
<strong>Peer-review rule:</strong>
Managed manual dispatch requires peer review. For other routes,
follow the recorded requirement, including provider-conflict flags.
Complete any required peer review and obtain architect adjudication
before the findings can influence the implementation plan. Unexpected tracked-file
mutation blocks direct implementation use. Provider-policy
limitations and opaque intervention risks stay in the evidence
gate until the architect adjudicates them.
</div>

The provider registry classifies host Codex as `host-internal`. The classification describes access. Evaluate its output before using it.

<div class="callout">
<strong>Research evidence rule:</strong>
Research-style returns may add optional
<code>Research evidence</code>, <code>Research contradictions</code>,
and <code>Research reflection</code> sections. The evaluator scores
source locators, citation spans or excerpts, reliability,
relevance, access limits, contradictions, and replan notes before
those claims can influence synthesis or implementation.
</div>
<div class="callout">
<strong>Critique rule:</strong>
Claude and Gemini architect-design critiques can be accepted,
modified, investigated, rejected, deferred, or quarantined by the
architect after evaluation. They never create implementation work
directly.
</div>
<div class="callout">
<strong>Publication handoff:</strong>
If contractor findings change public docs, install guidance, or
GitHub Pages structure, the follow-up work still needs docs,
design, and editorial review before publish sanitization.
</div>

Before closing a meaningful contractor, evaluation, or adjudication Bead, add a closure-memory comment with who was involved, what changed, why it closed, how it was validated, when it closed, where it ran, decisions, evidence, residual risk, and follow-up. Keep the close reason terse so future agents can recover the decision trail from Beads without rereading the whole transcript.

</section>

<section id="demo-lessons">

## What the historical contractor demo showed

The [hello-world contractor demo](./contractor-demo.html) is the concrete reference for manual outside dispatch. It used separate patch branches for Antigravity documentation work and Claude Code GitHub Pages work, then treated both returns as evidence for Codex review rather than direct authority.

Preparing the packet with `dispatch_work.py` rendered a prompt for a separate operator-run CLI call. The demo used Antigravity for the documentation assignment and showed why returned work needs editing and validation before publication. Keep packet and return artifacts private by default; check public files for local paths, broken links, incorrect attribution and claims of tests that did not run.

</section>
</article></div></div>
