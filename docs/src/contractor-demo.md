---
title: "Historical example: two outside contractors | CWO"
description: "Case study showing a project lead using Beads, contractor packets, agy, and Claude Code to build and publish a small hello-world project."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Case study {.eyebrow}

# Historical example: two outside contractors {#page-title}

This case records an earlier project that built a small static website using two outside agent tools. Its model names, commands, runs and screenshots do not prove that those tools are available or approved now. For current first use, see the [worked examples](./use-cases.html). {.callout}

The hello-world demo used two limited assignments: documentation through `agy`, and GitHub Pages through `claude -p`. Beads held the task graph. The lead reviewed and integrated the returned work before publication. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#project">What the demo built</a>
<a href="#invocation">The request that started the demo</a>
<a href="#executor-access">Access needed before calling the outside tools</a>
<a href="#flow">Who did which work</a>
<a href="#dispatch">Preparing a prompt was separate from calling a model</a>
<a href="#returns">How returned work was checked</a>
<a href="#validation">What was checked before publication</a>
<a href="./external-contracting.html">Contractor Controls</a>
<a href="./workflows.html#optional-lanes">Guided Workflow</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="project">

## What the demo built

The demo repository is a small static site, intentionally simple enough that the contractor workflow is the subject. The lead created the baseline project, posted Beads-backed assignments, dispatched two outside tools through manual prompts, reviewed both returns, repaired public-doc issues, integrated accepted work, and published GitHub Pages.

<div class="reference-table compact" role="table" aria-label="Demo project links">
<div role="row">
<span role="cell">Repository</span>
<a role="cell" href="https://github.com/gprocunier/hello-world-contractor-demo">gprocunier/hello-world-contractor-demo</a>
</div>
<div role="row">
<span role="cell">Published site</span>
<a role="cell" href="https://gprocunier.github.io/hello-world-contractor-demo/">hello-world-contractor-demo Pages</a>
</div>
</div>
<div class="callout">
<strong>Public boundary:</strong>
The case study names the public project and tools, but avoids
local account names, private paths, raw packet files, and
machine-specific shell history.
</div>
</section>

<section id="invocation">

## The request that started the demo

The prompt below illustrates how the demo was set up. It is retained with its historical role names and commands, not as a current dispatch recipe. For a new assignment, follow the [current outside-review guide](./external-contracting.html).

<pre data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span>/plan Use $complex-work-orchestration prompt coach for a hello-world contractor demo:</span></span>
<span class="line"><span>Beads graph, Codex PM + review, agy -p docs branch, claude -p Pages branch.</span></span>
<span class="line"><span>Ask before external sharing; choose subagent parallelism; set validation + publish gates.</span></span></code></pre>

The historical procedure called for a saved task graph, one outside-review task and separate branch or worktree per tool, followed by review before integration. The retained commands illustrate that procedure; they do not establish that the same tools or permissions are available now.

</section>

<section id="executor-access">

## Access needed before calling the outside tools

The Codex runtime account must be able to invoke the approved contractor CLIs, such as `agy -p` and `claude -p`, or it must have operator-approved privilege escalation to an operating-system account that can run those commands. That escalation is prearranged environment setup; Codex should not discover, mint, or own credential escalation while launching the contract. Without that access, Codex can still prepare a packet and rendered prompt, but the actual dispatch becomes a separate operator action.

<div class="callout">
<strong>Access boundary:</strong>
Privilege escalation is environment setup, not contractor
authority. A contractor packet does not grant shell access,
credentials, repository ownership, or permission to bypass the
approved share boundary. External CLIs receive only the rendered
prompt and sanctioned packet artifacts, not Beads authority, repo
policy control, or merge permission.
</div>

Keep access details private: do not publish account names, private paths, privilege rules, hostnames or account-specific command transcripts.

</section>

<section id="flow">

## Who did which work

Each outside tool received one limited assignment and its own branch. The lead kept responsibility for architecture, task coordination, integration, validation and publication. Using two tools was not, by itself, evidence of quality.

~~~{=html}
<!-- diagram:contractor-demo -->
            <figure id="contractor-demo" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/contractor-demo-narrow.svg" width="360" height="1640">
                <img src="./diagrams/contractor-demo.svg" width="1020" height="1400" alt="Historical contractor ownership flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Historical ownership map (not evidence of concurrent execution or a current launch recipe). The lead coordinated documentation and Pages assignments on separate branches, reviewed and corrected the returns, validated the combined candidate, then retained the historical publication decision. Preparing a brief was not an actual CLI call. This record authorizes no new dispatch or publication.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>In this historical demo, the lead retained architecture and task coordination and prepared separate limited briefs and patch branches. Preparation alone was not a contractor invocation.</li><li>The documentation assignment used the historical agy CLI route; the Pages assignment used the historical claude CLI route. Separate ownership branches do not establish concurrent execution.</li><li>The lead reviewed the returned work, corrected attribution and path issues, assembled a combined candidate and validated it before merging.</li><li>After acceptance, the lead merged the changes and retained the historical publication decision. These historical actions are not current permission for another dispatch, merge or publication.</li></ul></details>
            <!-- /diagram:contractor-demo -->
~~~

<div class="tile-grid">
<article>

### Project lead

Created the work graph, packet artifacts, dispatch prompts, review comments, merge decisions, and final evidence.

</article>
<article>

### Documentation assignment

Used the Antigravity CLI (`agy`) as an outside contractor on a documentation patch branch and returned a bounded docs update.

</article>
<article>

### Pages assignment

Worked on a Pages patch branch through a `claude -p` prompt and returned a bounded site update.

</article>
<article>

### Review before integration

The lead reviewed contractor output, fixed attribution and path issues, ran validation, and only then merged.

</article>
</div>
</section>

<section id="dispatch">

## Preparing a prompt was separate from calling a model

The historical procedure separated packet preparation from the model call. The example below uses the [current packet procedure](./external-contracting.html#packet) to prepare a new Claude Code assignment like the demo’s Pages assignment. From the target checkout, set `CWO_SCRIPTS` to the absolute path of the CWO installation’s `scripts` directory. Set `BEAD_ID` to the new contractor Bead with its job-description label, `OUTBOUND_APPROVAL` to the protected host reference for that assignment and `DISCLOSURE_REASON` to the operator’s reason for approving the patch-branch boundary. After the build, follow the linked sizing steps for the complete rendered prompt and set `WORKLOAD_FILE` to the file with the original `route_input` and its selected `node_id`. Inspect the screened prompt before giving it to the approved Claude Code CLI.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/build_contractor_packet.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$BEAD_ID</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> claude_code_manual</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --share-boundary</span><span class="shiki-style-fccf53bf0d08ec6a"> patch-branch</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --allow-disclosure-escalation</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --waiver-reason</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$DISCLOSURE_REASON</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --opt-in-record</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$OUTBOUND_APPROVAL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --format</span><span class="shiki-style-fccf53bf0d08ec6a"> json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> contractor-packet.json</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_SCRIPTS</span><span class="shiki-style-fccf53bf0d08ec6a">/dispatch_work.py"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --packet</span><span class="shiki-style-fccf53bf0d08ec6a"> contractor-packet.json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --mode</span><span class="shiki-style-fccf53bf0d08ec6a"> manual</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workload</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$WORKLOAD_FILE</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">  ></span><span class="shiki-style-fccf53bf0d08ec6a"> contractor-dispatch-prompt.md</span></span></code></pre>

The demo guide prescribed a separate worktree or branch per contractor and repository commands running as the repo owner. Its CLI instructions named the intended directory, branch, allowed paths and command limits. The historical checklist called for `workspace_mutation_guard.py` to snapshot the workspace before the call and compare it afterward. For new assignments, use the [current workspace guard procedure](./external-contracting.html#return).

<div class="callout">
<strong>Ignored artifacts:</strong>
Packet JSON, rendered prompts, and contractor returns are useful
evidence, but they should normally stay out of the public commit
unless intentionally sanitized and published.
</div>
</section>

<section id="returns">

## How returned work was checked

The demo guide called for saving the reply as `contractor-return.md`, then normalizing it with `normalize_contractor_return.py` and checking it with `evaluate_return.py`.

Treat contractor output as evidence. For a new managed assignment, use the [current return procedure](./external-contracting.html#return) with the exact original packet and unedited reply. Send parser and heuristic findings to the architect for review before using the work.

The demo exposed two practical quality gates. Return headings should use the canonical labels expected by the evaluator, and unexpected tracked-file mutation should block direct use until architect review. Public docs also need a human editor pass for incorrect attribution, absolute paths, `file://` links, fabricated validation claims, and unclear ownership.

The final handoff also needs a closure-memory comment before meaningful Beads close. That short comment should preserve the disposition, rationale, evidence, residual risk, and follow-up so a later agent can understand what was accepted or rejected.

</section>

<section id="validation">

## What was checked before publication

The historical acceptance checklist required local validation, public-copy checks, publish sanitization, CI status, Pages deployment, live HTTP checks and saved task evidence. The list below describes those required checks; it is not a new execution result or proof that each item ran against the current source.

<ol class="check-list">
<li>Local validators before merging contractor branches.</li>
<li>A tracked-file scan for private paths, local URLs, tokens and private-key markers.</li>
<li>Saved decisions on accepted and rejected findings.</li>
<li>Closure of publication only after CI, deployment and live content checks.</li>
<li>An explicit local-only status when Beads had no Dolt remote.</li>
</ol>
<div class="callout">
<strong>Operator takeaway:</strong>
Outside tools can produce useful patches, but the saved project record, acceptance decision and public release remain the coordinating agent’s and lead’s responsibilities. Use the
<a href="./external-contracting.html">external contracting guide</a>
for the exact packet, label, and return-review controls.
</div>
</section>
</article></div></div>
