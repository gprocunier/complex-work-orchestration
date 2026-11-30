---
title: "Prepare for the practice example | CWO"
description: "Prepare for an optional practice example with disposable sample files, then continue the exercise in a fresh agent session."
---

<div class="page-shell reference-slice page--tutorial"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./get-started.html">Start Here</a></nav>

# Prepare for the practice example {#page-title}

This optional walkthrough uses sample files in a disposable folder, not your own project. Use CWO to fix a deliberately broken Python program that checks service configuration. Then start a fresh agent session and extend the program using saved task records instead of the earlier conversation. {.lede}

<nav class="tutorial-progress" aria-label="Practice walkthrough stages"><ol><li><a href="./get-started.html" aria-current="step">1. Prepare</a></li><li><a href="./install.html">2. Install</a></li><li><a href="./first-project.html">3. Practice example</a></li><li><a href="./continue-project.html">4. Continue the example</a></li></ol></nav></header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#before-you-start">Check your starting point</a><a href="#prepare">If a prerequisite is missing</a><a href="#choose">Your next three stages</a></nav></details><article class="doc-content" aria-labelledby="page-title">

Tested on Linux with Python 3.12 and 3.14. Other operating systems and interpreter versions are untested.

<section id="before-you-start"><span id="starting-path"></span><span id="core-terms"></span>

## Check your starting point

This walkthrough uses a terminal, Python 3, Git, a signed-in Codex command-line client and Beads, the task database CWO uses. Codex edits the project; CWO adds instructions for checking the work and saving a record that a later session can use. The steps below have been checked on Linux.

Already have those tools? Run this check, then [go straight to installation](./install.html).

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Check the four prerequisites" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> --version</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-ab138001542cb31f"> --version</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">codex</span><span class="shiki-style-ab138001542cb31f"> --version</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> version</span></span></code></pre>

All four commands should print versions. That confirms installation, not account access or a working task database. Start an ordinary authenticated Codex session before installing CWO. In step 3, `bd ready --json` checks task storage in the practice project. Resolve any missing command before continuing.

</section>
<section id="prepare">

## If a prerequisite is missing

<ol class="action-list"><li><strong>Start with your Linux terminal.</strong> Use your distribution’s package instructions for Python 3 and Git, then reopen the terminal and repeat their version checks.</li><li><strong>Set up Codex next.</strong> Follow the <a href="https://learn.chatgpt.com/docs/codex/cli">official Codex CLI installation and sign-in instructions</a>. You perform account sign-in yourself; never put credentials in a project prompt. Return when <code>codex --version</code> works and you can start an authenticated session.</li><li><strong>Add task storage.</strong> Follow the <a href="https://github.com/gastownhall/beads">maintained Beads installation instructions</a>, including the backend setup required by your version. Return when <code>bd version</code> works. You will initialize the separate practice project in step 3.</li></ol>

Codex uses your model account and quota; CWO does not include model access. Your Beads version may also need a local database service. You do not need an outside-review account or a local model server for this exercise.

<details><summary>Already have Codex and want help checking the rest?</summary>

Prompt inside Codex {.input-label}

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" tabindex="0" role="region" aria-label="Agent prompt" data-language="text" data-theme="github-dark-default"><code><span class="line"><span>Check whether Python 3, Git, Codex CLI, and Beads are available. Explain missing prerequisites using their official instructions. Do not install packages, change global settings, authenticate for me, or bypass permissions.</span></span></code></pre>

</details></section>
<section id="choose">

## Your next three stages

This walkthrough supplies a small plan so you can learn the workflow. When you bring your own project, [Prompt Coach helps you shape and size its plan](./prompt-coach.html); the [second-opinion example](./model-synthesis.html#planning-example) shows when another model can help challenge it.

<ol class="action-list"><li><a href="./install.html">Install CWO</a> and verify the skill. The architect profile is optional.</li><li><a href="./first-project.html">Try the practice example</a>: fix the supplied configuration checker and inspect its tests and saved work record.</li><li><a href="./continue-project.html">Continue the practice example</a> in a fresh session to add a command you can run from the terminal.</li></ol>

You finish this practice example with a working configuration checker, passing tests and a handoff file explaining what was verified and what the next session should do.

</section><section id="moved-steps" class="migration-note">

## Arrived through an older link?

<span id="profile"></span>**Installation:** [open the moved steps](./install.html#install). {#install}

<span id="beads"></span>**Create the practice project:** [open the moved steps](./first-project.html#sandbox). {#sandbox}

**Start the project agent:** [open the moved steps](./first-project.html#fresh-session). {#fresh-session}

<span id="execute"></span><span id="coach"></span>**Practice example: fix the validator:** [open the moved steps](./first-project.html#first-task). {#first-task}

**Continue the practice example:** [open the moved steps](./continue-project.html#continue). {#continue}

**Stop, reset or remove CWO:** [open the moved steps](./tutorial-recovery.html#recover). {#recover}

</section><section id="validation">

## Compatibility and execution record

The original checker exercise ran in two fresh agent sessions on a configured Linux host. A later offline rehearsal verified the current local setup, tests, prerequisite acceptance and open CLI delivery using the authored solution and a fresh project. The model-session evidence comes from the original run. [See versions, recorded outputs and limits](https://github.com/gprocunier/complex-work-orchestration/blob/main/examples/first-project/VALIDATION.md). This walkthrough has not been validated on other platforms; follow the official Codex setup for your platform first.

</section><nav class="next-action" aria-label="Next task"><a class="button" href="./install.html">Next: install CWO</a></nav></article></div></div>
