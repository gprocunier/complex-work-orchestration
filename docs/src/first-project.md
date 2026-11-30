---
title: "Practice example: fix a small Python program | CWO"
description: "Try a simple, optional practice example using disposable sample files: fix a small Python program, check its tests and save a handoff."
---

<div class="page-shell reference-slice page--tutorial"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./get-started.html">Start Here</a></nav>

Sample files · Disposable folder {.eyebrow}

# Practice example: fix a small Python program {#page-title}

This is a simple, optional practice exercise using supplied sample files, not work on your own project. You will practise asking for a small fix, inspecting the changes and tests, and saving a handoff. {.lede}

The supplied `checker.py` is a deliberately broken Python program that checks a service configuration: a server name and port number. First, ask CWO to fix its validation and save the results. On the next page, a fresh agent session will use that record to add a command-line interface (CLI), a command you can run from your terminal.

Already installed CWO and ready for your own task? [Use CWO on your own project](./workflows.html#operator) instead.

<nav class="tutorial-progress" aria-label="Practice walkthrough stages"><ol><li><a href="./get-started.html">1. Prepare</a></li><li><a href="./install.html">2. Install</a></li><li><a href="./first-project.html" aria-current="step">3. Practice example</a></li><li><a href="./continue-project.html">4. Continue the example</a></li></ol></nav></header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#sandbox">Create a separate disposable project</a><a href="#fresh-session">Start the project agent in the right folder</a><a href="#first-task">Fix validation and record the checked result</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="sandbox"><span id="beads"></span>

## Create a separate disposable project

A configuration such as `{"host": "localhost", "port": 8080}` should pass. An empty server name or an invalid port should produce useful errors. The program only checks the file; it must never connect to the server. Copy the starter from `~/cwo-source` into a new, disposable project below. The copy command refuses an existing destination.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-source"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/create_first_project.py</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> init</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> unittest</span><span class="shiki-style-ab138001542cb31f"> -v</span></span></code></pre>

Expected: the tests fail. The starter deliberately accepts invalid values, such as `true` as a port number, and mishandles input that is not a JSON object. The tests describe the required behavior; do not change them to make the failure disappear. If tests cannot import `checker`, check that `pwd` names `cwo-first-project`, not the source checkout.

Save the untouched starter in Git before the agent edits anything. The tag marks this version so you can compare changes or restore the practice files later:

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> add</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> test_checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> service.json</span><span class="shiki-style-fccf53bf0d08ec6a"> invalid.json</span><span class="shiki-style-fccf53bf0d08ec6a"> README.md</span><span class="shiki-style-fccf53bf0d08ec6a"> .gitignore</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-ab138001542cb31f"> -c</span><span class="shiki-style-fccf53bf0d08ec6a"> user.name="Tutorial"</span><span class="shiki-style-ab138001542cb31f"> -c</span><span class="shiki-style-fccf53bf0d08ec6a"> user.email="tutorial@example.invalid"</span><span class="shiki-style-fccf53bf0d08ec6a"> commit</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> "Save disposable starter"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> tag</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-tutorial-start</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> init</span><span class="shiki-style-ab138001542cb31f"> --prefix</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-demo</span><span class="shiki-style-ab138001542cb31f"> --skip-agents</span><span class="shiki-style-ab138001542cb31f"> --skip-hooks</span></span></code></pre>

Git records the starter files and a local restore tag. Beads creates local task storage and skips editor integrations and Git hooks. Run `bd ready --json` from this folder before continuing. An empty list is expected in a fresh database. If initialization fails, follow the database setup instructions for your Beads version.

</section><section id="fresh-session">

## Start the project agent in the right folder

Start an ordinary Codex session with the CWO skill installed. This exercise uses in-thread edits in the disposable project.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">codex</span><span class="shiki-style-ab138001542cb31f"> -C</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span></code></pre>

</section><section id="first-task"><span id="execute"></span><span id="coach"></span>

## Fix validation and record the checked result

**Before starting:** use only the generated synthetic files. Prompts and selected project context go to your configured provider and consume its applicable quota. The checker must not contact the configured host. {.callout}

### What you will accomplish

Fix `errors(config)`, the function that returns validation messages. Valid input must be a JSON object with a nonempty server name and an integer port from 1 to 65,535: a whole number, not text or a decimal value. Boolean values (`true` and `false`) mean yes or no; they are not port numbers. Keep the existing list-of-messages interface. Leave the command-line interface for the next session.

Stop after fixing validation. Save which requirements were checked, which tests passed and what remains in Beads and `HANDOFF.md`, a short project handoff file. The next session must recover that information from the saved records, not the earlier conversation.

The narrative closure helper refuses successful completion. Record delivered work as `pending-acceptance` and leave both tasks open. The CLI remains blocked until you resolve the validator prerequisite. This exercise does not use the separate verified closure library. Run the narrative helper from this practice folder using its absolute script path, such as `python3 "$HOME/cwo-source/scripts/close_bead_with_summary.py"` followed by the delivery arguments. It uses the practice project’s local Beads database for both phases.

Prompt inside Codex (copy the complete block) {.input-label}

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" tabindex="0" role="region" aria-label="Agent prompt" data-language="text" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration in this disposable project. I authorize in-thread maintenance of checker.py.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Read README.md and the tests. Create a validator task and a CLI task blocked by it; record both IDs. Fix only errors(config), preserving its list-of-messages interface. Reject boolean ports. Leave the CLI unimplemented and its task open.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Run the tests without weakening them and inspect the diff. Record the delivered validator work as pending-acceptance; leave both tasks open. Write HANDOFF.md with checked behavior, evidence, task IDs, and the blocked next step.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Use only the existing local Beads backend. No delegation, service-host contact, tool-initiated external network requests, commits, pushes, publication, or global configuration changes. Stop after this phase.</span></span></code></pre>

Look for a changed `checker.py`, passing validator tests, two task IDs and `HANDOFF.md`. One task covers the validation fix; the other covers adding the terminal command and must wait for the fix to pass its checks. Check that boolean ports are rejected and that the second task has not started. You decide whether the result meets the requirements.

Open a second terminal in the practice directory to inspect the result. With one terminal, let the agent finish and exit the client first.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Inspect the repaired utility and handoff" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> unittest</span><span class="shiki-style-ab138001542cb31f"> -v</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> status</span><span class="shiki-style-ab138001542cb31f"> --short</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> diff</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-tutorial-start</span><span class="shiki-style-ab138001542cb31f"> --</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> test_checker.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">cat</span><span class="shiki-style-fccf53bf0d08ec6a"> HANDOFF.md</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> list</span><span class="shiki-style-ab138001542cb31f"> --all</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> VALIDATOR_TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> CLI_TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

Replace `VALIDATOR_TASK_ID` and `CLI_TASK_ID` with the actual IDs in `HANDOFF.md`. Inspect both records: the validator remains open as `pending-acceptance` and the still-open CLI depends on it.

**Continue to the next page when:** tests pass without weakened assertions, the validator is recorded as `pending-acceptance`, and the command-line task is still open and blocked by the validator. The handoff must record the validation requirements, the checks that passed and the next task. If something is missing, ask the agent to correct it before leaving.

</section><nav class="next-action" aria-label="Next task"><a class="button" href="./continue-project.html">Next: continue the practice example</a></nav></article></div></div>
