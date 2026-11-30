---
title: "Continue the practice example in a fresh session | CWO"
description: "Continue the disposable practice example: add a terminal command in a fresh agent session using saved requirements, tests and task records."
---

<div class="page-shell reference-slice page--tutorial"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./get-started.html">Start Here</a></nav>

# Continue the practice example in a fresh session {#page-title}

Keep using the disposable sample project from the practice example. The first session fixed configuration validation. After you accept the validation fix, start a new conversation and ask CWO to add `python3 checker.py service.json`. The new agent must read the saved requirements, tests and task records before editing; it cannot rely on the earlier chat. {.lede}

<nav class="tutorial-progress" aria-label="Practice walkthrough stages"><ol><li><a href="./get-started.html">1. Prepare</a></li><li><a href="./install.html">2. Install</a></li><li><a href="./first-project.html">3. Practice example</a></li><li><a href="./continue-project.html" aria-current="step">4. Continue the example</a></li></ol></nav></header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#continue">Start a new conversation, then extend the program</a><a href="#finish-check">Check the saved delivery record</a><a href="#finished">Inspect the result</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="continue">

## Start a new conversation, then extend the program

Review the validator requirements, tests, diff and handoff, then exit the first session. The validator task should be open with a `pending-acceptance` delivery record. Only you decide whether to accept it.

If you accept the fix, run `bd close VALIDATOR_TASK_ID --reason "Accepted after reviewing the validator diff and passing tests"` in the practice directory. Use the actual validator ID from `HANDOFF.md`. Run `bd ready --json` and verify the CLI task appears. If the validator remains open, stop before CLI work.

Start a **fresh** ordinary Codex session in the same practice directory. Use the same working launch command as the first session, including any options you saved in `HANDOFF.md`.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">codex</span><span class="shiki-style-ab138001542cb31f"> -C</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span></code></pre>

Prompt inside Codex {.input-label}

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" tabindex="0" role="region" aria-label="Agent prompt" data-language="text" data-theme="github-dark-default"><code><span class="line"><span>Use $complex-work-orchestration. Reconstruct this project’s state from README.md, HANDOFF.md, current files, and local Beads records. Identify the saved validation requirements and dependent CLI task. Verify the validator tests and the operator’s acceptance decision before editing. If the validator task is still open or acceptance is missing, report the blocked prerequisite and stop.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>I authorize in-thread maintenance to add the CLI described in README.md. Preserve the validation contract. Add subprocess tests for valid input (exit 0), invalid configuration (exit 1), and file, JSON, and usage errors (exit 2).</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Run validation without weakening existing tests and inspect the final diff. Record the delivered CLI work as pending-acceptance and leave its task open; preserve the validator evidence and dependency. Update HANDOFF.md with the delivered result, actual checks, both task IDs and pending operator acceptance. Identify any missing or uncertain state.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Use only the existing local Beads backend. No delegation, service-host contact, tool-initiated external network requests, commits, pushes, publication, or global configuration changes.</span></span></code></pre>

Expected: the new session finds the requirement that ports must be whole numbers, not boolean values, and reruns the validator tests before adding the CLI. Check the files and task records rather than accepting a claim that it remembers the earlier conversation:

Open a second terminal in the practice directory, or exit the finished client before these checks. Replace the two task placeholders with IDs from your handoff.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> unittest</span><span class="shiki-style-ab138001542cb31f"> -v</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> service.json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> invalid.json</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">echo</span><span class="shiki-style-ab138001542cb31f"> $?</span></span></code></pre>

Expected: the valid file prints `valid`; invalid input prints an error and the last command prints `1`. The agent’s subprocess tests must also cover exit `2` for a missing file. Inspect both task IDs from the handoff with `bd show TASK_ID`; the CLI must name the validator as its prerequisite and retain the operator’s acceptance decision. If a task is missing, search with `bd list --all`. Recover missing information from files and tests, and mark anything you cannot verify.

</section><section id="finish-check">

## Check the saved delivery record

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Inspect code and both task records" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> diff</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-tutorial-start</span><span class="shiki-style-ab138001542cb31f"> --</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> test_checker.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">cat</span><span class="shiki-style-fccf53bf0d08ec6a"> HANDOFF.md</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> VALIDATOR_TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> show</span><span class="shiki-style-fccf53bf0d08ec6a"> CLI_TASK_ID</span><span class="shiki-style-ab138001542cb31f"> --json</span></span></code></pre>

After CLI implementation, finish this exercise when the tests pass, the validator’s acceptance decision is recorded, and the CLI remains open as `pending-acceptance` with its validator dependency intact. Check that the diff preserves validation behavior and that the handoff describes the actual result. Ask the agent to correct missing evidence or a stale handoff. Passing tests do not authorize successful closure through the narrative helper; you decide whether to accept and close the CLI task.

</section><section id="finished">

## Inspect the result

You now have a command that reads a configuration file, reports whether it is valid and returns an exit status other tools can use. You also have tests and a project record explaining the requirements, delivered work and pending acceptance. The second session used those files and task records, not the earlier conversation. Keep them together when handing the project to another person or agent.

[Learn how to inspect a larger project handoff](./beads-memory.html), or [reset the practice files or remove CWO](./tutorial-recovery.html#recover).

</section></article></div></div>
