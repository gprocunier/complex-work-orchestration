---
title: "Stop or reset the practice project | CWO"
description: "Inspect changes, reset only the disposable example or remove the installed profile and skill safely."
---

<div class="page-shell reference-slice page--tutorial"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./get-started.html">Start Here</a></nav>

# Stop or reset the practice project {#page-title}

Stopping the agent, restoring files and removing CWO are different actions. Choose the one you need; none automatically resets the others. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#recover">Stop and inspect</a><a href="#restore-files">Restore the practice files</a><a href="#new-attempt">Try the exercise again without erasing its history</a><a href="#remove">Return to ordinary Codex or remove CWO</a><a href="#model-startup">If the launcher or model is unavailable</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="recover">

## Stop and inspect

Ask the agent to stop and save a handoff. Ending the conversation does not undo edits. This tutorial does not request a delegated worker. If you did launch one separately, verify that it has stopped and released its resources before reusing its workspace. Inspect your files and handoff before starting again.

</section><section id="restore-files">

## Restore the practice files

**Undo only this example:** first confirm the directory and inspect the diff. The restore below discards staged and unstaged tutorial checker/test edits; it is intentionally limited to those files. Keep the handoff and task records if you want the evidence.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-first-project"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">pwd</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> status</span><span class="shiki-style-ab138001542cb31f"> --short</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> diff</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-tutorial-start</span><span class="shiki-style-ab138001542cb31f"> --</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> test_checker.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> restore</span><span class="shiki-style-ab138001542cb31f"> --source=cwo-tutorial-start</span><span class="shiki-style-ab138001542cb31f"> --staged</span><span class="shiki-style-ab138001542cb31f"> --worktree</span><span class="shiki-style-ab138001542cb31f"> --</span><span class="shiki-style-fccf53bf0d08ec6a"> checker.py</span><span class="shiki-style-fccf53bf0d08ec6a"> test_checker.py</span></span></code></pre>

Added files may be untracked, staged or committed. Restoring the starter removes the fix, so the earlier completed task and handoff no longer describe the current code. Record that difference before continuing. Inspect `git status --short` and remove only a specifically identified disposable file if you want to reset it. Do not run a broad clean or delete an arbitrary project folder.

</section><section id="new-attempt">

## Try the exercise again without erasing its history

Restoring files does not reset task history. Record that the code has returned to the starter version; earlier acceptance still describes the earlier repair. Create new tasks and checks for a new attempt. Do not reopen a stopped worker session or erase its evidence.

[Use the complete practice-example instructions](./first-project.html#first-task) for the restored practice files.

</section><section id="remove">

## Return to ordinary Codex or remove CWO

**Return to the default profile:** start a fresh ordinary `codex -C "$HOME/cwo-first-project"` session. The CWO skill stays available until disabled or removed. To remove the architect profile, run the manager from the installed skill directory. To remove the active skill, run the installer from the source checkout.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/.codex/skills/complex-work-orchestration"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/manage_instruction_profile.py</span><span class="shiki-style-fccf53bf0d08ec6a"> remove</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> architect</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-source"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">./scripts/install.sh</span><span class="shiki-style-ab138001542cb31f"> --uninstall</span><span class="shiki-style-ab138001542cb31f"> --yes</span></span></code></pre>

**Expected:** unmodified managed profile/launcher files are removed and the skill is moved out of the active skills directory into a backup. Modified managed files are refused for inspection. This does not delete project files, Beads history, Codex credentials, or all backups. For a custom install, use the same home/destination options you installed with. [Troubleshoot a failed step](./reference.html#troubleshooting).

</section><section id="model-startup">

## Recover an architect profile launch

### The launcher is missing from PATH

Use the full path reported by the profile manager to launch with CWO’s Sol settings. To use your own Codex settings with the architect prompt, run this from your project:

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Explicit named-profile startup" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">codex</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-architect</span><span class="shiki-style-ab138001542cb31f"> -C</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$PWD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span></code></pre>

### The launcher’s Sol model is rejected

<ol><li>Open an ordinary <code>codex</code> session using the account you checked during preparation. Enter <code>/model</code> to choose a model available to that account, then <code>/status</code> to read the selected model identifier. See the <a href="https://learn.chatgpt.com/docs/models">official model-selection instructions</a>. If the ordinary client cannot start or sign in either, resolve that prerequisite first.</li><li>Exit the ordinary session. In the next command, replace <code>YOUR_AVAILABLE_MAIN_MODEL</code> with that identifier.</li></ol>

Terminal (replace the model placeholder before running) {.input-label}

<pre tabindex="0" role="region" aria-label="Named profile with an explicit main-model override" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">codex</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> cwo-architect</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --model</span><span class="shiki-style-fccf53bf0d08ec6a"> YOUR_AVAILABLE_MAIN_MODEL</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  -C</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$PWD</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span></code></pre>

**Ready when:** the fresh session starts in your project with the architect profile and chosen main-thread model. Record the exact working launch command, selected model and any observed deviation in `HANDOFF.md`. Reuse that command in the next architect session.

This changes the main thread only. Do not substitute a delegated worker model or disable supervision. Rerun profile verification from the installed skill directory if managed files appear modified.

</section><nav class="next-action" aria-label="Next task"><a class="button" href="./get-started.html">Return to the walkthrough</a></nav></article></div></div>
