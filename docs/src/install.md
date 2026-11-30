---
title: "Install and verify CWO | CWO"
description: "Install the skill and optionally add the architect profile while keeping source, installation and project directories separate."
---

<div class="page-shell reference-slice page--tutorial"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./get-started.html">Start Here</a></nav>

# Install and verify CWO {#page-title}

Install and verify the CWO skill. You can also opt in to the architect profile, which loads CWO’s replacement base instructions in a fresh session. {.lede}

<nav class="tutorial-progress" aria-label="Practice walkthrough stages"><ol><li><a href="./get-started.html">1. Prepare</a></li><li><a href="./install.html" aria-current="step">2. Install</a></li><li><a href="./first-project.html">3. Practice example</a></li><li><a href="./continue-project.html">4. Continue the example</a></li></ol></nav></header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#agent-install">Have your agent install CWO</a><a href="#install">Keep source, installed files and project separate</a></nav></details><article class="doc-content" aria-labelledby="page-title">

Tested on Linux with Python 3.12 and 3.14. Other operating systems and interpreter versions are untested.

<section id="agent-install" aria-labelledby="agent-install-title">

## If you want your agent to install this skill, give it this {#agent-install-title}

Copy this prompt into an ordinary Codex CLI session. It does not require CWO to be installed. Your agent checks the machine, sets up missing prerequisites within your permissions, installs CWO and verifies the result.

<details class="install-prompt"><summary>Show the installation prompt</summary>

<pre class="prompt shiki github-dark-default shiki-style-8930c6a81784fc59" data-language="text" tabindex="0" role="region" aria-label="Agent installation prompt" data-theme="github-dark-default"><code><span class="line"><span>Install Complex Work Orchestration (CWO) and its optional architect profile for my local Codex CLI setup.</span></span>
<span class="line"><span>CWO is not installed yet: use ordinary tools and a short setup checklist,</span></span>
<span class="line"><span>not CWO commands or a CWO work graph, to get started.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Repository: https://github.com/gprocunier/complex-work-orchestration</span></span>
<span class="line"><span>CWO setup: https://gprocunier.github.io/complex-work-orchestration/install.html</span></span>
<span class="line"><span>Codex setup: https://learn.chatgpt.com/docs/cli</span></span>
<span class="line"><span>Beads setup: https://beads.gascity.com/getting-started/installation</span></span>
<span class="line"><span></span></span>
<span class="line"><span>1. Check this machine first.</span></span>
<span class="line"><span>Identify the OS, shell, starting directory and intended Codex home. Check</span></span>
<span class="line"><span>Bash, Git, Python 3, Codex CLI and Beads (bd), including their versions.</span></span>
<span class="line"><span>Inspect CODEX_HOME and CODEX_SKILLS_DIR without displaying credentials.</span></span>
<span class="line"><span>Confirm Codex account access using its documented checks; a version string</span></span>
<span class="line"><span>alone is not proof of authentication. Let me complete any sign-in myself.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>2. Set up missing prerequisites.</span></span>
<span class="line"><span>Use the current official OS/vendor instructions for this platform. Install</span></span>
<span class="line"><span>only what is missing, within my existing permissions. Explain the exact</span></span>
<span class="line"><span>change and request approval when elevated privileges, a new package source</span></span>
<span class="line"><span>or an otherwise unpermitted change is needed. Do not bypass the sandbox,</span></span>
<span class="line"><span>weaken security settings, collect credentials or overwrite my configuration.</span></span>
<span class="line"><span>The CWO walkthrough has been checked on Linux; do not assume it proves</span></span>
<span class="line"><span>support on another platform. Report an unsupported step rather than improvise.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>3. Verify Beads task storage, not just the bd executable.</span></span>
<span class="line"><span>Follow the instructions for the installed Beads version and build. Set up a</span></span>
<span class="line"><span>local backend such as Dolt only if that version needs it; do not replace or</span></span>
<span class="line"><span>migrate an existing working backend. In a new disposable scratch project,</span></span>
<span class="line"><span>use that version's documented initialization and run bd ready --json.</span></span>
<span class="line"><span>Isolate its database and any service from my existing projects and task data.</span></span>
<span class="line"><span>An empty ready list is valid; a connection error is not. Record the test's</span></span>
<span class="line"><span>location and stop only temporary services you started. Do not configure a</span></span>
<span class="line"><span>remote, publish task records or initialize Beads in my real project yet.</span></span>
<span class="line"><span>If storage cannot be verified, report that gap rather than claim full setup.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>4. Get and inspect CWO's source.</span></span>
<span class="line"><span>Use a separate source folder, outside the installed skill and my project.</span></span>
<span class="line"><span>For example, use ~/cwo-source only if that folder does not already exist.</span></span>
<span class="line"><span>Clone the repository above and record its origin and commit. Never delete,</span></span>
<span class="line"><span>reset or overwrite an existing checkout; inspect it and use the update guide</span></span>
<span class="line"><span>or a new folder instead. Read its repository instructions, README.md,</span></span>
<span class="line"><span>docs/install.html, scripts/install.sh and scripts/manage_instruction_profile.py</span></span>
<span class="line"><span>before running the installer. Do not require an installed CWO to do this.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>5. Install the skill and its architect profile.</span></span>
<span class="line"><span>From the source checkout, inspect the installer's dry-run destination first.</span></span>
<span class="line"><span>The following commands use the default paths. If I use CODEX_HOME or</span></span>
<span class="line"><span>CODEX_SKILLS_DIR, use each helper's --help to align installation, checking,</span></span>
<span class="line"><span>profile and launcher with that same intended setup; do not unset overrides</span></span>
<span class="line"><span>or install into a second home by accident.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>./scripts/install.sh --yes --dry-run</span></span>
<span class="line"><span>./scripts/install.sh --yes</span></span>
<span class="line"><span>python3 scripts/check_installed_skill.py --check</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Change to the installed skill directory reported by the installer first.</span></span>
<span class="line"><span>python3 scripts/manage_instruction_profile.py install --profile architect</span></span>
<span class="line"><span>python3 scripts/manage_instruction_profile.py verify --profile architect</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Inspect any existing installation and preserve its local changes and backup.</span></span>
<span class="line"><span>Do not use --force to overwrite a modified profile or launcher without asking</span></span>
<span class="line"><span>which version to keep. Leave my default Codex settings unchanged. A dry run</span></span>
<span class="line"><span>has not installed anything; a missing-bd warning is not verified task storage.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>6. Verify and hand back a usable starting point.</span></span>
<span class="line"><span>Require the skill check to report current and profile verification to report</span></span>
<span class="line"><span>"ok": true. Report failures separately; do not label a partial install ready.</span></span>
<span class="line"><span>Check that the launcher can be found, or give its full path. If the model</span></span>
<span class="line"><span>configured for the Sol route is unavailable, report it and give me</span></span>
<span class="line"><span>the explicit Codex profile command, which uses my Codex settings.</span></span>
<span class="line"><span></span></span>
<span class="line"><span>Summarize the source commit, installed paths, prerequisite/backend checks,</span></span>
<span class="line"><span>backups, actual verification results and any remaining blocker. Give me the</span></span>
<span class="line"><span>command to start a fresh CWO session, explaining how to supply my project</span></span>
<span class="line"><span>directory. Do not start project work or launch additional models. Explain</span></span>
<span class="line"><span>that this existing conversation has not acquired the new instruction profile.</span></span></code></pre>

</details>

You handle account sign-in and any required approvals. The prompt does not authorize project work, extra model calls or changes to your default Codex settings. Prefer to install by hand? Follow the commands below. {.scope-note}

</section>
<section id="install"><span id="profile"></span>

## Keep source, installed files and project separate

Updating from 0.2.0-dev? Keep the old checkout and saved work packets, then follow [the README’s upgrade section](https://github.com/gprocunier/complex-work-orchestration#upgrading-from-020-dev) to the upgrade note. That note covers the current review routes, re-creating custom reviewer profiles in `policy/model-profiles.yaml` and where to find saved audit records and packets.

Updating an earlier 1.x install? Two policy changes can stop an upgrade. Since 1.46.0, a Sol role `reasoning_effort` of `max` fails validation: set it to `xhigh` or lower first. Since 1.48.0, an optional `cyber_fallback` role reads its model from `policy/model-roles.yaml`: if you enabled it, change its `model` as the [changelog](https://github.com/gprocunier/complex-work-orchestration/blob/main/CHANGELOG.md) describes. On replacement, the installer moves the previous skill directory to `skill-backups/` next to the skills directory and prints the exact backup path.

Use three separate folders: the source checkout contains the installer; the installed skill normally lives at `~/.codex/skills/complex-work-orchestration`; your target project contains the work Codex will change.

The following primary path assumes `~/cwo-source` does not already exist. If it does, choose a new source folder or follow [the update guide](./reference.html#updates); do not delete an existing checkout.

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">git</span><span class="shiki-style-fccf53bf0d08ec6a"> clone</span><span class="shiki-style-fccf53bf0d08ec6a"> https://github.com/gprocunier/complex-work-orchestration.git</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-source"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/cwo-source"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">./scripts/install.sh</span><span class="shiki-style-ab138001542cb31f"> --yes</span><span class="shiki-style-ab138001542cb31f"> --dry-run</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">./scripts/install.sh</span><span class="shiki-style-ab138001542cb31f"> --yes</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/check_installed_skill.py</span><span class="shiki-style-ab138001542cb31f"> --check</span></span></code></pre>

The dry run prints the destination without copying files. The skill check should report `current`. The installer treats a missing `bd` as a warning, not a failure, but the practice example needs Beads, so resolve it before continuing. For the practice example, the verified skill is enough: delegation setup and the architect profile below are optional.

For registered worker delegation, accept the interactive installer's separate device sign-in prompt or pass `--setup-delegation` to the installer. To set it up later, run `python3 scripts/setup_delegation.py` from the installed skill directory. Setup uses `~/.cwo-worker-codex` by default; `--worker-home` chooses another dedicated directory. Put the standalone Codex release's `bin` directory first on `PATH` for the isolated startup check. Setup checks app-server startup and cleanup before the device sign-in to the dedicated worker home, and sends no model task. The native integration needs Codex CLI 0.163.0 or later with the required protocol capabilities; CWO names any capability it cannot verify. Actual delegation uses the [registered single-worker workflow](./native-supervision.html#supervision). A [registered contained pool](./native-supervision.html#preview) needs two or three separate worker logins, set up with `--pool-worker-home` given once per worker.

To opt in to the architect profile, change to the installed skill directory and run:

Terminal {.input-label}

<pre tabindex="0" role="region" aria-label="Terminal commands or recorded output" data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default"><code><span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/.codex/skills/complex-work-orchestration"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/manage_instruction_profile.py</span><span class="shiki-style-fccf53bf0d08ec6a"> install</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> architect</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/manage_instruction_profile.py</span><span class="shiki-style-fccf53bf0d08ec6a"> verify</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> architect</span></span></code></pre>

Profile verification should report `"ok": true`. Use `cwo-codex -C "$PWD"` from your project to start a fresh architect session. The launcher supplies model, reasoning effort and service tier from CWO’s Sol routing role in `policy/model-roles.yaml`. Its default effort is `high`, and configured Sol effort cannot exceed `xhigh`. The profile itself sets only `model_instructions_file`. To select the same prompt with your own Codex settings, run `codex --profile cwo-architect -C "$PWD"`. Verify the active settings in the new session. Inspect any managed file changes before using `--force`.

These commands use the default Codex home. If you set `CODEX_HOME` or `CODEX_SKILLS_DIR`, use the installed location that the installer reports. Use the same Codex home for profile installation, verification and launch. The [installation reference](./reference.html#installation) covers explicit destinations.

</section><nav class="next-action" aria-label="Next task"><a class="button" href="./first-project.html">Next: try the practice example</a></nav></article></div></div>
