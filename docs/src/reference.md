---
title: "Setup, troubleshooting and exact controls | CWO"
description: "Find canonical installation, updates, current controls, historical references and concrete failure recovery."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./reference.html">Reference</a></nav>

# Setup, troubleshooting and exact controls {#page-title}

Use this page to find an installation setting, diagnose a failed step or look up the exact execution rules. Generating an artifact does not approve its execution. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#reference">Choose your starting point</a><a href="#installation">Installation locations and profile verification</a><a href="#updates">Update an existing installation without losing local work</a><a href="#troubleshooting">Find and fix the step that failed</a><a href="#controls">Find the current execution rules and their source files</a><a href="#durable-memory">Task closure and handoff controls</a><a href="#experts">Find exact reviewer and tool identifiers</a><a href="#model-choice">How CWO chooses models</a><a href="#second-opinions">Choose a second-opinion panel</a><a href="#advanced">Optional guides for specific needs</a><a href="#maintain">Maintain and preview these docs</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="status" aria-labelledby="status-title">

## Status and readiness {#status-title}

CWO is a development-stage skill and changes quickly. Some safeguards are instructions rather than enforced restrictions, and supervised Codex workers also need model, tool and host setup. This section tracks what you can use today.

<table class="data-table" aria-labelledby="status-title">
<thead>
<tr><th scope="col">What you can do</th><th scope="col">What you need</th><th scope="col">Details</th></tr>
</thead>
<tbody>
<tr><th scope="row">Try CWO on a practice project</th><td>Python, Git and a local task tracker.</td><td><a href="./first-project.html">Practice project</a> · <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/examples/first-project/VALIDATION.md">How it was checked</a></td></tr>
<tr><th scope="row">Plan work and keep its decisions across sessions</th><td>Codex and a local task tracker. A new session picks up from the saved record.</td><td><a href="./continue-project.html">Continue a project</a></td></tr>
<tr><th scope="row">Get second opinions from other model families</th><td>The reviewer's own app or command-line tool, such as Claude CLI, Antigravity or the Chrome plugin. You approve what may be shared; CWO screens the request and checks the reply.</td><td><a href="./external-contracting.html">Outside reviews</a></td></tr>
<tr><th scope="row">Ask models you host for review</th><td>A vLLM endpoint you configure. CWO screens what is sent and checks the answer before you use it.</td><td><a href="./local-workers.html#execute-local">Local models</a></td></tr>
<tr><th scope="row">Hand coding tasks to supervised Codex workers, one at a time or two to three in parallel</th><td>A one-time setup: a separate local account that holds your approvals, and a Codex login for each worker. You approve each group of tasks once.</td><td><a href="./native-supervision.html#single-worker">One worker</a> · <a href="./native-supervision.html#preview">Parallel workers</a></td></tr>
<tr><th scope="row">Accept finished work</th><td>You review the change and accept it from your own terminal; CWO records the acceptance and closes the task.</td><td><a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md">Accepting work</a></td></tr>
</tbody>
</table>

Not offered in this version: starting workers outside supervision, or groups of more than three workers. [Retired features](./native-supervision.html#history) keep their records. [See what each claim rests on](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/claims-register.md).

### Boundaries

Your configured model provider receives selected project context. Additional outside review is off by default. Supervised Codex workers require verification of the exact worker, tools and host. [See the controls](#controls) and the setup and troubleshooting sections on this page.

</section>

<section id="reference">

## Choose your starting point

[Optional practice example](./get-started.html) · [Experienced operator guide](./workflows.html) · [Concepts and limits](./explanation.html).

</section>
<section id="installation"><span id="candidate-e"></span>

## Installation locations and profile verification

Follow the [installation sequence](./install.html) for default setup. Keep the source checkout, installed skill and target project in separate folders. The installer chooses its destination from `CODEX_SKILLS_DIR`, then `CODEX_HOME/skills`, then `~/.codex/skills`.

For an isolated installation, start in your source checkout and substitute your own paths. This example also opts in to the architect profile.

Terminal {.input-label}

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">./scripts/install.sh</span><span class="shiki-style-ab138001542cb31f"> --codex-home</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/isolated-codex</span><span class="shiki-style-ab138001542cb31f"> --yes</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">cd</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/isolated-codex/skills/complex-work-orchestration</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/manage_instruction_profile.py</span><span class="shiki-style-fccf53bf0d08ec6a"> install</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> architect</span><span class="shiki-style-ab138001542cb31f"> --codex-home</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/isolated-codex</span><span class="shiki-style-ab138001542cb31f"> --launcher-dir</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/private-bin</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/manage_instruction_profile.py</span><span class="shiki-style-fccf53bf0d08ec6a"> verify</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> architect</span><span class="shiki-style-ab138001542cb31f"> --codex-home</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/isolated-codex</span><span class="shiki-style-ab138001542cb31f"> --launcher-dir</span><span class="shiki-style-fccf53bf0d08ec6a"> /path/to/private-bin</span></span></code></pre>

Start the launcher with the same `CODEX_HOME`; otherwise it will look for the profile in another home. Check installed/source parity with `scripts/check_installed_skill.py --check` using the same home/destination environment. A successful dry run did not install anything.

The architect profile sets only `model_instructions_file`. The `cwo-codex` launcher supplies model, reasoning effort and service tier from the Sol routing role in `policy/model-roles.yaml`. The Sol lead defaults to `high` effort, with `xhigh` as its ceiling. Check the active settings in the fresh session. [Official configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference).

</section>
<section id="updates">

## Update an existing installation without losing local work

<ol><li>Identify your old source, installed destination, current profile and local modifications. Record the revision and inspect the diff; do not reset, stash, or overwrite a dirty checkout to manufacture cleanliness.</li><li>Obtain the intended new source in a separate checkout, review release notes and the current profile/routing references, and run its checks. Do not treat a working-tree version label as a published release.</li><li>Use that source's installer with the same intended destination. It stages content and retains a backup outside the active skill directory. Verify installed/source parity afterward.</li><li>If you use the architect profile, install and verify it from the installed skill directory. Inspect any modified managed files before forcing a replacement. Start a fresh architect session after verification.</li></ol>

**Changed defaults:** Native routing sizes the work and chooses Luna high for tool calls or parsing and Terra medium for code, patches, whole-file output or interface, visual and computer-use work. The coding escalation path is Terra high, Sol medium, then Sol high, with a recorded reason. A policy that sets Sol `reasoning_effort` to `max` now fails validation (v1.46.0). The optional `cyber_fallback` role reads its model from `policy/model-roles.yaml`; if you enabled it, update its `model` as the v1.48.0 release notes describe. Only a cyber-policy refusal triggers its single fallback attempt. Spark/v2 fallback records remain historical and cannot grant new dispatch. Old packets, qualifications, budgets or terminal sessions must not be silently reused. Registered single-worker production requires the original signed workflow, provider disclosure consent and separate authentication. The registered contained pool runs two or three approved native workers with separate logins, read-only checkouts, provider-only access and a registered writer for each approved output (v1.46.0). Legacy v1 pool execution and the live campaign launcher are retired. The [pool reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision-pools.md) points to the matching revisions for historical campaign records, digests and steering receipts. Live activation, dedicated worker tool-surface capture and maintenance observation production are retired. [Find the archived procedures and the current maintenance observation checker.](./native-supervision.html#history) The legacy browser Send and share transport is retired; ChatGPT Pro review uses `@Chrome` from Codex CLI or the ChatGPT desktop app. Local review requests can go to a configured vLLM endpoint after workload admission (v1.47.0). Explicit self-maintenance has its own authority requirements.

[Release history](https://github.com/gprocunier/complex-work-orchestration/blob/main/CHANGELOG.md) · [Capacity migration](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-pool-capacity-migration.md) · [CWO system prompt and activation](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/cwo-system-prompt.md).

</section>
<section id="troubleshooting">

## Find and fix the step that failed

<dl><dt>Command not found</dt><dd>Verify the prerequisite; reopen the terminal after PATH changes. For a missing launcher, see <a href="./tutorial-recovery.html#model-startup">architect startup recovery</a>. Do not add privileged commands or permission bypasses as a generic fix.</dd><dt>Authentication or requested model unavailable</dt><dd>Complete vendor sign-in yourself. For the main thread use a supported available model setting while retaining the profile and record the deviation. Delegated worker identity/qualification still has to pass; no silent substitution.</dd><dt>Profile verify reports modified files</dt><dd>Inspect the exact paths and compare with the intended source. Keep custom files/evidence. Do not pass <code>--force</code> without deciding which bytes should win.</dd><dt>Skill check reports drift</dt><dd>Confirm the intended source and destination first. README/install-only drift is still drift, but it is not proof every runtime file changed. Do not install an unrelated dirty checkout wholesale.</dd><dt>Beads backend unavailable</dt><dd>Run <code>bd version</code> and follow that release's local backend setup. An empty ready list is valid; a connection error is not. Local records are not synced without a configured Dolt remote.</dd><dt>Native tool/host gate fails</dt><dd>Keep the failed-check evidence and record which processes and resources were stopped. Check the exact model, available tools, MCP integrations, sandbox, source revision and worker qualification. A configuration check or tool list does not prove that the worker can complete real assignments.</dd><dt>A worker is stopped or a dependent task is blocked</dt><dd>Verify that the worker has stopped, account for the time or usage it consumed, and identify which tasks depend on it. Continue unrelated work only if it is already authorized and its own checks pass. Do not resume a stopped attempt or start tasks whose prerequisites have not been accepted.</dd></dl>

[Incident playbook](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/incident-response-playbook.md) · [Restore the disposable example or remove CWO](./get-started.html#recover).

</section>
<section id="controls"><span id="activation-artifacts"></span><span id="scripts"></span><span id="schemas"></span><span id="run-readiness"></span><span id="policies"></span><span id="operator-controls"></span><span id="native-supervision"></span>

## Find the current execution rules and their source files

Live activation and standalone native callback calibration are retired. The offline preview still supports key generation, preparation, approval and dry-run validation. The [pool reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision-pools.md) links to the version-matched procedure for interpreting archived activation results. For a registered contained pool, the original host still calibrates its callbacks and requires an approval bound to the current callback implementation.

<dl><dt>Native model routing / exact execution</dt><dd><a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/native-worker-execution.yaml">Worker policy</a>; <a href="./native-supervision.html">human overview</a>; <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md">current and historical contract</a>.</dd><dt>Executor and access boundary</dt><dd><a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/executor-registry.yaml">Executor registry</a>; <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/access-profiles.yaml">access profiles</a>; <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/execution-environments.md">environment reference</a>.</dd><dt>Readiness and handoff</dt><dd><a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md">Run readiness</a>; <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/pre-dispatch-readiness.md">costly dispatch readiness</a>; <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/frozen-protocol-lock.md">frozen protocols</a>.</dd><dt>Security</dt><dd><a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/security-threat-model.md">Threat model</a>; <a href="./malpractice-sabotage.html">malpractice and sabotage</a>; <a href="./zero-trust-consensus.html">return evaluation and conflicts</a>.</dd></dl>

Check model identity, attempt identity, source revision, qualification, budgets, group admission, monitoring and final workspace state separately. A schema name, accepted CLI argument or saved success flag does not prove those checks passed.

### Save a run or check a saved plan {#saved-continuation}

From the project directory, run `python3 scripts/cwo.py continue --epic EPIC_ID --record-run --format json` to refresh an advisory record in `.orchestration-audit/active-runs/`. Use the installed script path if CWO lives in a separate directory. The JSON includes the run ID, current step and gate, unresolved coach decision IDs and exact resume command.

Run `python3 scripts/cwo.py analyze --workgraph graph.md` with a Markdown work graph or scaffold dry-run JSON. Supply any saved coach result, route result, readiness plan, handoff or convergence ledger for additional checks. The JSON report lists the checked artifacts and findings with their IDs and severity. When the command returns a JSON report, exit `0` allows warnings and exit `1` indicates findings at error severity. If an input cannot be read or parsed, check the terminal error. [See command options and examples in Run Readiness](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md).

</section>
<section id="durable-memory">

## Task closure and handoff controls

`scripts/close_bead_with_summary.py` records closure memory before optionally closing a task. A meaningful closure requires who was involved, what changed, how and when it was validated/closed, where it ran, evidence, residual risk and follow-up. It also records why the task is closing and the decision.

The exact options and validation belong to [the closure helper](https://github.com/gprocunier/complex-work-orchestration/blob/main/scripts/close_bead_with_summary.py); the [readiness reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md) owns the handoff packet and stopping rules. A summary is not proof the checks ran.

Evidence disposition says whether the return is usable. Delivery readiness uses the original checked observations against the current requirement baseline and exact candidate. A failed or unrun required check blocks readiness. A `not-applicable` check uses the reason recorded in the baseline. The production report shows `ready` only when the original observations are bound to the accepted final review. See “Verified closure library” in the [readiness reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md) for the other closure gates.

</section>
<section id="experts">

## Find exact reviewer and tool identifiers

Use the exact executor IDs and capabilities in the [executor registry](https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/executor-registry.yaml), with the corresponding [access profile](https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/access-profiles.yaml). For packet, evaluation and adjudication commands, use the [contracting reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/external-contracting.md). The registry sets the model and effort for the Claude and Gemini architecture critics, and an optional host-local account and executable for the Claude critic. `policy/model-roles.yaml` defines second-opinion panels by consequence. `policy/synthesis-policy.yaml` sets the evidence rules for combining returns. Role models, including the optional `cyber_fallback` role, are in `policy/model-roles.yaml`. Registry names do not prove current runtime availability.

</section>
<section id="model-choice">

## How CWO chooses models

Size the assignment first, then select the role. Registered worker approvals show the role and effort and bind the exact configured model.

<table class="data-table">
<thead><tr><th scope="col">Role</th><th scope="col">Work</th><th scope="col">Default</th></tr></thead>
<tbody>
<tr><th scope="row">Architect model</th><td>Plan and size work, design the solution, decide how to act on findings and review deliveries.</td><td>Sol high</td></tr>
<tr><th scope="row">Coding model</th><td>Write code, patches, complete files and tools. Handle interface, visual and computer-use work.</td><td>Terra medium</td></tr>
<tr><th scope="row">Tool model</th><td>Run tools, parse command output and extract structured data.</td><td>Luna high</td></tr>
</tbody>
</table>

When code needs more effort, record why and escalate from Terra medium to Terra high, then Sol medium, then Sol high. Check the configured models and effort in the [model-role policy](https://github.com/gprocunier/complex-work-orchestration/blob/main/policy/model-roles.yaml).

Use the tool model for one-off lookups and open-ended investigations. Its findings report cites retained command output. The architect checks the report, decides how to act on it and narrows any follow-up to the items still missing or unsupported. The approval links back to the original report. [Review read-only findings](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision-pools.md#review-read-only-findings).

When the answer must cover every occurrence, version or caller, use a checked tool. For a known read-only procedure with at least three dependent commands, repeated parsing or many similar inputs, reuse an accepted tool or ask the coding model for a small script with a self-check. Accept the script before the run. The host checks the exact script and sample output before processing project inputs. Have the host return the output directly when it answers the question, or ask the tool model to interpret it. Check at least one result against the source. Record any override of the role split in the plan and approval. [Build and run a tool](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision-pools.md#build-and-run-a-tool).

For a delivery you review by hand, check the exact candidate against the requirement baseline. Use its reviewed digest with `cwo accept-delivery` to bind your acceptance to the candidate you checked. [Accept a delivery by hand](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md#accepting-a-delivery-by-hand).

Read the evidence behind these choices in the repository's [model-role rationale](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/model-roles-and-second-opinions.md#why-cwo-chooses-models-by-task) and [evaluation records](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/evaluation-evidence.md).

[Why CWO chooses models by task](./explanation.html#why-model-choice).

</section>
<section id="second-opinions">

## Choose a second-opinion panel

The architect reviews routine worker output. Ask for a second opinion when a decision affects approvals, evidence, dispatch, persistence, acceptance or security boundaries, when viable designs have materially different costs, or when someone explicitly requests a review.

<table class="data-table">
<thead><tr><th scope="col">Decision</th><th scope="col">Reviewers alongside the architect</th></tr></thead>
<tbody>
<tr><th scope="row">Ordinary architecture</th><td>Opus or Neon</td></tr>
<tr><th scope="row">Consequential change</th><td>Opus and Neon. Add Astra or ChatGPT Pro for depth.</td></tr>
<tr><th scope="row">Release blocker or disputed high-severity finding</th><td>Astra, Neon, Opus and ChatGPT Pro. Approve one follow-up with a specific job, such as checking whether the synthesis lost an objection.</td></tr>
</tbody>
</table>

Opus and Neon bring Anthropic and Google perspectives. Astra and ChatGPT Pro add depth from the same OpenAI family as Sol.

Give Prompt Coach the decision and a question that could change it. For example, ask “Get a second opinion on evidence integrity. Do the saved test results cover the exact delivery under review?” To preview the recommended panel from a source checkout, pass the same request to `python3 scripts/route_work.py --json` and inspect `critic_route.second_opinion_panel`. It lists the proposed reviewers, approval requirements and any follow-up. [Use Prompt Coach](./prompt-coach.html#run).

Before sending material, approve each outside provider and what it may receive. Give each reviewer the same revision, requirements and acceptance criteria. Save their first assessments independently, verify material claims against evidence and record the architect's decision. For an eligible Astra review, use `dispatch_work.py --second-opinion-critic astra` with the original sized workload. [Second-opinion controls](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/model-roles-and-second-opinions.md#choose-a-second-opinion-panel) · [Model synthesis](./model-synthesis.html).

</section>
<section id="advanced"><span id="flow-references"></span><span id="deep-dives"></span><span id="codex-hooks"></span>

## Optional guides for specific needs

<ul><li><a href="./prompt-coach.html">Prompt coach and task sizing</a></li><li><a href="./beads-memory.html">Beads task records and completion summaries</a></li><li><a href="./codex-beads-hooks.html">Beads hook display and context</a></li><li><a href="./model-synthesis.html">Model synthesis</a> and <a href="./zero-trust-consensus.html">evidence evaluation</a></li><li><a href="./external-contracting.html">External contractors and sharing</a></li><li><a href="./local-workers.html">Local inference and restricted environments</a></li><li><a href="./contractor-demo.html">Historical contractor demo</a></li></ul>

Authorized ChatGPT Pro reviews can run unattended through `@Chrome` in Codex CLI or the ChatGPT desktop app. Local model dispatch requires `--local-ok`, a configured endpoint and workload admission. Browser review, local models and alternate agent tools each need their own availability and permission checks. A rendered prompt does not mean execution occurred. Use historical demo IDs and timings only to understand that recorded run.

Managed contractor export, Chrome plugin request preparation, and internal Codex critic and peer-review preparation check the original sizing plan against the exact request before handoff. The approved sender applies the recorded bounds and captures the result. [Dispatch readiness reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/run-readiness.md).

</section>
<section id="maintain"><span id="validation"></span>

## Maintain and preview these docs

For source changes, install the pinned test dependencies from `requirements-test.txt` and run `python3 scripts/check_code_health.py`. It reports new or increased debt against the reviewed baseline, including Ruff F/E9 diagnostics, core-to-CLI imports, function length, complexity and nesting, broad exception handlers, and cross-module imports of private names. It also checks for missing parameter and return annotations in registered and offline scripts and their pool qualification helpers. See `references/ci-validation.md` for check scope and baseline updates.

The repository validator (`python3 scripts/validate_repository.py`) checks required terms in the documentation and reports the file and phrases when terms are missing. When a documented contract changes, update the affected documentation and any matching terms in `tools/ci/required-documentation.json` in the same change.

Run the following from a CWO source checkout. These are documentation-maintainer checks, not requirements for the installed skill runtime.

Edit the page Markdown in `docs/src/`, then run `python3 scripts/generate_site.py --write`. README summarizes the reader routes rather than repeating setup. The [maintenance guide](https://github.com/gprocunier/complex-work-orchestration/blob/main/CONTRIBUTING.md) lists source owners, checks and URL-preservation rules.

Terminal {.input-label}

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/generate_site.py</span><span class="shiki-style-ab138001542cb31f"> --check</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/validate_site.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/validate_public_copy.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/check_documentation.py</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/preview_site.py</span><span class="shiki-style-ab138001542cb31f"> --port</span><span class="shiki-style-ab138001542cb31f"> 8765</span></span></code></pre>

Open `http://127.0.0.1:8765/complex-work-orchestration/`. The preview is local-only. Publication, remote settings, installed-skill updates and commits remain separate authorized operations.

Hosted CI runs the unit suite in four shards on each of Python 3.12 and 3.14. The required `test` check also depends on both Codex protocol checks and the repository quality job, which includes strict type checking and a combined statement and branch coverage floor for selected helpers. Use the local commands in `references/ci-validation.md` to reproduce those checks.

</section>
</article></div></div>
