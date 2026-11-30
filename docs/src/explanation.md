---
title: "What CWO does, and what it cannot do | CWO"
description: "Separate agent abilities, work records, operating instructions and enforced execution controls."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./explanation.html">Concepts</a></nav>

# What CWO does, and what it cannot do {#page-title}

CWO keeps a project record: requirements, tasks, dependencies, checks and accepted decisions. That record lets a new session verify where to continue. It cannot recover a decision that nobody saved. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#concepts">Models, agents and skills</a><a href="#value">How CWO relates to the tools you already use</a><a href="#why-model-choice">Why CWO chooses models by task</a><a href="#ecosystem">How CWO fits the ecosystem</a><a href="#diversity">What different models add</a><a href="#flow">How a task becomes accepted work</a><a href="#authority">A review is not permission to act</a><a href="#enforcement">Instructions versus executable controls</a><a href="#privacy">Local, provider, and external sharing boundaries</a><a href="#limits">Every model needs guardrails</a></nav></details><article class="doc-content" aria-labelledby="page-title"><section id="concepts"><span id="shells"></span><span id="memory"></span>

## Models, agents and skills

A **model** produces responses. An **agent client**, such as Codex, gives it tools and permissions. A **skill** adds reusable instructions and helpers. CWO is a skill that coordinates project work and records how results were checked and accepted. The client and operating system still control tool access.

This documentation uses Codex CLI for the practice example because that path has been exercised. A browser or terminal interface alone tells you nothing about which tools an agent can use or how its permissions are enforced.

</section>
<section id="value"><span id="roles"></span>

## What CWO adds to Codex and Beads

[Prompt Coach starts the planning process](./prompt-coach.html): it helps define the result, size the work and choose useful review questions. The lead then drafts and revises the plan; [synthesis connects second opinions to concrete plan changes](./model-synthesis.html#planning-example).

Codex supplies the tools an agent uses. Beads stores tasks and dependencies. CWO connects them through a project workflow: agree on what finished work must do, assign focused tasks, check findings and results, and save what was accepted and why. Useful records must still be written, verified and backed up.

<dl><dt>Beads alone</dt><dd>Stores tasks and dependencies; CWO supplies the acceptance-and-review procedure around them.</dd><dt>AGENTS.md alone</dt><dd>Tells an agent how to work; CWO also provides supporting validators and execution components.</dd></dl>

An instruction tells an agent how to work. CWO also supplies data-format checks, validators and supervised components on supported routes. Neither instructions nor a saved record replace host permissions.

</section>
<section id="why-model-choice">

## Why CWO chooses models by task

Match the thinking to the work, and let code do what code does best.

<dl>
<dt>Architect model</dt>
<dd>The strongest reasoning model plans and sizes the work, designs the solution, weighs findings and recommends whether the result is ready to accept. A mistake in the plan can carry through every task that depends on it.</dd>
<dt>Coding model</dt>
<dd>A capable, cost-efficient coding model writes code and tools. The host builds and screens the change, and the architect checks it against the requirements.</dd>
<dt>Tool model</dt>
<dd>A fast, inexpensive model runs approved tools, reads their output and extracts facts. The host handles precise bookkeeping in code, such as building diffs from whole-file changes and attaching evidence.</dd>
</dl>

When a procedure repeats, have the coding model build and test a small tool. The tool model can run it and explain the results. When a count, list or table already answers the question, the host can run the tool and return the output directly.

If a coding assignment needs more reasoning, increase effort within the coding role first. Move up to the architect model when it can give stronger reasoning at about the same cost as further increasing effort on the coding model.

~~~{=html}
<!-- diagram:model-choice-flow -->
            <figure id="model-choice-flow" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/model-choice-flow-narrow.svg" width="360" height="1798">
                <img src="./diagrams/model-choice-flow.svg" width="1020" height="1240" alt="How CWO assigns and reviews work flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>The architect model plans the work and reviews the result. The coding model builds, the tool model runs tools, and the host handles steps that code can do directly. A person makes the final decision.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>The architect model starts with the request and decides how much planning, execution and review the work needs.</li><li>For code work, the coding model writes the change, then the host builds and screens it. Use stronger coding effort when it can resolve the problem. Escalate to the architect model when the problem needs stronger judgment.</li><li>For tool work, the tool model runs commands and extracts the facts. For a repeatable procedure, the coding model builds and tests a small tool. The tool model runs it when the output needs interpretation. When the output is already the answer, the host runs the tool directly.</li><li>The architect model reviews the result from either route. For a consequential decision, get second opinions from other model families and check their evidence. A person accepts the result.</li><li>CWO keeps a record of who did the work, how it was checked and what was decided.</li></ul></details>
            <!-- /diagram:model-choice-flow -->
~~~

For consequential decisions, ask for second opinions from other model families. A verified counterexample can outweigh any number of approvals. A person checks the result against the agreed requirements and accepts it. The project record shows who did the work, what evidence was checked and why the result was accepted.

See the [current role assignments and escalation path](./reference.html#model-choice) and [how to ask for a second opinion](./reference.html#second-opinions).

Read the evidence behind these choices in the repository's [model-role rationale](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/model-roles-and-second-opinions.md#why-cwo-chooses-models-by-task) and [evaluation records](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/evaluation-evidence.md).

</section>
<section id="ecosystem">

## How CWO fits with other agent tools

CWO packages a workflow for Codex projects. Agree on requirements, give specialists bounded assignments, verify their results and retain acceptance decisions. The comparison below describes each project's documented capabilities.

<table class="data-table" aria-label="Agent tools and frameworks">
<thead>
<tr><th scope="col">Tool</th><th scope="col">What it provides</th></tr>
</thead>
<tbody>
<tr>
<th scope="row">Deep Agents with LangGraph</th>
<td>A harness for planning, filesystem context, subagents and persistent memory. It uses LangGraph's runtime and supports human approval for configured tools. <a href="https://docs.langchain.com/oss/python/deepagents/overview">Deep Agents overview</a></td>
</tr>
<tr>
<th scope="row">Microsoft Agent Framework</th>
<td>Python and .NET libraries for agents and graph-based workflows, with session state, middleware and human participation. <a href="https://learn.microsoft.com/en-us/agent-framework/overview/">Agent Framework overview</a></td>
</tr>
<tr>
<th scope="row">OpenHands Software Agent SDK</th>
<td>APIs for building agents that work with code, with configurable tools and conversations that run in local or remote workspaces. <a href="https://docs.openhands.dev/sdk">OpenHands SDK overview</a></td>
</tr>
<tr>
<th scope="row">Codex and Claude Code</th>
<td>Agent clients with separate-context subagents. Claude Code also documents persistent subagent memory and experimental agent teams. <a href="https://learn.chatgpt.com/docs/agent-configuration/subagents">Codex subagents</a> · <a href="https://code.claude.com/docs/en/sub-agents">Claude Code subagents</a> · <a href="https://code.claude.com/docs/en/agent-teams">Claude Code teams</a></td>
</tr>
<tr>
<th scope="row">OpenCode</th>
<td>An agent client with many model providers, local options and configurable tool permissions. <a href="https://docs.opencode.ai/docs/providers/">Providers</a> · <a href="https://docs.opencode.ai/docs/permissions/">Permissions</a></td>
</tr>
<tr>
<th scope="row">CrewAI and OpenAI Agents SDK</th>
<td>CrewAI Flows expose event-driven execution and persisted state. The OpenAI Agents SDK supports multiple providers and includes guardrails. <a href="https://docs.crewai.com/en/concepts/flows">CrewAI Flows</a> · <a href="https://openai.github.io/openai-agents-python/models/">Agents SDK models</a> · <a href="https://openai.github.io/openai-agents-python/guardrails/">Agents SDK guardrails</a></td>
</tr>
</tbody>
</table>

Microsoft archived AutoGen on November 20, 2026. Its repository directs new users to Microsoft Agent Framework and links a migration guide for existing users. [AutoGen archive notice](https://github.com/microsoft/autogen).

The Deep Agents, Microsoft Agent Framework, OpenHands SDK and AutoGen sources were checked on November 28, 2026.

</section>
<section id="diversity">

## What different models add to the review

A model trained or served differently may challenge an assumption another model repeats. CWO lets you retain that challenge, evaluate its source and compare explicit claims with the structured comparison helper. With opt-in, a configured endpoint and workload admission, CWO can send a screened request to your vLLM endpoint and evaluate the captured reply as advisory evidence. After evaluation and the lead's adjudication, an eligible local review can be a primary synthesis input, not just a source of backup ideas.

Three distinctions matter:

<ol><li><strong>Different model names are not independent sources.</strong> Two models from the same provider may share assumptions. The default source-counting rules also group local/OpenShift endpoint aliases together.</li><li><strong>Agreement is not verification.</strong> Two accepted reviews can agree and still be wrong. Check the implementation or perform the relevant experiment.</li><li><strong>More evidence has a cost.</strong> Another review can expose a missed failure or create more disagreement to investigate. The public examples do not establish that adding models consistently improves accuracy or productivity.</li></ol>

The structured comparison code is an explicitly invoked Python helper. Routing can flag it as required; the checked-in dispatch CLI does not automatically call it. Checking each individual review is a separate step. See the [automated comparison test and exact limits](./zero-trust-consensus.html#tested-example).

[See how source groups are counted, not just model names.](./zero-trust-consensus.html#domains)

</section>

<section id="flow">

## How a task becomes accepted work

~~~{=html}
<!-- diagram:task-acceptance -->
            <figure class="flowchart">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/task-acceptance-narrow.svg" width="320" height="1240">
                <img src="./diagrams/task-acceptance.svg" width="680" height="700" alt="From request to accepted work flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Define the result, requirements and allowed changes. Save tasks and dependencies, do the permitted work, check tests and reviews, then record the decision and handoff. Start dependent work only after its prerequisite is accepted.</figcaption>
            </figure>
            <!-- /diagram:task-acceptance -->
~~~

Keep a small authorized task in the main thread when that is enough. Delegating adds checks for the worker’s identity, tools, workspace, time and usage allowance, plus monitoring and cleanup. Those checks are described in the [delegation guide](./native-supervision.html); adding workers does not by itself improve the result.

</section>
<section id="authority"><span id="publication"></span><span id="evidence"></span>

## A review is not permission to act

A reviewer may identify a real problem without having permission to fix it. Likewise, a passing test does not authorize deployment, outside sharing or another paid attempt. The lead checks the evidence against your requirements and acts only within the permission you granted.

If reviewers disagree, keep both findings and their assumptions, then look for a check that settles the question. Two models given different role prompts can still repeat the same unsupported claim. In the [retry exercise](./use-cases.html#conflicting-review), counting created jobs exposes the problem that confident recommendations miss.

</section>
<section id="enforcement"><span id="supervision"></span>

## Instructions versus executable controls

CWO’s opt-in architect profile replaces the session’s base instructions. It directs the architect to define success, delegate through CWO, integrate results and leave a usable handoff. CWO’s verified-acceptance process relies on separate review. On supported native routes, code checks assignment records, model identity, workspace ownership, budgets and final results. The host must enforce filesystem, network and tool restrictions; asking an agent to be read-only is not enough.

A successful check applies only to the model, host, source revision and assignment it actually checked. A configuration entry or generated prompt does not prove that an integration works. See [delegation requirements](./native-supervision.html) and [system-prompt setup and limits](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/cwo-system-prompt.md).

</section>
<section id="privacy">

## Local, provider, and external sharing boundaries

Project files and Beads may be local while your agent sends selected context to its configured provider. Tool access can expose more than the final answer. Review the client's permissions and provider handling before adding sensitive material.

Additional outside review is off by default. Before using it, agree which provider may receive which material, then prepare and check a brief containing only that material. Running a local model is a separate option; it does not make ordinary cloud sessions offline. [Outside review](./external-contracting.html) · [Local models](./local-workers.html) · [Security policy](https://github.com/gprocunier/complex-work-orchestration/blob/main/SECURITY.md).

~~~{=html}
<!-- diagram:sharing-boundaries -->
            <figure id="sharing-boundaries" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/sharing-boundaries-narrow.svg" width="360" height="1220">
                <img src="./diagrams/sharing-boundaries.svg" width="1020" height="750" alt="Where project context can go flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative sharing map (not a network trace or enforcement guarantee). Local files and Beads can supply context to an agent client. That client may send selected context to its configured provider. An additional reviewer requires separate opt-in and only the approved material; a redacted brief is one explicitly chosen boundary. A local/private endpoint is a separately approved route, not proof that the cloud session is offline.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>Project files and Beads may be stored locally. The agent client and its tools can read only what their actual permissions allow; tool access may expose more than the final answer.</li><li>The configured provider may receive selected context as part of the ordinary agent session. Check client permissions and provider handling before including sensitive files.</li><li>An additional reviewer is a separate recipient, not a component inside the configured provider. First approve the recipient and material. If the chosen boundary is a redacted brief, send only that checked brief; other disclosure boundaries need their own approval.</li><li>A local or private model endpoint requires separate opt-in and endpoint checks. Using it does not prevent the ordinary cloud agent session from sending context to its provider.</li></ul></details>
            <!-- /diagram:sharing-boundaries -->
~~~

</section>
<section id="limits"><span id="failure-modes"></span>

## Every model needs guardrails

CWO treats every model as an untrusted contributor, whether it runs in a public cloud or on your own infrastructure. The lead is not exempt: its plans and acceptance decisions also need checks. A confident answer, a familiar provider or agreement between models is not proof that the work is correct or permission to act.

**Using a model without guardrails is a choice to trust it implicitly.** Guardrails mean limiting what the agent can access and do, checking its work against agreed requirements and keeping consequential actions within your permissions. Instructions alone do not enforce access restrictions; the agent client and host must enforce them.

Scale the coordination to the task, not the trust you place in the model. A small edit may need one lead and focused validation. Saved dependencies, specialist reviews, supervised delegation and handoffs help when work spans decisions, contributors or sessions. Preparing assignments, keeping records and arranging reviews cost time and model quota; using fewer of those steps does not remove the need for access limits and evidence checks.

Guardrails reduce risk; they do not make a model trustworthy or guarantee safety. CWO also cannot provide perfect memory, access to every model or proof that every failure was considered.

[Try the practice example](./get-started.html), [inspect the examples](./use-cases.html) or [choose a project task](./workflows.html).

</section>
</article></div></div>
