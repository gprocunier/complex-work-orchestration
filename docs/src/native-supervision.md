---
title: "Delegate a focused task with clear limits | CWO"
description: "Delegate Codex work through the registered single-worker route or a registered contained pool, and see which native routes remain held in this release."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout">
<header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

# Delegate a focused task with clear limits {#page-title}

Before launch, verify the worker can run this assignment with the required permissions, tools and limits. Afterward, check its changes and evidence before accepting the result. {.lede}

</header>
<details class="contents" open><summary>On this page</summary><nav aria-label="On this page"><a href="#supervision">Confirm you can delegate this task</a><a href="#single-worker">The normal single-worker path</a><a href="#current-routing">Size the whole assignment before choosing the worker</a><a href="#cyber-fallback">Optional cyber fallback after a refusal</a><a href="#preview">Registered contained pools</a><a href="#recovery">After a failure, determine which work must stop</a><a href="#history">Use older records to understand past runs, not to launch new ones</a></nav></details>
<article class="doc-content" aria-labelledby="page-title"><section id="supervision">

## Confirm you can delegate this task

Registered single-worker execution requires the original signed workflow, explicit consent for the exact provider request and separate production authentication. The [registered contained pool](#preview) is also enabled for real use. Legacy serial pool and retry execution, live campaigns, live activation, dedicated tool-surface capture and maintenance observation production are retired. Raw native launch and standalone pool plans without the protected host remain held. Registered routes continue to use shared tool-surface checks. [Find the archived procedures and current checker.](#history)

Confirm the host's observed capability evidence for its executable, configuration and enforced tool profile. Check that the worker's actual model matches the selection for this assignment.

A native worker is another Codex agent assigned a specific task. Every native worker CWO delegates to must be supervised; there is no unsupervised opt-out. A small, explicitly authorized maintenance task can stay in the main thread. Use delegation when it helps the project, not merely to demonstrate another agent.

This page explains the steps; it does not approve a launch. The active policy and trusted host must establish the exact worker model, allowed tools, workspace, ownership, time and usage allowance for this attempt.

[See the supervision overview: scope, monitoring, observed work, cleanup and acceptance.](./index.html#supervised-execution)

</section>
<section id="current-routing">

## Size the whole assignment before choosing the worker

Size the assignment first. Luna high handles tool calls, output parsing and structured extraction. Terra medium handles code, patches, whole-file output and interface, visual and computer-use work. For coding escalation, record a reason and use Terra high, then Sol medium, then Sol high. Terra worker requests at xhigh or max are refused.

Registered single-worker and contained pool approvals show the chosen role and effort and bind the exact configured model. Verify the observed settings, assignment, source revision and allowance against the approval. Do not silently substitute an available model. Each role has a current and previous model. You can use startup discovery or an explicit pin.

`route_work.py --json` reports reasoning effort and its reason. The `cwo-codex` launcher reads the separately configured Sol lead effort. See [reasoning effort routing](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md) for worker and reviewer selection.

</section>
<section id="cyber-fallback">

## Optional cyber fallback after a refusal

The shipped policy has no `cyber_fallback` role. If your account has Daybreak Blue access, you can add the role to your installed `policy/model-roles.yaml`. It names its own exact Sol-family model, which must differ from the Sol role’s model, and runs that model with `daybreak=true`. CWO never sets `daybreak=true` on any other model. At startup CWO checks the Codex model catalog and reports the role as unavailable when the model or the Daybreak Blue access program is missing.

Only a structured cyber-policy refusal from a model other than the fallback triggers it, and only for work you have marked through the protected authority host, which the lead cannot write. The same task, with the identical packet, then runs once, with the original reasoning effort capped at `xhigh` and on the standard service tier, on the `cyber_fallback` model, and the attempt is charged against the original budget again. A second refusal or an account without Daybreak Blue access stops the task. Unmarked work and any other refusal, error or timeout also stop it. Each escalation is recorded in the audit with the refusal that triggered it and its outcome. The lead’s model never changes, and adding the role or a mark does not enable any held route.

If you enabled this role before 1.48.0, update its `model` as the [1.48.0 changelog entry](https://github.com/gprocunier/complex-work-orchestration/blob/main/CHANGELOG.md) describes. The [native supervision reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md) has the role entry and the mark file format.

</section>
<section id="single-worker"><span id="workspace-authority"></span><span id="default-path"></span><span id="control-turn"></span><span id="before-dispatch"></span>

## The normal single-worker path

You set the goal, allowed changes, spending and sharing boundaries. Ask the lead agent to prepare the assignment and report whether the exact worker route is available. The lead prepares and checks the execution records; you inspect the result and decide whether it meets your need. This overview is not a substitute for the [exact execution contract](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md).

<ol><li>Record the required result, allowed changes and acceptance checks. Estimate preparation, execution, review, integration and validation before choosing a worker.</li><li>Check the selected model, host and tool capabilities, and present ownership. Verify enforced filesystem/network boundaries.</li><li>Prepare a fresh attempt with four distinct records: a fit check without tool access (<code>precommit</code>, not a Git commit), the scoped assignment (<code>packet</code>), approval for that exact assignment (<code>operative release evidence</code>) and a finite time/usage allowance. Passing the fit check alone does not approve execution.</li><li>Save the control state and register monitoring before sending the assignment. Use the host-approved launch procedure (<code>admitted transaction</code>) so the supervisor can observe, interrupt and close the worker. Follow the <a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md">exact execution contract</a>.</li><li>Check the product behavior and which files actually changed. Confirm owned processes and resources are closed, evaluate the return, then record the lead’s acceptance decision.</li></ol>

If the assignment needs an operator-authorized comparison of independent reviews, arrange original capture and evaluation under the separate review controller account. The lead can request that comparison by its approved reference. See [review custody and source counting](./zero-trust-consensus.html#domains).

A finished connection or a worker’s claim of success is not proof that the task passed. A request to revise the assignment (`realignment`) is not completion. A stopped attempt cannot be resumed; another attempt needs its own fresh allowance.

</section>
<section id="preview"><span id="concurrency-preview"></span><span id="activation-preview"></span>

## Registered contained pools

On the original trusted host, one controller can run two or three independent approved assignments together. Use one worker role, model and effort for the whole cohort, including callback calibration. Prepare separate cohorts for assignments that require different roles. Each app server sees a read-only checkout and reaches only the model provider. Only the registered writer can make the approved change in its worker’s checkout.

In `unified-diff` mode, the host sends up to 8 KiB of screened source from one approved UTF-8 file. With an approved line range, the host can start from a file up to 64 KiB and sends only the selected lines. The host refuses changes to the signed starting file and source that fails screening. The worker submits a patch of up to 8 KiB. The host verifies the path and hunk context, and the isolated writer applies the edit atomically and preserves the file mode. The host reads back the resulting file to verify it. The result can be up to 64 KiB. For fixed-text assignments, the writer creates a new file with the exact approved text.

Before starting, the controller verifies separate configured worker logins, the exact cohort and shared allowance, and measures its callbacks on the same host. The native integration checks the installed Codex CLI for the protocol capabilities required from version 0.163.0 onward. Keep Beads updates, integration and publication in their normal order.

To set up the logins, run `python3 scripts/setup_delegation.py` from the installed skill directory with `--pool-worker-home` given once per worker, using a separate home for each. Approve the ordered group and its shared allowance with the foreground delegation tool from the project checkout, then run `cwo delegate-pool --pool-request <request-path>` from the same checkout. Productive work starts only after calibration and admission of the whole cohort succeed.

The earlier live containment record covers both cohort widths, a local writer failure, shared accounting and cleanup. It records offered tools as observations. Confidential operation is unsupported.

[Pool contracts, admission, interruption and cleanup](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision-pools.md) preserve the details and historical evidence. Read-only work needs enforced read-only access. Do not treat a return as read-only when consistent evidence reports a mutation.

</section>
<section id="recovery"><span id="failure-recovery"></span>

## After a failure, determine which work must stop

After a failure, check whether the worker has stopped, who owns its resources, what allowance it consumed and which tasks depend on its result. A `CONTAINED` state label does not prove cleanup finished. Preserve failed and `UNKNOWN` observations. Continue unrelated, already-authorized work only if its own checks pass; dependent work waits for its prerequisite to be accepted.

[Inspect the transaction and failure-accounting implementation](https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/native_pool_transaction.py#L1474-L2135); the recovery helper does not promise automatic replay of a terminal attempt.

Self-maintenance is a separate explicitly adopted objective. Its owner must grant the required in-process permissions and bound each operation. A saved authority record is not itself permission to execute. These maintenance controls are not required for ordinary first use.

~~~{=html}
<!-- diagram:scoped-work-graph -->
            <figure id="scoped-work-graph" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/scoped-work-graph-narrow.svg" width="360" height="2080">
                <img src="./diagrams/scoped-work-graph.svg" width="1020" height="920" alt="Which tasks must wait after an attempt fails flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative task graph (not an observed incident or concurrent execution trace). The ended attempt on A stays ended. B waits for accepted A. C does not need A’s result but must pass its own permission, prerequisite, safety and shared-capacity checks. A replacement of A requires a distinct newly authorized attempt with a fresh allowance. A CONTAINED label alone does not establish cleanup.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>The attempt on task A has ended and cannot be resumed. Preserve its failure evidence, including failed and UNKNOWN observations.</li><li>Inspect actual process stop, resource ownership, changed files and consumed allowance. A CONTAINED status is not proof that these checks passed. Unresolved shared safety or capacity problems can still prevent other work.</li><li>Task B depends on accepted A and must wait. A replacement of A is a distinct attempt: it needs new permission, a fresh allowance and verified acceptance. B may start only after A is accepted and B’s own checks pass.</li><li>Task C does not depend on A’s result. It may continue only if its own permission, prerequisites, safety and shared capacity pass. A child failure does not by itself end all parent work.</li></ul></details>
            <!-- /diagram:scoped-work-graph -->
~~~

</section>
<section id="history"><span id="operator-reference"></span>

## Use older records to understand past runs, not to launch new ones

The source references retain Spark/v2 packets, fallback semantics and qualification records for interpreting earlier runs. For a fresh assignment, use the active routing policy and the model configured for the role.

The dedicated tool-surface capture and maintenance observation producers are archived in v1.48.0. The current `scripts/check_maintenance_qualification.py` verifies successful, unexpired version 3 observations using the recorded digest, the exact issuing control image and the original session file. Follow the production requirements link in the [native source contract](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md) for archive locations and the separately governed signed N1 host qualification.

[Current/historical source contract](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/native-supervision.md) · [Updates and migration](./reference.html#updates) · [Return to the operator guide](./workflows.html).

</section>
</article></div></div>
