---
title: "Compare claims from separate model reviews | CWO"
description: "How Complex Work Orchestration compares model claims across independent trust domains without treating agreement as proof."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro">

[Home](./index.html) / [Model Synthesis](./model-synthesis.html) / Zero-Trust Consensus {.breadcrumb}

Deep dive {.eyebrow}

# Compare claims from separate model reviews {#page-title}

CWO calls this zero-trust consensus: compare explicit claims from accepted reviews without treating agreement as proof. Sources are counted by trust domain (a provider or deployment group), not simply by the number of models. It is optional for the practice example. When a task or policy requires it, the minimum-source and disagreement checks below must pass. {.callout}

Two models may repeat the same unsupported assumption. CWO records which reviews counted, which claims were compared and where the answers differed. The lead decides what the evidence supports. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#problem">Why counting votes is not enough</a><a href="#tested-example">Inspect the actual disagreement test</a>
<a href="#flow">From checked reviews to resolved disagreements</a>
<a href="#claims">Record claims the helper can compare</a>
<a href="#normalization">Claim Normalization</a>
<a href="#domains">Which sources count separately?</a>
<a href="#divergence">When comparable claims disagree</a>
<a href="#guardrails">When comparison must stop the work</a>
<a href="./model-synthesis.html">Model Synthesis</a>
<a href="./malpractice-sabotage.html">Return Guardrails</a>
<a href="./reference.html#deep-dives">Reference Index</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="problem">

## Why counting votes is not enough

The lead is usually the coordinating Codex agent. It may accept routine results only within your granted authority. Decisions reserved to you, or requiring human adjudication under the task or policy, stay with a human. The agent can prepare evidence and record that decision; it cannot approve it for you.

Different providers or deployments may catch different issues, but they can also share training data, assumptions and prompt biases. Agreement may repeat a common mistake rather than confirm a fact.

The comparison report shows the included and excluded reviews, comparable claims and disagreements between trust domains. The lead must resolve those disagreements; the report is not a release approval.

<div class="callout">
<strong>Simple rule:</strong>
agreement can reduce uncertainty, but it never becomes
validation by itself.
</div>
<div class="callout">
<strong>Security boundary:</strong>
Consensus compares evidence across documented provider trust
domains; it does not establish security or replace human
adjudication. See the public
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/references/security-threat-model.md">threat model</a>
for attacker assumptions and the
<a href="https://github.com/gprocunier/complex-work-orchestration/blob/main/SECURITY.md">security policy</a>
for responsible disclosure.
</div>
</section>
<section id="tested-example">

## Two reviews disagree about encryption. What happens next?

**Existing component test · authored inputs, not live model quotations.** The repository fixture supplies accepted input records claiming AES-256-GCM and AES-128-CBC for the same cipher setting. No actual configuration or provider response is established. These are different settings, not alternative spellings of the same setting.

The real helper retains both values, their supplied sources and synthetic evidence, reports the conflict and returns an escalation recommendation. With structured comparison required, the enclosing synthesis result is blocked. The lead still needs to inspect the implementation to establish which claim is correct; the test does not perform that investigation.

[Inspect the disagreement test](https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/tests/test_zero_trust_consensus.py#L78-L102) and [the comparison implementation](https://github.com/gprocunier/complex-work-orchestration/blob/8e05b6cce4c4cf89325112f019fdd8c69a28ecff/scripts/cwo_core/synthesis.py#L719-L872). The neighboring test checks that matching claims produce an informational result, never a validated status. Other disagreements may stay below the escalation threshold; divergence does not always block synthesis.

For an advisory comparison, run `python3 scripts/evaluate_synthesis.py --inputs critic-inputs.json --candidate CANDIDATE --scope SCOPE --zero-trust-required` over saved critic evaluations and their explicit claims. Pass `--route` with the JSON from `route_work.py --json` to carry the route’s consensus requirement. An embedding host can call `evaluate_synthesis_inputs(..., zero_trust_required=True)` directly. The report informs the lead’s decision. [Input list format](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/zero-trust-consensus.md).

**When it is required:** route output sets `zero_trust_consensus_required=true` when the task asks for zero-trust consensus, cross-domain divergence handling, independent trust domains or agreement-not-proof review. Security-sensitive review work, such as authentication, TLS, cryptography, supply chain, privilege boundaries, concurrency or network configuration, can also require it when the request is implementation, architecture, review, contractor or synthesis work.

</section>

<section id="flow">

## From checked reviews to resolved disagreements

~~~{=html}
<!-- diagram:zero-trust-consensus -->
            <figure class="flowchart">
              <picture>
                <source media="(max-width: 40rem)" srcset="./diagrams/zero-trust-consensus-narrow.svg" width="320" height="880">
                <img src="./diagrams/zero-trust-consensus.svg" width="680" height="520" alt="Compare explicit claims flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Check each review, group accepted inputs by trust domain, compare matching claim fields and report agreement and disagreement. The lead resolves material differences; agreement is not proof of correctness.</figcaption>
            </figure>
            <!-- /diagram:zero-trust-consensus -->
~~~

<ol class="sr-only">
<li>Check each review’s evidence and permitted actions first.</li>
<li>Only reviews eligible to support the decision directly, with known provider or deployment groups, count toward the source minimum.</li>
<li>CWO compares explicit structured claims.</li>
<li>The report shows divergence, exclusions, and weakness-pattern hints.</li>
<li>The architect resolves what affects implementation.</li>
</ol>
</section>

<section id="claims">

## Record claims the helper can compare

CWO does not infer security claims from fluent prose. The synthesis input must carry explicit `zero_trust_claims` with stable claim IDs, categories, keys, values, claim types, and evidence. This keeps the comparison deterministic and reviewable. The claim type is one of `factual`, `design_judgment` or `security_assertion`.

<pre data-language="json" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-d6f50f15d04b4a1d">{</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "claim_id"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"auth:jwt_algorithms"</span><span class="shiki-style-d6f50f15d04b4a1d">,</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "category"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"auth"</span><span class="shiki-style-d6f50f15d04b4a1d">,</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "key"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"jwt_algorithms"</span><span class="shiki-style-d6f50f15d04b4a1d">,</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "value"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"RS256 only"</span><span class="shiki-style-d6f50f15d04b4a1d">,</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "claim_type"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"security_assertion"</span><span class="shiki-style-d6f50f15d04b4a1d">,</span></span>
<span class="line"><span class="shiki-style-140a21b5d2a01208">  "evidence"</span><span class="shiki-style-d6f50f15d04b4a1d">: </span><span class="shiki-style-fccf53bf0d08ec6a">"Reviewer cited the configured allow-list."</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">}</span></span></code></pre>

Supported categories live in `policy/zero-trust-consensus-policy.yaml`. The initial set focuses on security-sensitive areas such as cryptography, authentication, network behavior, dependencies, concurrency, data handling, privilege boundaries, and supply chain concerns. Each category carries a weight (cryptography is highest) that feeds the divergence score.

</section>

<section id="normalization">

## What comparison normalizes, and what it does not prove

Current comparison lowercases values and normalizes whitespace. It also removes some separator differences in short technical identifiers, so AES-256-GCM and aes256gcm can match. Version-like values such as TLS-1.2 and TLS-1.3 remain different.

Lowercasing can collapse case-sensitive paths or configuration values. Inspect their original values separately; normalized equality is not semantic validation. Before comparing claims with the same ID, reconcile their category, key and claim type. Claims under one ID that differ in any of them are reported as unresolved and block required consensus, and the divergence score uses the highest category weight in the group, so input order cannot lower it. This helper is not a schema-consistency or truth check.

</section>

<section id="domains">

## Which sources count separately?

Adding a second model at the same local endpoint does not automatically add another counted domain. The default aliases group local/OpenShift inputs together; same-provider cloud models also do not establish separate provider domains. Codex is aliased to OpenAI, so a Codex review and a [ChatGPT Pro desktop review](./external-contracting.html#chatgpt-pro) count as one domain. A Claude critic and a Gemini critic map to separate families. Eligible returns count under the same primary synthesis rules. Astra and ChatGPT Pro share the OpenAI family with Sol. A return without a matching dispatch record, or with labels that disagree with it, is excluded. Distinct domains are a source-accounting rule, not measured statistical independence.

A **trust domain** groups reviews that share a provider or deployment boundary. CWO uses it for source counting, not as a quality score or proof of statistical independence. It takes the domain from the recorded dispatch for each return: the executor named in that record maps to a provider family through the registries. Provider labels on the return are only compared with it, and a disagreement excludes the return. Unbound returns, unknown provenance and non-primary returns do not count toward the independent-domain minimum. A return is left out of the comparison only for a reason that can be read: when its binding, provenance or local critic evidence cannot be read or conflicts, any claims it carries stay unresolved and block a required comparison, whether the return is internal or external.

For an operator-authorized comparison, the configured controller runs under a separate Unix account and reads the original dispatch, captured reply and evaluation records it holds. The operator approves the exact panel, candidate and scope. The lead requests the comparison with `python3 scripts/evaluate_synthesis.py --protected-review REVIEW_REFERENCE`. Workspace file imports stay advisory, and copying or hashing them cannot establish protected custody. Get the report from the controller when that provenance matters. [Protected review procedure](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/zero-trust-consensus.md).

For managed internal Codex critic and peer review, prepare the request with the original whole-route workload before handing it to the embedding host. The critic uses the exact prompt. For peer review, size the exact received return as a JSON string with `ensure_ascii=False` and include an input allowance for the generated wrapper. The embedding host applies the recorded bounds and captures the actual result. [Protected review preparation reference](https://github.com/gprocunier/complex-work-orchestration/blob/main/references/zero-trust-consensus.md).

<div class="reference-table compact" role="table" aria-label="Trust-domain handling">
<div role="row">
<span role="cell">Counts</span>
<span role="cell">Accepted primary synthesis inputs with known trust domains.</span>
</div>
<div role="row">
<span role="cell">Excluded</span>
<span role="cell">Boundary-tainted, rejected, quarantined, process-held, salvage-only, partial-only, open-risk, unknown and missing returns, plus unbound returns and returns with unknown or conflicting provenance.</span>
</div>
<div role="row">
<span role="cell">Minimum</span>
<span role="cell">Two independent trust domains by default.</span>
</div>
</div>

~~~{=html}
<!-- diagram:source-count-groups -->
            <figure id="source-count-groups" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/source-count-groups-narrow.svg" width="360" height="1400">
                <img src="./diagrams/source-count-groups.svg" width="1020" height="930" alt="Count source groups, not model names flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative source accounting, not measured statistical independence or a provider ranking. Two eligible models from provider A count as one group; eligible local/OpenShift aliases share a default group. Only known, bound, eligible primary inputs count. When required, enough groups allow the explicitly invoked claim comparison (not a truth verdict or permission to act). Exact exclusions remain below.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>Evaluate each record before counting sources. The examples here are hypothetical eligible records, not a claim about any completed review campaign.</li><li>Two accepted primary models from the same provider count as one provider group under the default rules. Eligible local/OpenShift endpoint aliases also share one default group, even when the model names differ.</li><li>Returns without a matching dispatch record, with unknown provenance or with provider labels that disagree with the record, and non-primary or held inputs, do not count. The text below retains the exact exclusions.</li><li>Count the remaining eligible groups. The default minimum is two. When structured comparison is required, explicitly invoke the helper with sufficient eligible inputs and comparable claims. Passing the source-count requirement proves neither truth, statistical independence nor authority to act.</li></ul></details>
            <!-- /diagram:source-count-groups -->
~~~

</section>

<section id="divergence">

## When comparable claims disagree

CWO matches claims by `claim_id`, or by `category:key` when no ID is supplied. If two counted domains give different normalized values for the same claim, the report records both values, their sources and evidence, and who must resolve the difference. This disagreement is called **divergence**.

The allowed states are intentionally narrow: `informational`, `blocked`, and `divergent`. There is no `validated`, `trusted`, or `confirmed` state.

The divergence score uses the category weights. A score of 20 or more recommends review, 40 or more recommends escalation and 70 or more recommends quarantine. A blocked result recommends `block`; otherwise the action is `none`, `review`, `escalate` or `quarantine`. The resolution authority is the architect.

</section>

<section id="guardrails">

## When comparison must stop the work

<ul class="check-list">
<li>Required zero-trust consensus blocks synthesis if too few independent domains are available.</li>
<li>Required zero-trust consensus blocks synthesis if any claim is unresolved, if no accepted primary input carries explicit claims, or if no claims can be compared across independent domains.</li>
<li>Divergence at the escalation or quarantine threshold blocks turning those findings into implementation work until the lead resolves it.</li>
<li>Weakness-pattern matches are informational unless another gate escalates them.</li>
<li>Excluded inputs remain visible so operators can see what did not count.</li>
<li>Agreement remains evidence, not permission to implement or a proof of correctness.</li>
</ul>

Continue with [Model Synthesis](./model-synthesis.html) for the broader multi-review flow, or [Return Guardrails](./malpractice-sabotage.html) for quarantine, malpractice, sabotage, and provider-policy handling.

</section>
</article></div></div>
