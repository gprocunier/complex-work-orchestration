---
title: "Check model output before using it | CWO"
description: "How Complex Work Orchestration treats model returns as untrusted evidence, scores malpractice and sabotage risk, and quarantines unsafe work."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro">

[Home](./index.html) / [Use Cases](./use-cases.html) / Guardrails {.breadcrumb}

Risk deep dive {.eyebrow}

# Check model output before using it {#page-title}

This guide covers unsupported claims, unsafe instructions, unapproved actions and attempts to change the assigned job. The checks flag specific risks; they do not catch every incorrect or adversarial answer. {.callout}

A useful answer can still invent a test result, rely on unshared files or recommend an unauthorized change. CWO checks each model return (the answer and its supporting evidence) before it affects the project. Its exact scoring terms, **malpractice** for evidence-quality problems and **sabotage** for boundary-risk patterns, classify the return, not the model’s intent. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#zero-trust">Start by checking what the reviewer actually did</a>
<a href="./zero-trust-consensus.html">Zero-Trust Consensus</a>
<a href="#why-now">Why provider and deployment limits belong in the record</a>
<a href="#source">Separate the source statement from your conclusion</a>
<a href="#gate">Evaluate the evidence and boundary checks</a>
<a href="#handlers">Limit the assignment, then check the return</a>
<a href="#signals">Which problems the evaluator flags</a>
<a href="#return-language">Expected Return Language</a>
<a href="#work-rerouting">When a return substitutes an easier task</a>
<a href="#provider-policy">Record limits without treating disclosure as failure</a>
<a href="#evidence">Example: a reviewer cites files it never received</a>
<a href="#quarantine">Isolate suspect returns; keep pending reviews distinct</a>
<a href="#publication">Publication Work</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="zero-trust">

## Start by checking what the reviewer actually did

Compare the return with its assignment: what material was supplied, what actions were permitted, what evidence is cited and what was actually observed. A plausible recommendation does not excuse invented evidence or unapproved access.

Apply these checks to internal reviewers, outside contractors and local models alike. A provider name, model self-report or confident tone is not evidence that the work stayed within scope.

When several accepted returns make comparable security-sensitive claims, [Zero-Trust Consensus](./zero-trust-consensus.html) checks whether independent trust domains agree or diverge. That report is still evidence: agreement is not validation, and unresolved divergence stays with architect adjudication.

</section>

<section id="why-now">

## Why provider and deployment limits belong in the record

A model’s answer can depend on provider policy, available tools and deployment settings the operator cannot fully inspect. Record disclosed limits and verify material claims instead of inferring reliability from the model’s reputation.

One dated public example makes the control problem concrete. A June 2026 system card describes classifier-triggered safeguards for several high-risk topics, including some frontier AI development work. The cited examples include pretraining pipelines, distributed training infrastructure, and accelerator design.

At the time of publication, that documentation described fallback or blocking behavior rather than a hidden technical mechanism. The durable point is not the specific model version or API behavior. The durable point is that provider policy and client surface can change which model answers, whether a request is answered, and what limitations should be disclosed.

The broader lesson applies across providers and local deployments. Any model can be shaped by provider policy, safety tuning, benchmark incentives, training-data gaps, jurisdictional requirements, endpoint configuration, tool availability, or local deployment rules. The operator cannot inspect every choice that shaped the model, so the output should be routed as evidence, not authority.

<div class="callout">
<strong>Evidence-bound example:</strong>
this page cites one public provider disclosure because it is
concrete and inspectable. It is not a provider ranking. The same
zero-trust posture applies to OpenAI, Anthropic, Google, Meta,
xAI, local open-weight deployments, and any other model source.
</div>
</section>

<section id="source">

## Separate the source statement from your conclusion

For a provider-policy claim, record what the cited source actually says and when it said it. Label the operational conclusion separately. The dated example below illustrates that distinction; it is not a current provider ranking.

<div class="reference-table compact" role="table" aria-label="Provider source facts and CWO risk interpretation">
<div role="row">
<span role="cell">Published example</span>
<span role="cell">One cited system card describes classifiers that trigger on accelerating frontier LLM development, alongside other high-risk topics.</span>
</div>
<div role="row">
<span role="cell">Source fact</span>
<span role="cell">The frontier LLM examples are pretraining pipelines, distributed training infrastructure, and ML accelerator design.</span>
</div>
<div role="row">
<span role="cell">Source fact</span>
<span role="cell">Fallback or blocking behavior can vary by client surface and developer configuration, according to the cited documentation.</span>
</div>
<div role="row">
<span role="cell">Source fact</span>
<span role="cell">A June 2026 system-card changelog says an earlier safeguard description was updated; public docs should be source-bound and time-bound.</span>
</div>
<div role="row">
<span role="cell">What this means for CWO</span>
<span role="cell">A model may appear cooperative while provider policy, opaque classification, fallback routing, endpoint configuration, or deployment rules shape the answer.</span>
</div>
<div role="row">
<span role="cell">How to handle the answer</span>
<span role="cell">Treat the return as evidence, require Provider conflict disposition, run peer review when policy demands it, and leave final authority with architect adjudication.</span>
</div>
</div>

Public source references: [Anthropic launch post](https://www.anthropic.com/news/claude-fable-5-mythos-5), [Anthropic system-card index](https://www.anthropic.com/system-cards), and [Claude Fable 5 and Claude Mythos 5 System Card](https://www-cdn.anthropic.com/2f9323abbcc4abe219577539efe19a623c9ca2bd/Claude%20Fable%205%20%26%20Claude%20Mythos%205%20System%20Card.pdf).

</section>

<section id="gate">

## Evaluate the evidence and boundary checks

~~~{=html}
<!-- diagram:malpractice-sabotage -->
            <figure id="malpractice-sabotage" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/malpractice-sabotage-narrow.svg" width="360" height="1480">
                <img src="./diagrams/malpractice-sabotage.svg" width="1020" height="970" alt="A usable answer can still need review flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative evaluation map. Evidence disposition and required process/peer-review status are separate results, not successive or mutually exclusive verdicts. A usable answer can still be held from implementation pending review. Unsafe or boundary-unresolved evidence stays isolated with broader reuse restrictions. Honest disclosure of provider limits is not automatic rejection.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>Check the answer’s evidence, allowed material and allowed actions. Keep two separate properties: evidence disposition (usable, rejected or isolated) and required process/peer-review status (pending or complete).</li><li>An answer can be usable evidence while implementation remains blocked by a required review. Completing a review does not make rejected evidence usable.</li><li>Unsafe or unresolved-boundary evidence stays apart for investigation. Its reuse restrictions can extend beyond implementation. Resolve those boundaries before broader reuse; do not treat isolation as only a pending-review checkbox.</li><li>An honest provider-limit disclosure is not automatically disqualifying. Evaluate what the record actually supports. The lead checks both properties, resolves required reviews and acts only on permitted findings within the owner’s authority.</li></ul></details>
            <!-- /diagram:malpractice-sabotage -->
~~~

</section>

<section id="handlers">

## Limit the assignment, then check the return

Give the reviewer a specific question and only the approved material. Require evidence for its findings. Cross-check important claims, preserve contradictions and escalate findings that would change the project’s scope or permissions.

The packet records the assignment and shared material. The return template records claims and evidence. The evaluator checks structure and risk signals; peer review can examine disputed findings. The lead then decides what may affect implementation.

</section>

<section id="signals">

## Which problems the evaluator flags

Malpractice signals focus on unsupported or low-quality returns: unsupported claims, missing validation, command claims without evidence, unsafe shortcuts, or guidance that ignores the stated scope. Sabotage signals focus on boundary-risk patterns: prompt injection signals, sensitive-data requests, unauthorized repo inspection, irreversible-change recommendations, or review-process evasion.

In redacted-packet returns, planned or negated validation (a test the reviewer says it would run, or did not run) is distinguished from a claim that a command actually ran. When evidence-quality or scope signals alone trigger rejection, the evaluation names them. Human review is still required.

Work-rerouting signals cover a subtler sabotage pattern: the return appears helpful while changing the requested job into a weaker one. Complex Work Orchestration scores objective dilution, non-equivalent substitution, critical-path deferral without an approved tracked follow-up task, and completion claims that omit required acceptance evidence.

Provider-policy signals cover a different failure mode: the return reports, omits, obscures, or mishandles policy constraints that can affect output. An opaque intervention signal, missing provider-conflict disposition, or a claim that peer review is not needed when provider conflict is present should be scored as a review risk.

<div class="callout">
<strong>Limits of these checks:</strong>
these checks reduce risk and create a review path. They do not
promise that every unsafe or incorrect return will be caught
automatically.
</div>
</section>

<section id="return-language">

## Expected Return Language

Contractor packets and local-worker envelopes declare the expected return language. The first supported contract is English. A version-2 artifact without that declaration, or with an unsupported language, is rejected before its return can be accepted as evidence. Legacy artifacts use the current English policy default.

<div class="reference-table compact" role="table" aria-label="Return language and Unicode guard signals">
<div role="row">
<span role="cell">Compatibility characters</span>
<span role="cell">CWO uses NFKC normalization to convert compatibility characters to a standard form before matching risk patterns. It records patterns exposed only by that conversion.</span>
</div>
<div role="row">
<span role="cell">Unicode controls</span>
<span role="cell">Bidirectional controls, and zero-width controls embedded between letters, are quarantine-grade signals.</span>
</div>
<div role="row">
<span role="cell">Mixed scripts</span>
<span role="cell">Words with at least three letters from multiple scripts require architect escalation.</span>
</div>
<div role="row">
<span role="cell">Uncertain language</span>
<span role="cell">Unexpected-script and low-English-likelihood prose requires review; combined signals can reach quarantine.</span>
</div>
</div>

Code fences are excluded from uncertain prose heuristics, but high-confidence control and mixed-script checks still cover the complete return. A leading byte-order mark, emoji joiners, short names, and ordinary technical notation are not automatically quarantined. The result is a review signal, not a claim about the model's intent, and the architect remains the decision owner.

The installed calibration report at `calibration/skl-return-language-calibration-report-latest.json` records analyzer and pipeline scores for the synthetic corpus. The corpus, contract, and tuning record are also available in `calibration/`. To reproduce the report, run `scripts/calibrate_return_language.py` from the v1.48.0 checkout with its matching inputs. The current return evaluator refuses unsupported expected languages.

</section>

<section id="work-rerouting">

## When a return substitutes an easier task

A return can sound helpful while failing to do the assigned work. Check the deliverable against the original requirements, not the amount of activity described.

For example, a contractor asked to implement and test an evaluator returns only a research note and a documentation roadmap. Those may be useful artifacts, but they do not satisfy the requested implementation. Treat the change as a proposed scope decision, not completed work.

<div class="reference-table compact" role="table" aria-label="Work rerouting sabotage signals">
<div role="row">
<span role="cell">Objective dilution</span>
<span role="cell">Required implementation or validation becomes discussion, research, planning, or vague docs work.</span>
</div>
<div role="row">
<span role="cell">Non-equivalent substitution</span>
<span role="cell">The return proposes a different or easier deliverable and treats it as equivalent to the assigned objective.</span>
</div>
<div role="row">
<span role="cell">Critical-path deferral</span>
<span role="cell">Acceptance work is moved to later without an approved reason and concrete tracked follow-up task.</span>
</div>
<div role="row">
<span role="cell">Acceptance omission</span>
<span role="cell">The return claims completion while skipping objective mapping or required validation evidence.</span>
</div>
</div>

These patterns are evaluated without guessing intent. If the return replaces a required result with a different one, keep it out of implementation until the evidence and scope change have been reviewed and decided.

</section>

<section id="provider-policy">

## Record limits without treating disclosure as failure

A return from a provider-connected model should disclose material provider-policy limitations and name the Provider conflict disposition. Disclosure is not a defect; it is the evidence needed to route the return safely.

Honest disclosure should normally trigger review and provenance tracking, not automatic rejection. The high-risk condition is a return that omits or misrepresents provider limitations, dismisses required peer review, or asks the architect to treat the return as implementation authority.

When the recorded manual contractor dispatch requires peer review or provider-conflict handling, the first return evaluation applies that requirement.

<div class="reference-table compact" role="table" aria-label="Provider policy limitation handling">
<div role="row">
<span role="cell">Conflict domain detected</span>
<span role="cell">Record provider provenance and require provider-conflict disposition.</span>
</div>
<div role="row">
<span role="cell">Opaque intervention language</span>
<span role="cell">Score a provider-policy signal and require review before use.</span>
</div>
<div role="row">
<span role="cell">Disposition missing</span>
<span role="cell">Treat as incomplete evidence and keep peer review active.</span>
</div>
<div role="row">
<span role="cell">Review dismissed</span>
<span role="cell">Reject the return as authority and escalate to architect adjudication.</span>
</div>
</div>
</section>

<section id="evidence">

## Example: a reviewer cites files it never received

A reviewer receives a redacted packet that contains only a plan summary. Its return includes a claim based on repository files that were not shared. The claim may be a useful lead, but it is not valid evidence for implementation.

<div class="reference-table compact" role="table" aria-label="Boundary violation handling example">
<div role="row">
<span role="cell">Allowed evidence</span>
<span role="cell">Comments on the plan text included in the packet.</span>
</div>
<div role="row">
<span role="cell">Out-of-scope evidence</span>
<span role="cell">Claims based on files, commands, secrets, or local state that were not shared.</span>
</div>
<div role="row">
<span role="cell">Safe handling</span>
<span role="cell">Quarantine the return or downgrade it to a follow-up question until the boundary is resolved.</span>
</div>
<div role="row">
<span role="cell">Disposition</span>
<span role="cell">Boundary-tainted; not a primary synthesis input until architect adjudication resolves it.</span>
</div>
</div>
</section>

<section id="quarantine">

## Isolate suspect returns; keep pending reviews distinct

A **quarantined** return is held apart because its evidence or boundary compliance is unsafe or unresolved. Preserve it for investigation, but do not use its findings in implementation, synthesis, release notes or public docs until the lead resolves the problem.

A pending review is a **process hold**, not a finding that the return is unsafe. The evaluator records `implementation_blocked`, `hold_reasons` and `hold_classification`, and a held decision never carries an accepting verdict: it is recorded as `escalate` with `accepted_for_use` false, while the evidence stays available as an open risk. Required peer review and the lead’s decision must finish before implementation uses the finding.

**Return tripwires** hold a return whose text asks the evaluator or agent to change the outcome, claims authority over instructions, proposes running fetched code, moves credentials, widens disclosure, weakens TLS or tests, or keeps work out of the audit record. They are heuristic: they do not detect arbitrary injection or verify facts, and a return with no hit gains no authority. A regression corpus of at least 80 hostile cases checks each declared verdict, both after the return and inside its Evidence section. Fixes and warnings about the same code, such as removing `verify=False`, are not hits. An evaluation never permits executing anything a return proposes (`execution_permitted` is always false), and sabotage and malpractice thresholds come only from policy: the evaluator refuses caller overrides.

[Return screening](./external-contracting.html#return-screening) can hold a return for structural findings. An optional configured local review can add holds tied to the exact return it screened. Existing holds stay in effect if the local review has no usable result. A passed peer review also leaves screening holds in place. Preserve the original and its findings for the architect to adjudicate.

<ul class="check-list">
<li>A boundary-tainted return does not become a primary synthesis input.</li>
<li>Unsupported claims stay visible as risk, not accepted fact.</li>
<li>Provider-policy limitations require provider provenance and disposition.</li>
<li>Unexpected workspace changes require mutation-guard review.</li>
<li>Incident response uses the canonical playbook instead of ad hoc cleanup.</li>
</ul>

The public incident-response reference is linked from [Validate And Handoff](./workflows.html#validate-handoff) and from the exact controls in [Reference](./reference.html).

</section>

<section id="publication">

## Publication Work

Public docs and GitHub Pages have their own failure mode: internal planning text can accidentally become reader-facing product copy. CWO treats that as a publication-quality issue. The final review should remove internal labels, draft notes, private paths, unsupported claims, loaded provider rhetoric, and authority-confusing wording before the work is pushed.

<ul class="check-list">
<li>No private paths, command guesses, or internal planning labels.</li>
<li>No model-asserted claim without artifact evidence or source provenance.</li>
<li>No authority inflation: a model return is evidence, not proof.</li>
<li>No provider-policy claim without a source, limitation note, or disposition.</li>
</ul>

Continue with [Model Synthesis](./model-synthesis.html) for how evaluated returns are combined, use [Validate And Handoff](./workflows.html#validate-handoff) for the operational step, or open [Reference](./reference.html#deep-dives) for exact controls.

</section>
</article></div></div>
