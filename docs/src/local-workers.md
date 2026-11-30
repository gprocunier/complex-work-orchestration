---
title: "Review with a local model | CWO"
description: "Send a screened review request from Codex to a configured local vLLM endpoint: opt-in, endpoint configuration, workload admission, bounded dispatch, reply evaluation and audit."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Local review {.eyebrow}

# Put your local models to work on the same project {#page-title}

Use a local or private model endpoint (a server that receives your model requests) for a focused review question. vLLM is one way to serve that model. This optional route does not make your ordinary cloud-agent session offline. Verify the actual endpoint and the material it may receive before sending a request. {.callout}

A local reviewer can check a command, code change or design alongside your cloud agent. CWO sends the screened request to the vLLM endpoint you configure, after the original workload has been admitted, and evaluates the captured reply. An eligible local finding can support the project decision directly. It is primary evidence. It is not the primary architect, automatic acceptance or permission to edit. {.lede}

Opt into local inference, select a profile and configure the endpoint URL, model and key file. Dispatch stays off until an endpoint is configured: with no endpoint, or without `--execute-local`, CWO sends nothing. See [how local and cloud findings are combined](./model-synthesis.html). For cloud critics and the [ChatGPT Pro desktop review](./external-contracting.html#chatgpt-pro), see [Outside Review](./external-contracting.html).

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#review-sequence">Local-review sequence</a><a href="#invoke-codex">Ask for a specific local review</a>
<a href="#coach-opt-in">Confirm local dispatch and review requirements</a>
<a href="#openshift-ai">Choose an endpoint and model profile</a>
<a href="#endpoint-config">Endpoint Configuration</a>
<a href="#dispatch-envelope">Prepare the request without calling the model (optional)</a>
<a href="#endpoint-safety">Endpoint Safety</a>
<a href="#execute-local">Make the approved model call</a>
<a href="#evaluate">Check the answer and record what may be used</a>
<a href="./workflows.html#optional-lanes">Guided Workflow</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="review-sequence">

## From an approved question to an accepted finding

<ol><li>Choose a focused question, allowed material and an approved endpoint profile, and opt in with <code>--local-ok</code>.</li><li>Configure the endpoint: base URL, model name and a private key file (or the profile’s API-key environment variable).</li><li>Stage the original workload admission. This writes a host record and makes no model call.</li><li>Send the admitted request with <code>--execute-local</code>. CWO redacts known secret patterns, screens the exact HTTP request, reserves capacity and posts one bounded request.</li><li>CWO evaluates a usable captured reply as advisory evidence and links the request, return digest and evaluation in the host audit.</li><li>Check the saved dispatch result and workspace comparison, then record the lead’s decision.</li></ol>

Generic OpenAI-compatible profiles and hardened exact-model profiles have different checks. Select the required profile deliberately; a configured model name does not prove which model weights the server actually runs. [Inspect the existing component tests](./use-cases.html#local-review-checks).

</section><section id="invoke-codex">

## Ask for a specific local review

Ask Codex to size the task and propose the local-model route. If you have not already opted in, the coach asks before preparing a dispatch. The task and its evidence still need a Beads record.

~~~{=html}
<!-- diagram:local-workers -->
            <figure id="local-workers" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/local-workers-narrow.svg" width="360" height="2360">
                <img src="./diagrams/local-workers.svg" width="1020" height="960" alt="From an approved local question to a checked answer flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative procedure (not a new endpoint run). Preparation makes no model call. Apply the selected profile’s checks before the one approved execution. Retain actual dispatch JSON, check response usability and compare the same attempt’s workspace. Arrows show procedure, not a replacement of the evaluator’s original inputs. Failed checks, an unusable answer or unexpected file changes require investigation.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>Approve the question, allowed material, local inference and configured endpoint/profile. Prepare and inspect the request without calling a model. Apply the selected profile’s safety checks; hardened exact-model checks are conditional on that profile, not universal.</li><li>Only after those checks pass, make one approved model call and save its actual dispatch JSON. Preparation output is not that result. Confirm that the response contains a usable answer; a configured model name alone does not attest the server’s weights.</li><li>Compare the workspace against the saved baseline for the same attempt. Retain the matching mutation report. Failed checks, an unusable answer or unexpected mutations stop this path for investigation; do not silently proceed to normalization.</li><li>The normalizer receives the raw answer and mutation report. The evaluator instead receives the raw answer, actual dispatch JSON and matching mutation report; the normalized bundle is not a substitute for those inputs.</li><li>The lead checks the evaluation and any required reviews, then records what may be used within the granted scope. Keep the selectable commands below for the complete transaction.</li></ul></details>
            <!-- /diagram:local-workers -->
~~~

<pre data-language="text" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span>/plan Use $complex-work-orchestration prompt coach:</span></span>
<span class="line"><span>OpenShift AI vLLM local review of README command examples.</span></span></code></pre>

<div class="callout">
<strong>Default posture:</strong>
If the user mentions local workers but has not opted in, the
coach keeps local-worker dispatch disabled and asks whether local
inference should be used.
</div>
<div class="callout">
<strong>Durable state:</strong> Local-worker tasks still need a
Beads record. The fallback behavior and its limits are covered in
<a href="./workflows.html#beads-graph">Workflows</a>.
</div>
</section>

<section id="coach-opt-in">

## Confirm local dispatch and review requirements

A short command example, small diff or bounded log excerpt can be a useful local-review task. State what the reviewer should check and what material it may receive. Use deterministic checks directly when they can answer the question without a model.

Choose the local model for demonstrated task fit and data-handling requirements, not merely because it is local. Its answer still needs evaluation and a lead’s decision before implementation.

What Codex may run behind the scenes after explicit opt-in:

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/coach_prompt.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-ok</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --prefer-local</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-profile</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift-ai-vllm</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --requested-role</span><span class="shiki-style-fccf53bf0d08ec6a"> documentation</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "OpenShift AI vLLM local review of README command examples."</span></span></code></pre>

The route should confirm that local-worker dispatch is enabled, that normal Codex workers cannot claim the assignment, and that evaluator plus architect checkpoints remain required before any follow-up implementation.

<details>
<summary><strong>Operator reference: expected route fields</strong></summary>

Advanced operators should see `route=local-worker`, `local_worker_allowed=true`, `local-worker-only`, `no-codex-exec`, evaluator requirement, and architect adjudication requirement.

</details>
</section>

<section id="openshift-ai">

## Choose an endpoint and model profile

The documented OpenShift AI vLLM profile connects CWO to an operator-managed model endpoint. Select it when that endpoint is the approved place to process the review material.

OpenShift AI is not required. The generic OpenAI-compatible profile supports other approved local or private serving stacks. A profile entry is configuration; verify the actual endpoint before using it.

In a restricted or airgapped environment, Codex may be unavailable. CWO can render a prompt and suggested command for OpenCode or a manual operator shell. That rendering is not proof of a working end-to-end integration; verify the exact harness, model and access combination.

<details><summary>Optional model and disconnected-environment catalog</summary>

The executor registry names callable roles. Access profiles describe how each role reaches its model or tool and what it may access. The model-profile table below then selects the model for a role; it does not establish that the model is deployed or qualified.

Use `openshift-ai-vllm` when targeting an OpenShift AI vLLM endpoint, or the generic OpenAI-compatible profile for other serving stacks. The access profile records the env var names CWO may mention; it does not print API keys or endpoint values.

An execution environment assigns roles to tools; an access profile records connection and permission requirements; a model profile names the model for a role. In airgapped OpenCode configurations, these roles include architect, project manager, worker, reviewer and synthesis input. Exact model profiles are in `policy/model-profiles.yaml`.

<table class="data-table">
<caption>RHOAI Model Profile Examples</caption>
<thead>
<tr>
<th scope="col">Role</th>
<th scope="col">Model profile</th>
<th scope="col">Use</th>
</tr>
</thead>
<tbody>
<tr>
<th scope="row">Worker</th>
<td><code>rhoai-worker-qwen2-5-coder-32b-fp8</code></td>
<td>Code-oriented review, test triage, and bounded patch planning.</td>
</tr>
<tr>
<th scope="row">Secure review</th>
<td><code>rhoai-secure-review-qwen3-6-35b-a3b-nvfp4</code></td>
<td>Local read-only security, peer-review, and malpractice screening evidence.</td>
</tr>
<tr>
<th scope="row">Synthesis input</th>
<td><code>rhoai-synthesis-qwen3-5-122b-a10b-nvfp4</code></td>
<td>Independent local counter-review for synthesis, with CWO retaining adjudication.</td>
</tr>
<tr>
<th scope="row">Large-cluster enterprise architecture</th>
<td>
<ul class="matrix-list">
<li><code>rhoai-architect-nemotron-3-ultra-550b-a55b-fp8</code></li>
<li><code>rhoai-architect-glm-5-2-fp8</code></li>
</ul>
</td>
<td>Use for larger disconnected planning candidates after a benchmark gate.</td>
</tr>
<tr>
<th scope="row">Multimodal review</th>
<td><code>rhoai-reviewer-llama-4-maverick-17b-128e-fp8</code></td>
<td>Visual or mixed-modal review evidence when the harness and endpoint safely support it.</td>
</tr>
</tbody>
</table>
<div class="callout">

The registry’s `airgapped-rhoai` configuration is a starting example, not qualification of your endpoint. Verify the deployed model and representative task before use. Benchmark larger Nemotron or GLM architecture profiles on enterprise-scale OpenShift AI clusters before promotion: record GPU topology, P2P/NCCL communication, exact vLLM flags, endpoint smoke tests, representative CWO tasks, evaluator scores and the lead’s decision.

</div>
</details>

Codex may run the route helper behind the scenes. Use it directly only for advanced automation or troubleshooting:

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/route_work.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-ok</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --prefer-local</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-profile</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift-ai-vllm</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --requested-role</span><span class="shiki-style-fccf53bf0d08ec6a"> documentation</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "Documentation review for the public README examples."</span></span></code></pre>

</section>

<section id="endpoint-config">

## Endpoint Configuration

A local call needs three values: the endpoint base URL, the model name and an API key. Pass them per call with `--local-base-url`, `--local-model` and `--local-api-key-file`, or set the environment variables the selected profile names. A key-file option takes precedence over the inherited environment value. Use a private regular file (for example mode `0600`) holding one ASCII token, in a directory owned by your account that no group or other user can write.

Keep endpoint values in an operator-owned shell file outside the repository. The access profile registry is policy only; it should contain environment variable names, not URLs, API keys, tokens, or route-specific secrets.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">mkdir</span><span class="shiki-style-ab138001542cb31f"> -p</span><span class="shiki-style-fccf53bf0d08ec6a"> ~/.config/cwo</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">chmod</span><span class="shiki-style-ab138001542cb31f"> 700</span><span class="shiki-style-fccf53bf0d08ec6a"> ~/.config/cwo</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">$EDITOR </span><span class="shiki-style-a694eb0da6a49aaf">~</span><span class="shiki-style-d6f50f15d04b4a1d">/.config/cwo/vllm-endpoints.env</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">chmod</span><span class="shiki-style-ab138001542cb31f"> 600</span><span class="shiki-style-fccf53bf0d08ec6a"> ~/.config/cwo/vllm-endpoints.env</span></span></code></pre>

Use stable model aliases where possible so routing does not change when the serving backend changes.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_BASE_URL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"https://vllm.example.internal"</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_MODEL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"rhoai/workerbee"</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_API_KEY</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"..."</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_GLM_5_2_BF16_BASE_URL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"https://glm-route.example.internal"</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_GLM_5_2_BF16_MODEL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"glm-5.2-bf16-128k"</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_BASE_URL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"https://glm-256k-route.example.internal"</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_MODEL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"glm-5.2-bf16-256k"</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-bde5e9eefcce270a"># Optional for private route trust.</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_CA_BUNDLE</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-d6f50f15d04b4a1d">$HOME</span><span class="shiki-style-fccf53bf0d08ec6a">/.config/cwo/rhoai-ca.pem"</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-bde5e9eefcce270a"># Lab-only escape hatches when the endpoint route cannot yet be validated.</span></span>
<span class="line"><span class="shiki-style-bde5e9eefcce270a"># export CWO_OPENSHIFT_AI_GLM_5_2_BF16_TLS_VERIFY=false</span></span>
<span class="line"><span class="shiki-style-bde5e9eefcce270a"># export CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_TLS_VERIFY=false</span></span></code></pre>

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-ab138001542cb31f">source</span><span class="shiki-style-fccf53bf0d08ec6a"> ~/.config/cwo/vllm-endpoints.env</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-vllm</span><span class="shiki-style-ab138001542cb31f"> --require-configured</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-glm-bf16</span><span class="shiki-style-ab138001542cb31f"> --require-configured</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-glm-bf16-256k</span><span class="shiki-style-ab138001542cb31f"> --require-configured</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">curl</span><span class="shiki-style-ab138001542cb31f"> -sS</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_OPENSHIFT_AI_VLLM_BASE_URL</span><span class="shiki-style-fccf53bf0d08ec6a">/v1/models"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  -H</span><span class="shiki-style-fccf53bf0d08ec6a"> "Authorization: Bearer </span><span class="shiki-style-d6f50f15d04b4a1d">$CWO_OPENSHIFT_AI_VLLM_API_KEY</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span></code></pre>

The source access registry lives at `policy/access-profiles.yaml`. The installed skill copy lives under the Codex skills directory. After changing an access profile, reinstall the skill and rerun the readiness check.

The older `rhoai-glm-bf16` profile and the independently configured `rhoai-glm-bf16-256k` profile remain `offline` by default. The 256K profile requires its dedicated base-URL environment variable. An operator must verify the route and deliberately change its policy status before normal execution. Any offline profile fails closed unless an operator supplies the explicit waiver and reason.

</section>

<section id="dispatch-envelope">

## Prepare the request without calling the model (optional)

Before the first real call, or when troubleshooting a profile, you can inspect what CWO would send. Without `--execute-local`, dispatch writes a **local envelope**: a request record containing the selected profile, environment-variable names, readiness flags and the bounded prompt. It contains neither API-key values nor endpoint URLs, and no endpoint call occurs.

The envelope is not the working path. To send the request, configure the endpoint, stage the original workload admission and execute. [Admit and send the request](#execute-local).

For a managed expert review, pass the assigned `--bead`. In the task text or `--file`, retain the `Expert profile: experts/<profile>.md` line and include one `Review input [input name]: concrete evidence` line per declared input. Dispatch refuses an incomplete managed request before preparing or sending it.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_BASE_URL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"https://vllm.example.internal"</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">export</span><span class="shiki-style-d6f50f15d04b4a1d"> CWO_OPENSHIFT_AI_VLLM_MODEL</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"vllm-local"</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/dispatch_work.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-ok</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --prefer-local</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-profile</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift-ai-vllm</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --dispatch-id</span><span class="shiki-style-fccf53bf0d08ec6a"> dispatch-example</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> example</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">  "Summarize docs-review risks."</span></span></code></pre>

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-vllm</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-vllm</span><span class="shiki-style-ab138001542cb31f"> --require-configured</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/render_access_profile_status.py</span><span class="shiki-style-ab138001542cb31f"> --profile</span><span class="shiki-style-fccf53bf0d08ec6a"> rhoai-glm-bf16-256k</span><span class="shiki-style-ab138001542cb31f"> --require-configured</span></span></code></pre>

The hardened GLM profile requires exact model `glm-5.2-bf16-256k` and checks `/v1/models` before posting to `/v1/chat/completions`. Keep this profile offline until the operator has verified its route. Its executing example is in [the model-call step](#execute-local), after endpoint safety checks.

Verify and enable the intended route before execution; a configured profile alone does not establish availability.

</section>

<section id="endpoint-safety">

## Endpoint Safety

Before sending a local review request, CWO redacts recognizable sensitive text and screens the exact HTTP request: method, URL, non-authentication headers and body. The body uses the same sensitive-content checks as a manual export, including recognizable addresses, international phone numbers, payment-card numbers and encoded secrets. A finding stops the request before transport. Inspect the material for sensitive details the checks may miss.

The local dispatcher rechecks the request against the selected executor, restricts the destination and disables proxy/redirect routing. Hardened profiles also require an exact model preflight and a usable final-response contract, separating reasoning from the returned answer. These checks are profile-specific; a generic OpenAI-compatible profile is not proof of the same hardening or of live endpoint qualification.

Execution is fail-closed: a failed check prevents the call. Before `--execute-local` sends a request, CWO validates the endpoint URL, disables proxy use, blocks redirects, and checks that the host resolves only to loopback, RFC1918 private, or RFC4193 local IPv6 addresses.

The URL must not contain credentials. Plain HTTP is allowed only for loopback endpoints such as `127.0.0.1` or `::1`; private network endpoints should use HTTPS. Hostnames that fail DNS, resolve to public addresses, or mix private and public addresses are rejected before any POST occurs.

API keys come from the private key file or from an allowlisted environment variable name. The built-in names are `CWO_OPENSHIFT_AI_VLLM_API_KEY`, `CWO_LOCAL_OPENAI_API_KEY`, `LOCAL_OPENAI_API_KEY`, `LOCAL_VLLM_API_KEY`, and `VLLM_API_KEY`. Key values stay out of the dispatch envelope and host records; reservations bind the authorization header by digest.

</section>

<section id="execute-local">

## Make the approved model call

The working path has two commands with the same workload and local options. The first stages the original host **workload admission** without a model call. The second, with `--execute-local`, sends the request only when that original admission record, the same exact request and usable capacity in the original ledger are all present. A missing admission, a changed destination or configuration, or a replay is refused before transport.

Build the workload JSON from the original sized route input. Set `route_input` to that full input, `node_id` to the approved node, and `node_attempts` to its required prior attempt IDs. For an initial node, set `node_attempts` to `{}`. Set `WORKLOAD_FILE`, `VLLM_BASE_URL`, `VLLM_MODEL`, `VLLM_KEY_FILE` and `VLLM_MAX_TOKENS` for the approved workload. Keep the result files private.

<ul class="check-list">
<li><strong>Screened and redacted:</strong> the exact request is redacted and screened as described under <a href="#endpoint-safety">Endpoint Safety</a> before name resolution or HTTP.</li>
<li><strong>Reserved before sending:</strong> CWO records durable workload and HTTP reservations before the POST. A crash, local timeout or unknown remote result keeps the reservation charged; it does not prove the remote work stopped.</li>
<li><strong>Bounded request:</strong> the prompt must fit the profile’s input limit, the output is capped by the admitted <code>max_tokens</code>, and the timeout cannot exceed the remaining runtime or admission lifetime.</li>
<li><strong>Checked response:</strong> CWO validates the reply payload, rejects unsafe content and extracts the usable final answer. Profiles with a thinking parser strip raw reasoning from it. If the evaluation recommends quarantine, the content is withheld and the result is marked unusable.</li>
<li><strong>Evaluated and audited:</strong> a usable result carries the captured return digest and CWO’s advisory evaluation, recorded with a pending peer-review hold. The host records link the admission, the dispatch, the received return and its evaluation. API-key values are not written to the audit or the ledger.</li>
</ul>

Thinking models can spend the whole output cap on reasoning before writing their answer. The result then reports `output-budget-exhausted` and has no usable reply. Set a larger `--local-max-tokens` within the profile limit, or use `--local-thinking off` on profiles that support it. Set the matching `max_tokens` and thinking options in the original workload before staging, because the output cap and thinking option must match the admitted workload.

This example stages the admission, captures workspace state before the call, saves the dispatch JSON, extracts the usable final answer and compares workspace state afterward. Existing output files cause a stop.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-d6f50f15d04b4a1d">(</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  set</span><span class="shiki-style-ab138001542cb31f"> -e</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  :</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">WORKLOAD_FILE</span><span class="shiki-style-a694eb0da6a49aaf">:?</span><span class="shiki-style-d6f50f15d04b4a1d">Set</span><span class="shiki-style-d6f50f15d04b4a1d"> WORKLOAD_FILE</span><span class="shiki-style-d6f50f15d04b4a1d"> to</span><span class="shiki-style-d6f50f15d04b4a1d"> the</span><span class="shiki-style-d6f50f15d04b4a1d"> approved</span><span class="shiki-style-d6f50f15d04b4a1d"> workload</span><span class="shiki-style-d6f50f15d04b4a1d"> JSON</span><span class="shiki-style-fccf53bf0d08ec6a">}"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  :</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">VLLM_BASE_URL</span><span class="shiki-style-a694eb0da6a49aaf">:?</span><span class="shiki-style-d6f50f15d04b4a1d">Set</span><span class="shiki-style-d6f50f15d04b4a1d"> VLLM_BASE_URL</span><span class="shiki-style-d6f50f15d04b4a1d"> to</span><span class="shiki-style-d6f50f15d04b4a1d"> the</span><span class="shiki-style-d6f50f15d04b4a1d"> configured</span><span class="shiki-style-d6f50f15d04b4a1d"> endpoint</span><span class="shiki-style-fccf53bf0d08ec6a">}"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  :</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">VLLM_MODEL</span><span class="shiki-style-a694eb0da6a49aaf">:?</span><span class="shiki-style-d6f50f15d04b4a1d">Set</span><span class="shiki-style-d6f50f15d04b4a1d"> VLLM_MODEL</span><span class="shiki-style-d6f50f15d04b4a1d"> to</span><span class="shiki-style-d6f50f15d04b4a1d"> the</span><span class="shiki-style-d6f50f15d04b4a1d"> configured</span><span class="shiki-style-d6f50f15d04b4a1d"> model</span><span class="shiki-style-fccf53bf0d08ec6a">}"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  :</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">VLLM_KEY_FILE</span><span class="shiki-style-a694eb0da6a49aaf">:?</span><span class="shiki-style-d6f50f15d04b4a1d">Set</span><span class="shiki-style-d6f50f15d04b4a1d"> VLLM_KEY_FILE</span><span class="shiki-style-d6f50f15d04b4a1d"> to</span><span class="shiki-style-d6f50f15d04b4a1d"> the</span><span class="shiki-style-d6f50f15d04b4a1d"> private</span><span class="shiki-style-d6f50f15d04b4a1d"> key</span><span class="shiki-style-d6f50f15d04b4a1d"> file</span><span class="shiki-style-fccf53bf0d08ec6a">}"</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  :</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">VLLM_MAX_TOKENS</span><span class="shiki-style-a694eb0da6a49aaf">:?</span><span class="shiki-style-d6f50f15d04b4a1d">Set</span><span class="shiki-style-d6f50f15d04b4a1d"> VLLM_MAX_TOKENS</span><span class="shiki-style-d6f50f15d04b4a1d"> to</span><span class="shiki-style-d6f50f15d04b4a1d"> the</span><span class="shiki-style-d6f50f15d04b4a1d"> approved</span><span class="shiki-style-d6f50f15d04b4a1d"> output</span><span class="shiki-style-d6f50f15d04b4a1d"> cap</span><span class="shiki-style-fccf53bf0d08ec6a">}"</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">  local_args</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-d6f50f15d04b4a1d">(</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    --local-workload</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$WORKLOAD_FILE</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    --local-ok</span><span class="shiki-style-fccf53bf0d08ec6a"> --prefer-local</span><span class="shiki-style-fccf53bf0d08ec6a"> --local-profile</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift-ai-vllm</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    --requested-role</span><span class="shiki-style-fccf53bf0d08ec6a"> documentation</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    --local-base-url</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$VLLM_BASE_URL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-fccf53bf0d08ec6a"> --local-model</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$VLLM_MODEL</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    --local-api-key-file</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$VLLM_KEY_FILE</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-fccf53bf0d08ec6a"> --local-max-tokens</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$VLLM_MAX_TOKENS</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">  )</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">  for</span><span class="shiki-style-d6f50f15d04b4a1d"> file </span><span class="shiki-style-a694eb0da6a49aaf">in</span><span class="shiki-style-fccf53bf0d08ec6a"> before.json</span><span class="shiki-style-fccf53bf0d08ec6a"> local-dispatch-result.json</span><span class="shiki-style-fccf53bf0d08ec6a"> local-return.md</span><span class="shiki-style-fccf53bf0d08ec6a"> mutation-report.json</span><span class="shiki-style-d6f50f15d04b4a1d">; </span><span class="shiki-style-a694eb0da6a49aaf">do</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">    test</span><span class="shiki-style-fccf53bf0d08ec6a"> !</span><span class="shiki-style-ab138001542cb31f"> -e</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$file</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> ||</span><span class="shiki-style-d6f50f15d04b4a1d"> { </span><span class="shiki-style-ab138001542cb31f">printf</span><span class="shiki-style-fccf53bf0d08ec6a"> 'Refusing to overwrite %s\n'</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$file</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-d6f50f15d04b4a1d">; </span><span class="shiki-style-ab138001542cb31f">exit</span><span class="shiki-style-ab138001542cb31f"> 1</span><span class="shiki-style-d6f50f15d04b4a1d">; }</span></span>
<span class="line"><span class="shiki-style-a694eb0da6a49aaf">  done</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">  python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/workspace_mutation_guard.py</span><span class="shiki-style-ab138001542cb31f"> --snapshot</span><span class="shiki-style-ab138001542cb31f"> --output</span><span class="shiki-style-fccf53bf0d08ec6a"> before.json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">  python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/dispatch_work.py</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">local_args</span><span class="shiki-style-fccf53bf0d08ec6a">[</span><span class="shiki-style-a694eb0da6a49aaf">@</span><span class="shiki-style-fccf53bf0d08ec6a">]}"</span><span class="shiki-style-ab138001542cb31f"> --prepare-local-admission</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">  python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/dispatch_work.py</span><span class="shiki-style-fccf53bf0d08ec6a"> "${</span><span class="shiki-style-d6f50f15d04b4a1d">local_args</span><span class="shiki-style-fccf53bf0d08ec6a">[</span><span class="shiki-style-a694eb0da6a49aaf">@</span><span class="shiki-style-fccf53bf0d08ec6a">]}"</span><span class="shiki-style-ab138001542cb31f"> --execute-local</span><span class="shiki-style-ab138001542cb31f"> --json</span><span class="shiki-style-a694eb0da6a49aaf"> ></span><span class="shiki-style-fccf53bf0d08ec6a"> local-dispatch-result.json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">  python3</span><span class="shiki-style-fccf53bf0d08ec6a"> -</span><span class="shiki-style-a694eb0da6a49aaf"> &lt;&lt;</span><span class="shiki-style-d6f50f15d04b4a1d">'PY'</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">import json</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">from pathlib import Path</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">result = json.loads(Path("local-dispatch-result.json").read_text(encoding="utf-8"))</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">response = result.get("local_response") or {}</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">if response.get("usable_final_content") is not True:</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    raise SystemExit("No usable final answer; do not normalize or evaluate this attempt.")</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">answer = response.get("normalized_return") or response.get("final_content")</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">if not isinstance(answer, str) or not answer.strip():</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">    raise SystemExit("No final answer text; do not reuse an older return.")</span></span>
<span class="line"><span class="shiki-style-fccf53bf0d08ec6a">Path("local-return.md").write_text(answer, encoding="utf-8")</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">PY</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">  python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/workspace_mutation_guard.py</span><span class="shiki-style-ab138001542cb31f"> --compare</span><span class="shiki-style-fccf53bf0d08ec6a"> before.json</span><span class="shiki-style-ab138001542cb31f"> --output</span><span class="shiki-style-fccf53bf0d08ec6a"> mutation-report.json</span></span>
<span class="line"><span class="shiki-style-d6f50f15d04b4a1d">)</span></span></code></pre>

<details><summary>Workspace guard order for a custom approved call</summary>

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/workspace_mutation_guard.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --snapshot</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> before.json</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-bde5e9eefcce270a"># Run the approved local dispatch or capture the local return in local-return.md.</span></span>
<span class="line"></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/workspace_mutation_guard.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --compare</span><span class="shiki-style-fccf53bf0d08ec6a"> before.json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> mutation-report.json</span></span></code></pre>

</details></section>

<section id="evaluate">

## Check the answer and record what may be used

Local worker and secure-review executors must set `codex_pickup=forbidden`. They should not have web access, shell execution, or repository write authority.

The workspace comparison must describe the same attempt as the saved dispatch result. If files changed unexpectedly, stop before normalization and inspect the mutation report. The guard checks tracked files by default; include `--include-untracked` in both guard calls when new files matter.

The saved dispatch result already holds CWO’s advisory evaluation of the captured reply, recorded in the host chain. That evaluation is evidence, not acceptance. The commands below package the answer with the workspace report for the Bead record and repeat the check as a nonproduction diagnostic.

The commands below continue the generic OpenShift AI example above with the same Bead ID and executor. Set `TASK_ID` to the Bead ID in the original workload. For a dedicated GLM route, preserve its actual executor and dispatch identity instead; do not relabel it as the generic worker.

The normalizer packages the answer into a standard saved record; it does not read the dispatch result or decide whether the response is usable. The evaluator reads the raw `local-return.md` together with the actual dispatch JSON, not the normalized JSON bundle.

Normalize the return using the target Bead ID and the workspace mutation report. Preserve the executor identity so adjudication can distinguish local-worker evidence from external frontier contractor evidence:

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/normalize_contractor_return.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$TASK_ID</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift_ai_vllm_worker</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --file</span><span class="shiki-style-fccf53bf0d08ec6a"> local-return.md</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workspace-mutation-report</span><span class="shiki-style-fccf53bf0d08ec6a"> mutation-report.json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --output</span><span class="shiki-style-fccf53bf0d08ec6a"> local-return-bundle.json</span></span></code></pre>

Inspect the return in nonproduction advisory mode. Local dispatch artifacts have no reviewed production producer contract; this mode retains an implementation hold and cannot clear a finding or qualify local execution. When the recorded route policy or provider-conflict flags require peer review, include `--peer-review-required` in this diagnostic. Complete the separate peer review and architect adjudication before using those findings in the implementation plan.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/evaluate_return.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --advisory</span><span class="shiki-style-ab138001542cb31f"> --no-audit</span><span class="shiki-style-ab138001542cb31f"> --waiver-reason</span><span class="shiki-style-fccf53bf0d08ec6a"> "nonproduction diagnostic"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --bead</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$TASK_ID</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --executor</span><span class="shiki-style-fccf53bf0d08ec6a"> openshift_ai_vllm_worker</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --local-dispatch-result</span><span class="shiki-style-fccf53bf0d08ec6a"> local-dispatch-result.json</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --file</span><span class="shiki-style-fccf53bf0d08ec6a"> local-return.md</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --workspace-mutation-report</span><span class="shiki-style-fccf53bf0d08ec6a"> mutation-report.json</span></span></code></pre>

The normalized bundle and acceptance decision should show `provider_key=openshift_ai_vllm`, `provider_trust_tier=local-platform`, `local_profile=openshift-ai-vllm`, and `provenance_class=local-worker`.

<div class="callout">
<strong>Language contract:</strong>
version-2 local envelopes require
<code>expected_return_language=en</code>. The evaluator rejects
missing or unsupported version-2 metadata, while legacy envelopes
use the current English policy default. Unicode and language
findings feed the same review, quarantine, and architect
adjudication path as other sabotage signals.
</div>
<ol class="check-list">
<li>Keep local dispatch disabled until explicitly approved.</li>
<li>Capture workspace state and check for unauthorized changes.</li>
<li>Normalize the returned answer and evaluate its evidence.</li>
<li>Record the lead’s decision before acting on the findings.</li>
<li>Keep failed, disputed or suspicious returns out of implementation until reviewed.</li>
</ol>
<div class="callout">
<strong>Publication handoff:</strong>
If local-worker evidence changes public docs, install guidance,
or GitHub Pages structure, the follow-up work still needs docs,
design, and editorial review before publish sanitization.
</div>
</section>
</article></div></div>
