---
title: "Keep Beads context without noisy hook output | CWO"
description: "How CWO configures Codex lifecycle hooks for Beads context while avoiding noisy hook output without reducing model-visible context."
---

<div class="page-shell reference-slice page--guide"><div class="reading-layout"><header class="page-intro"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="./index.html">Home</a> <span aria-hidden="true">/</span> <a href="./workflows.html">Guides</a></nav>

Operator Reference {.eyebrow}

# Keep Beads context without noisy hook output {#page-title}

Hooks are commands the client runs at events such as session startup. When configured and supported, they can give a fresh Codex session saved Beads context automatically. This optional guide concerns how that context is displayed; the first tutorial works without extra hooks. {.callout}

Codex may print Beads startup context in the terminal. Hide the display only when the installed client supports doing so without removing the information the model receives. {.lede}

</header><details class="contents" open><summary>On this page</summary><nav aria-label="On this page">
<a href="#principle">Hide the display, not the project context</a>
<a href="#profiles">Choose a display mode supported by your client</a>
<a href="#helper">Preview changes before applying them</a>
<a href="#subagents">Give subagents a checked project brief</a>
<a href="#validation">Check that the model receives the same context</a>
<a href="./reference.html">Reference</a>
</nav></details><article class="doc-content" aria-labelledby="page-title">
<section id="principle">

## Hide the display, not the project context

Beads startup hooks provide saved project context before the agent acts. A noisy terminal is a presentation problem; dropping that context can leave a new or compacted session without the earlier decisions.

Hide only the terminal display, not the context supplied to the model. Keep `bd codex-hook SessionStart` as the full-context path unless the installed Codex binary supports a stable `visibilityHint` hook field that hides presentation without changing `hookSpecificOutput.additionalContext`.

<div class="callout">
Do not disable hooks, redirect hook output, switch the default to
memories-only context, or rely on Beads-side quiet output as a
noise fix unless a validation fixture proves the model receives
the same context.
</div>
</section>

<section id="profiles">

## Choose a display mode supported by your client

<div class="reference-table compact" role="table" aria-label="Codex Beads hook profiles">
<div role="row">
<span role="cell">full-context</span>
<span role="cell">Default. Uses the normal <code>bd codex-hook</code> lifecycle commands and accepts visible output when Codex cannot hide it safely.</span>
</div>
<div role="row">
<span role="cell">quiet</span>
<span role="cell">Adds <code>visibilityHint: "quiet"</code> only when support is detected or forced by an operator.</span>
</div>
<div role="row">
<span role="cell">verbose</span>
<span role="cell">Adds <code>visibilityHint: "verbose"</code> for inspection on supported Codex builds.</span>
</div>
<div role="row">
<span role="cell">compact-degraded</span>
<span role="cell">Requires <code>--allow-degraded-context</code> because it is not equivalent to full Beads context.</span>
</div>
</div>
</section>

<section id="helper">

## Preview changes before applying them

Run these commands from the CWO source checkout. `--project-dir` identifies the project whose hooks would change; `.` means the current source checkout in these examples. Replace it with the intended project path before using `--apply`. The helper may live in a different checkout from that target. It previews by default and replaces only managed Beads lifecycle hooks when applied. Hooks stay advisory: if the hooks file holds any entry outside the exact Beads allowlist, a group that mixes a Beads command with other entries, or malformed JSON, the helper refuses with a configuration error and writes nothing.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/configure_codex_beads_hooks.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --project-dir</span><span class="shiki-style-fccf53bf0d08ec6a"> .</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --mode</span><span class="shiki-style-fccf53bf0d08ec6a"> full-context</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --json</span></span></code></pre>

On a Codex build with the stable display hint, quiet mode keeps the Beads commands unchanged and adds only the presentation hint:

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/configure_codex_beads_hooks.py</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --project-dir</span><span class="shiki-style-fccf53bf0d08ec6a"> .</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --mode</span><span class="shiki-style-fccf53bf0d08ec6a"> quiet</span><span class="shiki-style-a694eb0da6a49aaf"> \</span></span>
<span class="line"><span class="shiki-style-ab138001542cb31f">  --apply</span></span></code></pre>

On unsupported Codex builds, quiet mode fails closed. The result includes the Codex version, inspected binary paths, and support signal so the operator can upgrade Codex or keep `full-context`.

~~~{=html}
<!-- diagram:codex-beads-hooks -->
            <figure id="codex-beads-hooks" class="memory-flow guide-flow">
              <picture>
                <source media="(max-width: 75rem)" srcset="./diagrams/codex-beads-hooks-narrow.svg" width="360" height="1740">
                <img src="./diagrams/codex-beads-hooks.svg" width="1020" height="1230" alt="Verify context delivery before hiding its display flowchart. Text equivalent follows." loading="lazy" decoding="async">
              </picture>
              <figcaption>Illustrative configuration decision (not a new hook installation or delivery test). Inspect the installed client. Unsupported quiet mode is rejected; keep full-context display. Supported quiet configuration retains the Beads command and adds only a presentation hint. Before adopting it, obtain host-observed evidence that the full context still reaches the model. Missing or failed evidence keeps the full-context fallback while you investigate; character count alone is not proof.</figcaption>
            </figure>
            <details class="diagram-text"><summary>Read the diagram as text</summary><ul><li>Inspect the installed client and preview changes. If a stable display hint is supported, the quiet option retains the Beads command and adds only a presentation hint. If support is absent, quiet mode is rejected; keep full-context display.</li><li>Supported configuration is not delivery proof. Before adopting quiet display, obtain host-observed evidence that the full context still reaches the model. Compare content and relevant lifecycle delivery; a character count does not prove equality or delivery.</li><li>Adopt only after that evidence succeeds. If it is missing or fails, keep full-context display and investigate. Full-context configuration alone also does not establish that every lifecycle event has been delivered.</li><li>This diagram does not apply a hook configuration. The commands are selectable examples; installation or changes to a live setup require their own authority.</li></ul></details>
            <!-- /diagram:codex-beads-hooks -->
~~~

</section>

<section id="subagents">

## Give subagents a checked project brief

Internal subagents need saved task context too, but hook support must be verified. Beads 1.0.5 does not support the `SubagentStart` Codex hook event. Use `scripts/build_beads_brief.py` and the [internal brief procedure](./prompt-coach.html#questions); outside reviewers still receive only boundary-checked contractor packets.

</section>

<section id="validation">

## Check that the model receives the same context

The character count below is a diagnostic for one context value, not proof that two values are equal or that a model received them. The helper tests assert that quiet mode keeps each `bd codex-hook` command unchanged and adds the display hint. They do not establish live delivery into Codex. Before adopting quiet mode on a host, verify that the client still delivers the complete `hookSpecificOutput.additionalContext`; otherwise keep `full-context`. Unsupported quiet mode must fail closed.

<pre data-language="bash" class="shiki github-dark-default shiki-style-8930c6a81784fc59" data-theme="github-dark-default" tabindex="0" role="region" aria-label="Code example"><code><span class="line"><span class="shiki-style-d6f50f15d04b4a1d">SESSION_CONTEXT</span><span class="shiki-style-a694eb0da6a49aaf">=</span><span class="shiki-style-fccf53bf0d08ec6a">"$(</span><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/cwo.py temp path </span><span class="shiki-style-ab138001542cb31f">--purpose</span><span class="shiki-style-fccf53bf0d08ec6a"> beads-hooks </span><span class="shiki-style-ab138001542cb31f">--name</span><span class="shiki-style-fccf53bf0d08ec6a"> beads-sessionstart.json)"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">bd</span><span class="shiki-style-fccf53bf0d08ec6a"> codex-hook</span><span class="shiki-style-fccf53bf0d08ec6a"> SessionStart</span><span class="shiki-style-a694eb0da6a49aaf"> ></span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$SESSION_CONTEXT</span><span class="shiki-style-fccf53bf0d08ec6a">"</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">jq</span><span class="shiki-style-ab138001542cb31f"> -r</span><span class="shiki-style-fccf53bf0d08ec6a"> '.hookSpecificOutput.additionalContext'</span><span class="shiki-style-fccf53bf0d08ec6a"> "</span><span class="shiki-style-d6f50f15d04b4a1d">$SESSION_CONTEXT</span><span class="shiki-style-fccf53bf0d08ec6a">"</span><span class="shiki-style-a694eb0da6a49aaf"> |</span><span class="shiki-style-3655fcaf5376929f"> wc</span><span class="shiki-style-ab138001542cb31f"> -c</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python3</span><span class="shiki-style-fccf53bf0d08ec6a"> scripts/configure_codex_beads_hooks.py</span><span class="shiki-style-ab138001542cb31f"> --mode</span><span class="shiki-style-fccf53bf0d08ec6a"> quiet</span><span class="shiki-style-ab138001542cb31f"> --json</span></span>
<span class="line"><span class="shiki-style-3655fcaf5376929f">python</span><span class="shiki-style-ab138001542cb31f"> -m</span><span class="shiki-style-fccf53bf0d08ec6a"> unittest</span><span class="shiki-style-fccf53bf0d08ec6a"> tests/test_configure_codex_beads_hooks.py</span><span class="shiki-style-ab138001542cb31f"> -v</span></span></code></pre>

</section>
</article></div></div>
