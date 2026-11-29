# Model roles and second opinions

Sol leads architecture, adjudicates findings and records acceptance. Terra
writes code, patches and whole files. Luna handles tool calls, command output
parsing and structured extraction. Sol reviews Terra and Luna output as part
of routine delegation.

| Work | Selection |
| --- | --- |
| Architecture, finding dispositions and acceptance | Sol high |
| Code, patches and whole-file output | Terra medium |
| Coding escalation with a recorded reason | Terra high, then Sol medium, then Sol high |
| Tool calls, parsing and structured extraction | Luna high |

The dated capability tiers and their scores live in
`policy/model-roles.yaml`. Sol high in the plain fanout arms passed every task
in the measured coding comparisons on November 28 and 29, 2026. CWO uses it as
the architecture reference. [Room booking](evaluation-evidence.md#configured-role-coding-comparison) · [Workshop usage](evaluation-evidence.md#isolated-workshop-coding-comparison) · [Artificial Analysis Intelligence Index](https://artificialanalysis.ai/articles/artificial-analysis-intelligence-index-v5/) · [Neon and Astra comparison](https://artificialanalysis.ai/models/comparisons/gemini-4-neon-vs-gpt-6-2-astra)

## Choose a second-opinion panel

Request a second opinion for decisions about approval handling, evidence
integrity, dispatch, persistence, acceptance, custody, screening or egress.
Also request one for disputed high-severity findings, viable architectures
with materially different costs, or when the user asks. The panel follows the
consequence of the decision.

| Consequence | Panel |
| --- | --- |
| Ordinary architecture decision | Sol lead and one outside family, Opus or Neon |
| Consequential change | Sol lead, Opus and Neon. Add Astra or ChatGPT Pro when the review needs more depth. |
| Release-blocking decision or disputed high-severity finding | Astra, Neon, Opus and ChatGPT Pro. Run one second pass with a named job. |

Astra is available on escalation or when the user asks for a second opinion.
Use `route_work.py --json` to see the proposed panel, its triggers, the
outside providers that need approval and any named second pass. For an
eligible Astra selection, use `dispatch_work.py --second-opinion-critic astra`
with the original sized workload. The existing Codex critic host binds the
approved executor, model and effort to the captured return.
Sol, Astra and ChatGPT Pro are in the OpenAI provider family. Astra and Pro
add depth within that family. Opus and Neon add Anthropic and Google review.
A qualified Neon return enters primary synthesis under the same evidence and
adjudication rules as qualified Anthropic and OpenAI returns.

Name each outside provider in the approval before sending any material.
Use the same revision, requirements and acceptance criteria for all reviewers.
Capture each independent first assessment before sharing the other reviews.
Keep screened returns with their original records. For each material finding,
record its claim, evidence, dissent, uncertainty and proposed action. The Sol
lead records an accept, revise or reject decision with evidence, or an
unresolved item with an owner and a deciding check.

Give a second pass one job, such as settling a dispute or checking the
synthesis for lost objections. Approve its packet, reviewer and count
separately. A verified counterexample can settle a question regardless of
the number of reviewers who agree. Record unique verified findings, recovered
objections, plan corrections, false alarms, effort and usage.

ChatGPT Pro uses the configured Chrome profile through the Chrome plugin in
Codex CLI or the ChatGPT desktop app. An approved review can run unattended.
It charges against the ChatGPT Pro allowance. [Chrome setup and return capture](chatgpt-pro-browser.md) · [Approval and sharing](external-contracting.md#dispatch-flow)
