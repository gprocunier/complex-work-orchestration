# Model roles and second opinions

Sol leads architecture, adjudicates findings and records acceptance. Terra
writes code, patches and whole files. Luna handles tool calls, command output
parsing and structured extraction. Sol reviews Terra and Luna output as part
of routine delegation.

See the [model-choice flow](https://gprocunier.github.io/complex-work-orchestration/explanation.html#why-model-choice)
for how the roles work together from planning through acceptance.

| Work | Selection |
| --- | --- |
| Architecture, finding dispositions and acceptance | Sol high |
| Code, patches, whole-file output, interface, visual and computer-use work | Terra medium |
| Coding escalation with a recorded reason | Terra high, then Sol medium, then Sol high |
| Tool calls, parsing and structured extraction | Luna high |

## Build and run a tool

Keep one-off lookups with Luna. For open-ended diagnosis, ask Luna for a
findings report first. The architect checks the facts against retained output,
refuses and escalates material false claims, and assigns a narrow follow-up
for any unbacked or missing items. The approval links the follow-up to the
original report. See [read-only findings](native-supervision-pools.md#review-read-only-findings).

When the question requires every occurrence, version or caller, choose a
checked tool. Use the same workflow for a known read-only procedure with at
least three dependent commands, repeated parsing or many similar inputs.
Reuse a suitable accepted tool or assign Terra a small script with a
self-check. Make the run depend on the accepted build. The read-only host
checks the exact script and sample output before running on project inputs.

Use the host when the output itself is the answer. Ask Luna for a findings
report when the output needs interpretation. In either case, check at least
one result against its source before acceptance. Record the reason in the
plan and approval when the lead overrides the split.
[Build and run a tool](native-supervision-pools.md#build-and-run-a-tool)

## Why CWO chooses models by task

The [model-role policy](../policy/model-roles.yaml) records CWO’s capability
tiers and scores from the Artificial Analysis Intelligence Index v5.0.2 as
measured on November 29, 2026. Sol high sets CWO’s architecture benchmark.
The plain Sol groups passed every task in the November 28 and 29 room-booking
and workshop comparisons. CWO uses GLM-5.3 as its coding floor. Terra medium
and high clear it, and Luna high falls in the tool-use tier.
[Index methodology](https://artificialanalysis.ai/evaluations/artificial-analysis-intelligence-index) · [Room booking](evaluation-evidence.md#configured-role-coding-comparison) · [Workshop usage](evaluation-evidence.md#isolated-workshop-coding-comparison)

Sol medium scored higher overall than Terra xhigh at a similar measured cost
per index task, $0.41 versus $0.40. CWO escalates code work from Terra high to
Sol medium, then Sol high.
[Recorded cost comparison](native-supervision.md#reasoning-effort-routing) · [Artificial Analysis model comparison](https://artificialanalysis.ai/models/comparisons/gpt-6-2-sol-vs-gpt-6-1-terra)

### What the trials showed

In the November 29 room-booking reruns, Luna settled two of six writes with
model-written diffs. The other four failed hunk-count checks. Terra and Luna
each settled six of six writes with complete-file output. All three
integrated candidates from each model passed the frozen checks. All independent
review criteria passed in three Terra runs and two Luna runs. The two Luna
formats ran on different source revisions. Independent review
and a later probe uncovered an empty-booking defect in two Luna whole-file
cells. The operator accepted five scoped Luna deliveries and held four.
CWO assigns coding to Terra and checks the delivered change against the
requirements.
[Room-booking reruns and acceptance](evaluation-evidence.md#room-booking-comparison-with-luna-whole-file-output)

On November 29, nine registered read-only Luna runs covered settings reads,
saved CI triage and deployed dependency pins. Workers returned 38 of 51
required facts, with exact citations for 28. The host validated two reports.
Both supported their diagnoses of search errors and answered none of the
requested settings questions. Command refusals and citation mismatches are
recorded separately in the trial. Observed usage at the trial’s list rates
was $0.5019 including $0.0222 for workers and $0.4797 for lead approval.
[Registered read-only findings trial](evaluation-evidence.md#registered-luna-findings-trial)

A later comparison repeated 11 of the read-only cases with Sol high. Luna
returned 57 of 64 required facts with 46 supported. Sol returned 38 with
all 38 supported. The recorded workflows differ by model and source
revision. [Luna and Sol comparison](evaluation-evidence.md#sol-high-baseline-on-read-only-findings)

On November 30, 2026 UTC, a paired trial used the same saved CI and deployed
dependency-pin fixtures for direct Luna findings and fresh Terra builds. The
direct CI run had zero launched commands and returned none of the six
requested facts. The direct pins run returned six of seven facts, with
none supported by an exact citation. The host withheld both reports.

The CI tool passed the sample and failed on the full saved log. A fresh
offline replay matched the original offline output bytes and exit status in
both phases. The pins tool was rejected at write screening. Neither
build reached Luna interpretation or protected replay. The four starts cost
an estimated $0.2349 at the trial's list rates, including foreground
approvals. Dispatches took 26.8 to 82.4 seconds, measured through host
settlement and excluding approval, independent review and offline replay.
End-to-end built-tool accuracy and cost remain unmeasured.
[Paired tool trial](evaluation-evidence.md#direct-findings-and-fresh-tool-builds)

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
The bundled role uses `gpt-6.3-astra` and records `gpt-6.2-astra` as the previous
model. [Saved Astra choices](native-supervision.md#choose-models-for-roles)
continue to apply.
Use `route_work.py --json --detail` to see the proposed panel, its triggers, the
outside providers that need approval and any named second pass. For an
eligible Astra selection, use `dispatch_work.py --second-opinion-critic astra`
with the original sized workload. The existing Codex critic host binds the
approved executor, model and effort to the captured return.
Count provider families to track which reviews may bring different assumptions.
Sol, Astra and ChatGPT Pro are in the OpenAI family. Astra and Pro add depth
within that family. Opus and Neon add Anthropic and Google review. A qualified
Neon return enters primary synthesis under the same evidence and adjudication
rules as qualified Anthropic and OpenAI returns.
[Historical Neon and GPT-6.2 Astra comparison](https://artificialanalysis.ai/models/comparisons/gemini-4-neon-vs-gpt-6-2-astra)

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
