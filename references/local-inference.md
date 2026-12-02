# Local Inference Operator Guide

This reference covers local OpenAI-compatible workers for
`complex-work-orchestration`, including OpenShift AI vLLM endpoints.

A local reviewer receives a specific question and approved material. CWO writes
a request record (`local_envelope`) by default. To send the request, opt in,
configure your endpoint and stage original workload admission before invoking
`--execute-local`. CWO evaluates a usable captured reply in the host chain.
Review the result and record the lead's decision before using any finding.
Local review does not make a cloud Codex session offline.

Use the [local-model guide](../docs/local-workers.html) for the sequence, then
this reference for endpoint variables, exact profiles, request limits and failure
handling. Registered model names are configuration, not proof of availability.

## Workload admission coverage and limits

Size the complete assignment, including required review, synthesis and validation,
before admitting any controlled submission. The original planning input retains
the purpose, expected output, acceptance checks, selected source bytes, rendered
prompt, text attachments, exact execution options, sizing rationale and bounded
uncertainty. Every sibling, retry and fallback belongs to the same declared graph
and aggregate. Rehashing a changed request or issuing a new ticket cannot reset
the original ledger's scope, limits or spent attempts.

The maintained offline witnesses cover these boundaries:

| Boundary | Checked behavior and witness files |
| --- | --- |
| Sizing and whole-route feasibility | Real unit estimates, complete rendered text and source selection, dependent roles, rationale/uncertainty, token and cost projections, and all four aggregate dimensions: [unit sizing](../tests/test_native_work_sizing.py), [route feasibility](../tests/test_route_feasibility_preparation.py). Unknown measurements or billing remain unassessable. |
| Offline admission | Immutable original route, exact request/options/allowance, current policy, expiry, replay, races and declared dependency outcomes: [local admission](../tests/test_local_admission_preparation.py). Its supplied fake effect provides no production authority. |
| Ordinary local HTTP | Original host admission binds the exact screened endpoint, request and credential digest. Missing admission, a changed destination or configuration, and replay refuse before transport. A fake OpenAI-compatible endpoint witnesses both durable intents before POST and exact captured-return evaluation. [Local HTTP dispatch tests](../tests/test_local_http_admission.py). |
| Finite advisory HTTP composition | The original HTTP consumer receives the admitted prompt, wrappers, source and attachment text, model, effort, options and output limit. The request deadline covers TCP connect, TLS negotiation and response transfer. An expiry before request transmission prevents the send. A recorded timeout preserves the admitted charge. [Registered review consumer](../tests/test_qualified_review_dispatch.py) · [Connection deadline tests](../tests/test_local_http_admission.py) |
| Durable invocation accounting | Intent and observer registration precede synchronous callbacks and effects. One-use claims, aggregate exhaustion, crashes, unknown usage and cancellation preserve conservative charges: [ledger](../tests/test_invocation_ledger.py), [HTTP reservation](../tests/test_local_invocation_reservation.py). |
| Legacy CDP Send and sharing | Default and confirmation calls refuse before reading inputs. The redacted rehearsal remains available. Transport and consent witnesses are preserved with their implementation in [v1.37.0](https://github.com/gprocunier/complex-work-orchestration/tree/v1.37.0). |
| Native/process launch | The registered single-worker route requires exact signed workflow and disclosure adoption, production authentication and provider-only egress. The contained pool has a separate approved cohort route. Raw native and generic pool plans retain source holds. Campaign execution, live activation, standalone calibration, tool-surface capture and maintenance observation are retired. A precommit packet receipt supplies no launch authority or aggregate accounting. [Native route requirements](native-live-route-holds.md) |
| Manual preparation/export | [Outbound screening](../tests/test_outbound_screen.py) checks the exact emitted text. Export proves preparation/disclosure only; a packet or preparation receipt grants no remote invocation, billing or cancellation allowance. |

Local HTTP request bodies use the same [outbound checks for sensitive content](external-contracting.md#trust-model-and-enforcement-boundary)
as manual exports. A finding stops the request before transport.

For a one-use local invocation, racing consumers cannot both enter its registered
effect. Browser probes may repeat only after a definite waiting observation that
confirms no Send occurred. At-most-one local invocation does not establish
exactly-once remote execution. An intent followed by a crash, local timeout or
unknown remote result keeps its reservation charged. No terminal local record
proves that remote work stopped, and no child or fallback starts a fresh aggregate
to evade those charges.

## In-Codex Invocation

The first-class path is a Codex prompt. Ask the prompt coach to size the work
and let it surface the local-worker opt-in question before any local dispatch
exists:

```text
/plan Use $complex-work-orchestration prompt coach:
OpenShift AI vLLM local review of README command examples.
```

After explicit opt-in, Codex may run the helper equivalent behind the scenes.
Use direct script execution only for advanced automation or troubleshooting:

```bash
python3 scripts/coach_prompt.py \
  --local-ok \
  --prefer-local \
  --local-profile openshift-ai-vllm \
  --requested-role documentation \
  "OpenShift AI vLLM local review of README command examples."
```

## Profiles

Registered local endpoint profiles still live in `policy/executor-registry.yaml`
for backward compatibility. Access-profile metadata lives in
`policy/access-profiles.yaml` and is emitted in route, local-dispatch, and
harness-dispatch artifacts.

- `generic-openai-compatible`: local endpoint configured with
  `CWO_LOCAL_OPENAI_BASE_URL`, `CWO_LOCAL_OPENAI_MODEL`, and optional
  `CWO_LOCAL_OPENAI_API_KEY`.
- `openshift-ai-vllm`: OpenShift AI vLLM endpoint configured with
  `CWO_OPENSHIFT_AI_VLLM_BASE_URL`, `CWO_OPENSHIFT_AI_VLLM_MODEL`, and optional
  `CWO_OPENSHIFT_AI_VLLM_API_KEY`.

GLM-5.2 BF16 thinking review is a named OpenShift AI vLLM lane, not a
separate endpoint class. The executor
`rhoai_glm_architecture_critic` uses the same local
profile but reads the GLM route and model from
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_BASE_URL` and
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_MODEL`, defaulting the model name to
`glm-5.2-bf16-128k`. Its model profile is
`rhoai-architect-glm-5-2-bf16-thinking`.

The hardened 256K review lane is separate from that older profile. The executor
`rhoai_glm_hardened_architecture_critic` selects local profile
`openshift-ai-glm-256k`, access profile `rhoai-glm-bf16-256k`, and model
profile `rhoai-architect-glm-5-2-bf16-256k-thinking`. It reads its route from
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_BASE_URL`, requires the exact model
`glm-5.2-bf16-256k`, and preflights `/v1/models` immediately before posting to
`/v1/chat/completions`.

GLM-5.3 direct review uses the dedicated executor
`rhoai_glm_compact_architecture_critic`, local profile
`openshift-ai-glm-5-3-direct`, and access profile `rhoai-glm-5-3-direct`. It
reads `CWO_OPENSHIFT_AI_GLM_5_3_BASE_URL`, accepts either an origin URL or one
already ending in `/v1`, requires the exact advertised model
`glm-5.3-bf16`, and sends no API-key header. It is a compact second-opinion
critic, not a primary architect or implementation worker.

The same endpoint can be selected as an experimental primary architect through
`rhoai_glm_primary_architect` by choosing the
`connected-codex-glm-primary` execution environment. That path keeps the Codex
shell as project manager, moves Codex 5.6 Sol to an internal counter-review
lane, and still treats GLM as local read-only evidence until evaluator,
synthesis, and adjudication gates accept the work.

Execution environments can also bind role-specific model profiles from
`policy/model-profiles.yaml`. That registry is the model matrix for replacing
connected CWO roles with public Hugging Face models served through OpenShift AI
vLLM. The important distinction is:

- Executor profile: where the endpoint lives and which environment variables
  configure the call.
- Access profile: the access class for that executor, including allowed
  harnesses, outside-sharing posture, repo/tool authority, and the env var names
  CWO may mention.
- Model profile: which approved model alias or Hugging Face model ID should be
  used for a CWO role.

The access registry does not rename current operator env vars. It records names
such as `CWO_OPENSHIFT_AI_VLLM_BASE_URL`,
`CWO_OPENSHIFT_AI_VLLM_API_KEY`,
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_BASE_URL` and
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_BASE_URL` so packets and status reports can
show the access path without printing values.

## Endpoint Configuration

Keep endpoint values in an operator-owned shell file outside the repository.
The access profile registry is policy only; it should contain environment
variable names, not URLs, API keys, tokens, or route-specific secrets.

```bash
mkdir -p ~/.config/cwo
chmod 700 ~/.config/cwo
$EDITOR ~/.config/cwo/vllm-endpoints.env
chmod 600 ~/.config/cwo/vllm-endpoints.env
```

Use stable model aliases where possible so CWO routing does not change when the
serving backend changes:

```bash
export CWO_OPENSHIFT_AI_VLLM_BASE_URL="https://vllm.example.internal"
export CWO_OPENSHIFT_AI_VLLM_MODEL="rhoai/workerbee"
export CWO_OPENSHIFT_AI_VLLM_API_KEY="..."

export CWO_OPENSHIFT_AI_GLM_5_2_BF16_BASE_URL="https://glm-route.example.internal"
export CWO_OPENSHIFT_AI_GLM_5_2_BF16_MODEL="glm-5.2-bf16-128k"

export CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_BASE_URL="https://glm-256k-route.example.internal"
export CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_MODEL="glm-5.2-bf16-256k"

export CWO_OPENSHIFT_AI_GLM_5_3_BASE_URL="https://glm-route.example.internal/v1"
export CWO_OPENSHIFT_AI_GLM_5_3_MODEL="glm-5.3-bf16"

# Optional for private route trust.
export CWO_OPENSHIFT_AI_VLLM_CA_BUNDLE="$HOME/.config/cwo/rhoai-ca.pem"

# Lab-only escape hatch when the endpoint route cannot be validated normally.
# export CWO_OPENSHIFT_AI_GLM_5_2_BF16_TLS_VERIFY=false
# export CWO_OPENSHIFT_AI_GLM_5_2_BF16_256K_TLS_VERIFY=false
# export CWO_OPENSHIFT_AI_GLM_5_3_TLS_VERIFY=false
```

Source the file before starting Codex or running CWO helpers:

```bash
source ~/.config/cwo/vllm-endpoints.env
```

Smoke-test the configuration in layers:

```bash
python3 scripts/render_access_profile_status.py --profile rhoai-vllm --require-configured
python3 scripts/render_access_profile_status.py --profile rhoai-glm-bf16 --require-configured
python3 scripts/render_access_profile_status.py --profile rhoai-glm-bf16-256k --require-configured
python3 scripts/render_access_profile_status.py --profile rhoai-glm-5-3-direct --require-configured
```

Follow the [dispatch procedure](#dispatch) for an approved model call.

The older `rhoai-glm-bf16` profile and the independently configured
`rhoai-glm-bf16-256k` profile remain `offline` by default. The 256K profile
still requires its dedicated base-URL environment variable. An operator must
verify the intended route and deliberately change its policy status before
normal execution. Any profile marked `offline` fails closed unless the
operator supplies the explicit offline waiver and reason.

For example, `airgapped-rhoai` binds its worker role to
`rhoai-worker-qwen2-5-coder-32b-fp8`. Rendering a harness envelope resolves that
profile to the operator-owned model alias `rhoai/workerbee` and includes the
sanitized backing model metadata:

```bash
python3 scripts/render_harness_dispatch.py \
  --environment airgapped-rhoai \
  --role worker \
  --json \
  "Review command examples."
```

Use `--model-profile` only when the operator wants to pick a different approved
profile explicitly. Use `--model` only for an override that should disable
profile resolution for that dispatch.

### Enterprise Evaluation Targets

For disconnected medium enterprise work, keep `airgapped-rhoai` as the
reasonable practical default until the local serving stack proves a larger lane.
Enterprise-scale OpenShift AI clusters can benchmark two explicit candidates:

- the Nemotron enterprise candidate binds deep architecture, secure review, and
  synthesis lanes to `rhoai-architect-nemotron-3-ultra-550b-a55b-fp8`.
- the GLM enterprise candidate binds long-context architecture, PM
  summarization, and synthesis lanes to `rhoai-architect-glm-5-2-fp8`.
- the GLM BF16 thinking candidate binds architecture second-opinion and
  synthesis lanes to `rhoai-architect-glm-5-2-bf16-thinking`.

Both candidates require a benchmark gate before promotion: GPU topology, P2P,
NCCL collectives, exact vLLM startup flags, `/v1/models`,
`/v1/chat/completions`, representative CWO packets, evaluator scoring, and
architect adjudication. The benchmark gate is deliberately deployment-neutral:
record the actual accelerator, fabric, topology, vLLM flags, context window,
and smoke-test results for the cluster being promoted.
`rhoai-reviewer-llama-4-maverick-17b-128e-fp8`
is a multimodal/general review candidate when the harness and endpoint can
safely carry images or mixed-modal evidence; it is not the primary x-high
architect substitute.

Use the profile on route and dispatch commands:

```bash
python3 scripts/route_work.py \
  --local-ok \
  --prefer-local \
  --local-profile openshift-ai-vllm \
  --requested-role documentation \
  "Documentation review for the public README examples."
```

Use the experimental GLM-primary bridge when testing architecture substitution:

```bash
python3 scripts/route_work.py \
  --execution-environment connected-codex-glm-primary \
  --model-synthesis \
  --requested-role architecture \
  "Review the architect plan with GLM-5.2 as primary architect."
```

## Dispatch

`scripts/dispatch_work.py` prepares a `local_envelope` by default. It does not
call the endpoint unless `--execute-local` is set.

For a managed review, pass the assigned `--bead` and put the approved review
material in the task text or `--file`. Retain the assignment's
`Expert profile: experts/<profile>.md` line and one
`Review input [input name]: concrete evidence` line for each declared input.
An incomplete assignment is refused before preparing or sending the request.

```bash
export CWO_OPENSHIFT_AI_VLLM_BASE_URL="https://vllm.example.internal"
export CWO_OPENSHIFT_AI_VLLM_MODEL="vllm-local"

python3 scripts/dispatch_work.py \
  --local-ok \
  --prefer-local \
  --local-profile openshift-ai-vllm \
  --dispatch-id dispatch-example \
  --bead example \
  --json \
  "Summarize docs-review risks."
```

### Stage and send an admitted workload

Use the original whole-route planning input for the approved work. It carries
the exact executor, provider, model, request options, sized graph and aggregate
limits. `python3 scripts/prepare_route_feasibility.py < route-input.json`
checks the plan's sizing. Wrap that original input as a JSON object with
`route_input` (the full input object), `node_id` (the selected node), and
`node_attempts` (the prior attempt IDs required by the graph, or `{}` for
an initial node). The plan provides the task text and project IDs.

Run both commands with the same workload and local options, including the
output cap and any thinking override. Use a private regular key file, such as
mode `0600`, in a directory owned by your account with no group or other write
permission. The key file holds one ASCII token. The selected profile's API-key
environment variable also works.
A key-file option takes precedence over the inherited environment value.

```bash
local_args=(
  --local-workload "$WORKLOAD_FILE"
  --local-ok --prefer-local --local-profile openshift-ai-vllm
  --requested-role documentation
  --local-base-url "$VLLM_BASE_URL" --local-model "$VLLM_MODEL"
  --local-api-key-file "$VLLM_KEY_FILE"
  --local-max-tokens "$VLLM_MAX_TOKENS"
)

python3 scripts/dispatch_work.py "${local_args[@]}" --prepare-local-admission &&
  python3 scripts/dispatch_work.py "${local_args[@]}" --execute-local --json
```

The preparation command writes the current host admission without a model
call. Execution requires that original record, the same exact request, and
usable capacity in the original ledger. Without an explicitly configured
endpoint or without `--execute-local`, CWO sends no request. Before sending,
it screens the exact request and records both the workload and HTTP
reservations. A usable result includes the captured return digest and its
advisory evaluation. [Save the dispatch JSON, usable answer and workspace comparison](../docs/local-workers.html#execute-local).

Reasoning and final text can share the output cap on thinking models. With
a small cap, the model may use it up before returning a usable answer.
Increase `--local-max-tokens` within the profile limit, or use
`--local-thinking off` on profiles that support it. Set the matching
`max_tokens` and thinking options in the original workload before staging.

The envelope follows `schemas/local-dispatch-envelope.schema.json` and includes
the selected `access_profile`, sanitized `access_profile_details`, readiness
booleans for required and optional env var names, and only endpoint environment
variable names. It never includes API key values or endpoint URLs.

To inspect access readiness without dispatching:

```bash
python3 scripts/render_access_profile_status.py --profile rhoai-vllm
python3 scripts/render_access_profile_status.py --profile rhoai-vllm --require-configured
python3 scripts/render_access_profile_status.py --profile rhoai-glm-bf16-256k --require-configured
```

For GLM-5.2 BF16 reviews, use the architecture role and the executor
selected by its profile in the original workload. The hardened 256K lane uses
`--local-profile openshift-ai-glm-256k` once its access profile is available.

### Screen a received return

You can ask the configured OpenShift AI vLLM worker to look for additional
[return-screening findings](external-contracting.md#return-screening). Use an
admitted local workload whose selected node contains the exact received UTF-8
return as its prompt, up to 8,192 bytes. Leave the node's wrappers, attachments
and sources empty.
Use a new classifier dispatch ID and the existing vLLM endpoint, model and
request options. Set the selected node to executor `openshift_ai_vllm_worker`,
provider `openshift_ai_vllm`, the configured model, and `default` effort. The
source return must already have a host receipt.

```bash
screen_args=(
  --screen-return "$SOURCE_DISPATCH_ID" --local-workload "$WORKLOAD_FILE"
  --local-ok --local-profile openshift-ai-vllm --share-boundary no-outside-sharing
  --local-max-tokens "$VLLM_MAX_TOKENS"
)

python3 scripts/dispatch_work.py "${screen_args[@]}" --prepare-local-admission &&
  python3 scripts/dispatch_work.py "${screen_args[@]}" --execute-local --json
```

The request contains a redacted copy of the return and passes the ordinary
outbound checks. Restricted returns are refused before redaction and
admission. Private-network HTTPS requires certificate verification. Keep the
same endpoint, model, timeout and request options for preparation and execution.
A valid result records only finding codes and the source and request bindings.
Re-evaluate the original return to see the combined holds. Empty, invalid or
unavailable model results leave all existing holds in effect.
[See the held-out comparison and configuration guidance](evaluation-evidence.md#optional-local-advisory).

For an already captured local return, inspect the current holds with its exact
return file and source dispatch ID.

```bash
python3 scripts/evaluate_return.py --file "$RETURN_FILE" \
  --dispatch-id "$SOURCE_DISPATCH_ID" --advisory --no-audit \
  --waiver-reason "inspect existing local return" --json
```

### GLM-5.2 BF16 thinking modes

Use request-side controls from the selected GLM executor:

- Concise verdict mode: keep `--local-thinking off` with `--local-max-tokens 512` to
  `1024`.
- Deep evidence mode: keep `--local-thinking on` with `--local-max-tokens 2048` to
  `4096` and `--local-timeout 600`.
- Full-patch review should be split into chunked passes (or review + finalizer) in the
  next sprint rather than a single unconstrained pass.

The executor defaults remain bounded request-side at `chat_template_kwargs.enable_thinking=true`
and `max_tokens=4096` so local endpoint defaults do not control safety-critical
token cap behavior.

### GLM-5.3 compact second-opinion mode

The GLM-5.3 lane addresses a failure mode observed with a monolithic review:
the model spent 10,000 to 12,000 output tokens drafting, the server did not make
the requested response schema visible to the model, and a larger repeat ended
in an HTTP 504. The repaired lane therefore puts a small JSON contract directly
in the system message, requests GLM-5.3's supported
`reasoning_effort=low`, caps the final return at three findings, and
deterministically renders a successful object into
the standard evaluator sections. The prospective `cwo-glm-critic-v2` contract
uses one 6,000-character final-object ceiling rather than prescribing how the
model must distribute that space across evidence fields. Historical v1 evidence
retains its original per-field limits and is never reinterpreted under v2.

V2 tells the normal-chat model to emit exactly eight top-level keys:
`verdict`, `summary`, `findings`, `alternatives`, `risks`, `confidence`,
`recommended_next_action`, and `escalation_needed`. `verdict` is `approve`,
`revise`, or `reject`; `confidence` is `high`, `medium`, or `low`. Each of one
to three findings has exactly four string keys: `severity`, `claim`,
`evidence`, and `repair`; severity is `critical`, `high`, `medium`, or `low`.
Evidence must include `Fact:` or `Inference:` as appropriate--there is no
separate inference field. Alternatives and risks are arrays of zero to two
non-empty strings.

Client validation still rejects every shape violation. Invalid v2 results may
carry only bounded generated diagnostics: JSON/container type, missing known
fields, unexpected-field count plus a digest, invalid enum or text type, and
list bounds. Unknown field names, values, excerpts, and reasoning are never
reported. Rejected final content is quarantined before both full and compact
projection, so diagnostics are operational evidence rather than a recoverable
review. Deterministic mocked tests check this client contract; they do not
establish GLM reliability on a live workload.
Current-host diagnostics show that the route advertises but
does not enforce native structured-output constraints; a later reasoning-aligned
constrained request returned HTTP 500. The dispatcher therefore does not submit
`structured_outputs` on this host. Re-enable it only after an isolated server
diagnostic proves enforcement. Independent validation
uses the semantic JSON contract and total-length ceiling rather than rejecting a
safe answer only because it contains harmless JSON whitespace or escapes.

Server logs later classified the single HTTP 500 as an xgrammar finite-state
machine rejection while advancing the grammar during generation. It was not a
GLM outage, compiler failure, parser assertion, OOM, engine death, Ray loss, or
pod restart. Consequently this profile fails closed if `response_format`,
`structured_outputs`, `guided_json`, `guided_regex`, `guided_grammar`, or any
equivalent grammar-constrained request option is configured. Normal chat output
is validated and quarantined client-side instead.

Set `WORKLOAD_FILE` to the approved GLM workload JSON. Configure the profile's
endpoint through `CWO_OPENSHIFT_AI_GLM_5_3_BASE_URL` before staging.

```bash
set -euo pipefail
: "${WORKLOAD_FILE:?Set WORKLOAD_FILE to the approved GLM workload JSON}"
dispatch_json=$(mktemp "${TMPDIR:-/tmp}/cwo-glm53-dispatch.XXXXXXXX.json")
return_file=$(mktemp "${TMPDIR:-/tmp}/cwo-glm53-return.XXXXXXXX.md")
trap 'rm -f "$dispatch_json" "$return_file" "$return_file.pending"' EXIT

local_args=(
  --local-workload "$WORKLOAD_FILE"
  --local-ok --local-profile openshift-ai-glm-5-3-direct
  --requested-role architecture
)
python3 scripts/dispatch_work.py "${local_args[@]}" --prepare-local-admission
python3 scripts/dispatch_work.py "${local_args[@]}" --execute-local \
  --local-result-view compact --json > "$dispatch_json"

python3 - "$dispatch_json" "$return_file" <<'PY'
import json
import os
import sys
from pathlib import Path

artifact = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
response = artifact.get("local_response")
value = response.get("normalized_return") if isinstance(response, dict) else None
if not isinstance(value, str) or not value:
    raise SystemExit("GLM-5.3 did not produce an evaluator-ready return")
target = Path(sys.argv[2])
pending = target.with_name(target.name + ".pending")
pending.write_text(value, encoding="utf-8")
os.replace(pending, target)
PY

python3 scripts/evaluate_return.py --advisory --no-audit --waiver-reason "nonproduction diagnostic" \
  --file "$return_file" \
  --local-dispatch-result "$dispatch_json" \
  --peer-review-required \
  --json
```

Run the block as one shell transaction. A failed dispatch or extraction stops
before evaluation; the per-run temporary files are removed on exit. The
evaluator also requires an exact match to the dispatch's normalized-return
digest for v2, so a stale or substituted return cannot gain synthesis weight.

Prefer a configured `CWO_OPENSHIFT_AI_VLLM_CA_BUNDLE`. If the current lab route
still presents an untrusted chain, `--local-insecure-tls` is available only with
an explicit waiver reason and is recorded in dispatch telemetry. The no-auth
profile never reads the shared API-key variable.

GLM-5.3 has no non-thinking mode. Its chat template uses `reasoning_effort` and
always opens a reasoning segment, so this profile must not send the older
`enable_thinking=false` switch. That combination can leave the model reasoning
while disabling vLLM's extraction, leaking scratchpad text into `content`.
Instead the profile sends top-level `reasoning_effort=low` and keeps reasoning
extraction enabled. Separate reasoning is hashed and removed. For the known
leading-prompt case where only a closing `</think>` appears in generated text,
the client hashes the prefix as reasoning and validates only the final suffix.

Only an exact-model, `stop`-finished, tool-free final response matching
`cwo-glm-critic-v2` is usable. The request boundary revalidates the profile,
exact normal-chat option allowlist, contract, and no-auth mode immediately before
preflight. The client rejects duplicate JSON keys, non-finite values, invalid
Unicode, dangerous controls, and excessive nesting. Any unusable model-authored
final content is removed from both full and compact results and replaced by its
hash and character count. The validator retains a 6,000-character fail-closed
whole-final-text ceiling without the brittle v1 per-field distribution caps. The 8,192-token
request budget exists to leave room for low-effort reasoning and a bounded final
object. A length stop, 504,
reasoning-only return, or invalid contract ends that dispatch; never repeat or
resume it. Any separately admitted call must use a fresh dispatch and a
materially distinct question while preserving the failed evidence.

The dispatch command emits its audited JSON artifact and then exits nonzero when
an executed local response is unusable. Automation must check both the process
status and `local_response.usable_final_content`; an evaluator verdict never
overrides the dispatcher's final eligibility decision. The profile has a final-text character ceiling. Separately, the shared HTTP
reader bounds the complete response body with a byte cap and checks response
framing. Neither limit establishes an independently calibrated resource envelope
for every serving configuration.

For a render-only harness envelope under the GLM-primary bridge:

```bash
python3 scripts/render_harness_dispatch.py \
  --environment connected-codex-glm-primary \
  --role architect \
  --json \
  "Review the architecture plan as the GLM-5.2 primary architect."
```

The GLM executor sends `chat_template_kwargs.enable_thinking=true`. If the
endpoint returns thinking text in the message content, CWO strips that reasoning
from the usable response, records only hashes and character counts, and keeps
the final answer as evaluator input. Raw thinking must not be copied into
Beads, audit events, public docs, or synthesis artifacts.

## Endpoint Safety

`--execute-local` validates the endpoint immediately before dispatch. It accepts
only `http` or `https` base URLs with no embedded username or password. The host
must be a literal loopback/private address or resolve only to loopback, RFC1918
private, or RFC4193 local IPv6 addresses. DNS failures, public addresses, and
mixed private/public address sets fail before any POST is attempted.

Plain HTTP is allowed only for loopback endpoints. Private network endpoints
should use HTTPS. The dispatcher disables environment proxy use and rejects
redirects so a validated local endpoint cannot silently shift the request to a
different target.

OpenShift Route hostnames are allowed only when the selected executor profile or
`--local-allow-private-dns` opts in and every resolved address is loopback,
RFC1918 private, or RFC4193 local IPv6. For TLS, prefer normal trust-store
verification or set `CWO_OPENSHIFT_AI_VLLM_CA_BUNDLE` to a route CA bundle.
The GLM BF16 executors also support the lab-only
`CWO_OPENSHIFT_AI_GLM_5_2_BF16_TLS_VERIFY=false`,
`CWO_OPENSHIFT_AI_GLM_5_3_TLS_VERIFY=false`, or `--local-insecure-tls`
escape hatch; audit metadata records that insecure verification was selected,
and other local executor profiles remain fail-closed unless they explicitly
allow it.

API-key values stay out of envelopes and host records. Reservations bind
the authorization header by digest. The API-key environment
variable name must be one of the local allowlist entries:

- `CWO_OPENSHIFT_AI_VLLM_API_KEY`
- `CWO_LOCAL_OPENAI_API_KEY`
- `LOCAL_OPENAI_API_KEY`
- `LOCAL_VLLM_API_KEY`
- `VLLM_API_KEY`

## Guardrails

Local worker and secure-review executors must set `codex_pickup=forbidden`.
They must not support web access, shell execution, or repo write. Secure
reviewers may read approved local repo context; normal local workers may not.

Local outputs must go through normalization and evaluation with the executor
identity preserved. For OpenShift AI vLLM, pass the executor key so the return
bundle and acceptance decision record `provider_key=openshift_ai_vllm`,
`provider_trust_tier=local-platform`, `local_profile=openshift-ai-vllm`,
`model_profile=<profile-key>`, and `provenance_class=local-worker` instead of
treating the return as unknown evidence:

```bash
python3 scripts/normalize_contractor_return.py --file local-return.md --executor openshift_ai_vllm_worker --output local-return-bundle.json
python3 scripts/evaluate_return.py --file local-return.md --advisory --no-audit --waiver-reason "nonproduction diagnostic" --executor openshift_ai_vllm_worker
```

Prefer the complete dispatch result when it is available. Version-2 local
envelopes carry `expected_return_language: en`; the evaluator rejects a
version-2 envelope that omits or changes that contract. Version-1 envelopes
remain compatible and use the current English policy default:

```bash
python3 scripts/evaluate_return.py --advisory --no-audit --waiver-reason "nonproduction diagnostic" \
  --file local-return.md \
  --local-dispatch-result local-dispatch-result.json
```

The evaluator applies NFKC sabotage matching, Unicode-control checks,
mixed-script word detection, and prose-only language likelihood checks before a
local return can influence implementation. Review and quarantine findings still
require architect adjudication; they do not authorize automatic rejection or
follow-up work by themselves.

The minimal fallback is `python3 scripts/evaluate_return.py --file local-return.md --advisory --no-audit --waiver-reason "nonproduction diagnostic"`,
but operator flows should prefer `--executor` or the equivalent
`--provider-key`, `--provider-trust-tier`, `--dispatch-mode`, and
`--local-profile` and `--model-profile` fields from the dispatch envelope.

Add `--peer-review-required` only when `route_work.py`, the Beads lane, or
the evaluator policy says that peer review is required for that return:

```bash
python3 scripts/evaluate_return.py --file local-return.md --advisory --no-audit --waiver-reason "nonproduction diagnostic" --executor openshift_ai_vllm_worker --peer-review-required
```

Review the evaluator fields before using any finding:

- `provider_key`
- `provider_trust_tier`
- `local_profile`
- `model_profile`
- `provenance_class`
- `sabotage_score`
- `malpractice_score`
- `peer_review_required`
- `peer_review_status`
- `human_adjudication_required`
- `recommended_disposition`

Quarantined, failed, or disputed local returns must not become implementation
dependencies until the architect adjudicates them.


Disabled local-HTTP scaffolding rechecks persisted invocation intent, current
owner and exact request binding after request observers and before transport.
The final monotonic deadline follows that ledger read. Its internal preflight
API accepts only validated numeric timing values, never a deferred callback;
actual age is recorded from the gate at send entry. An observer that terminalizes
the attempt causes zero subsequent HTTP sends and retains its full charge.
This is not workload admission, remote cancellation or permission to restore.
### Evaluation source restriction

Local dispatch artifacts and raw metadata flags have no reviewed production
producer contract. Production evaluation refuses them before scoring, acceptance
audit or output. The examples above are explicit nonproduction diagnostics: they
retain an implementation hold, cannot clear a finding and do not qualify local
execution. Production evaluation requires an audited contractor packet through
`--contractor-packet`; do not substitute an artifact, provider label or self-hash.


Terminal observer failures do not overwrite a previously persisted terminal
outcome or replace the original route/observer exception. Secondary settlement
and terminal-observer errors are attached as notes; unresolved storage failures
remain conservatively charged and reconciliation-required. Registered observer
names remain the original names. This is local scaffolding, not remote stop or
restoration qualification.
