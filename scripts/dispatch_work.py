#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import socket as socket
import time as time
from typing import Any
from urllib import request as request

from generate_manual_dispatch_prompt import (
    content_free_route,
    load_packet_file,
    read_task_segments,
    render_packet_prompt,
    render_prompt,
    require_packet_workload,
    screen_export,
    write_export,
)
from model_catalog_startup import configure_cli_model_catalog
from routing_cli_options import (
    DISCLOSURE_ESCALATION_HELP, add_local_route_arguments, add_route_boundary_arguments, route_decision_options,
)

from cwo_core import local_http_dispatch as local_http, return_advisory
from cwo_core.codex_critic_capture import prepare_codex_critic_request
from cwo_core.dispatch_workload import WorkloadRefused, read_export_workload
from cwo_core.errors import CWOError, CWOPolicyError
import local_http_admission
from cwo_core.host_records import HostRecordError, configured_store
from cwo_core.invocation_ledger import InvocationTimeout
from cwo_core.model_role_overlay import CLAUDE_ROLE, ModelRoleOverlayError, configured_overlay
from cwo_core.prepared_outbound import PreparedSource
from cwo_core.outbound_screen import ScreeningArgumentParser, screen_request as screen_request, withheld_diagnostics
from cwo_core.reasoning_effort import effort_arguments, failed_default_delivery
from cwo_core.review_inputs import discover_review_issue, managed_review_profile, require_review_inputs
from cwo_core.risk_features import add_risk_narrowing_arguments, refuse_risk_narrowing_arguments
from cwo_core.routing import (
    classify_work,
    current_authority_file_arguments,
    executor_policy_violations,
    resolve_data_sensitivity,
)
from cwo_core.audit import (
    enforce_contracting_quota,
    record_audit_event,
)
from cwo_core.telemetry import telemetry_fields
from cwo_core.waivers import add_waiver_reason_argument, require_waiver_reason, waiver_audit_fields
from cwo_core.policy import (
    ASTRA_CRITIC_EXECUTOR, CLAUDE_CRITIC_EXECUTOR, GEMINI_CRITIC_EXECUTOR,
    configured_claude_critic, executor_config, load_policy, model_selection_provenance,
)
from cwo_core.util import (
    artifact_hash,
    make_dispatch_id,
)
from cwo_core.packet_provenance import label_rehearsal, rehearsal_result, require_packet_export_approval
from cwo_core.packets import contractor_packet_language_metadata, redact_text

from cwo_core.local_http_dispatch import (
    GLM_CRITIC_JSON_SCHEMA as GLM_CRITIC_JSON_SCHEMA, GLM_CRITIC_V1_JSON_SCHEMA as GLM_CRITIC_V1_JSON_SCHEMA,
    StrictJSONError as StrictJSONError,
    strict_json_loads as strict_json_loads, NoRedirectHandler as NoRedirectHandler,
    PinnedHTTPConnection as PinnedHTTPConnection, PinnedHTTPSConnection as PinnedHTTPSConnection,
    PinnedHTTPHandler as PinnedHTTPHandler, PinnedHTTPSHandler as PinnedHTTPSHandler,
    local_executor_fallback as local_executor_fallback, endpoint_url as endpoint_url,
    local_response_contract_prompt as local_response_contract_prompt,
    validate_local_response_contract as validate_local_response_contract,
    render_local_critic_return as render_local_critic_return,
    quarantine_local_response_content as quarantine_local_response_content,
    validate_local_endpoint_base_url as validate_local_endpoint_base_url,
    pinned_local_endpoint_address as pinned_local_endpoint_address, local_tls_settings as local_tls_settings,
    local_ssl_context as local_ssl_context,
    validate_local_api_key_env_name as validate_local_api_key_env_name, local_transport as local_transport,
    local_request_options as local_request_options,
    local_request_options_override as local_request_options_override,
    validate_local_execution_binding as validate_local_execution_binding,
    sanitize_local_response_payload as sanitize_local_response_payload,
    project_local_response_payload as project_local_response_payload,
    dispatch_job_label as dispatch_job_label, build_local_envelope as build_local_envelope,
    require_access_profile_online_for_execution as require_access_profile_online_for_execution,
    local_model_preflight_url as local_model_preflight_url,
    LOCAL_INVOCATION_AVAILABLE as LOCAL_INVOCATION_AVAILABLE,
    LOCAL_INVOCATION_UNAVAILABLE as LOCAL_INVOCATION_UNAVAILABLE,
    QUALIFIED_REVIEW_INVOCATION_AVAILABLE as QUALIFIED_REVIEW_INVOCATION_AVAILABLE,
    QUALIFIED_REVIEW_INVOCATION_UNAVAILABLE as QUALIFIED_REVIEW_INVOCATION_UNAVAILABLE,
    require_local_http_workload as require_local_http_workload,
    execute_local_envelope as execute_local_envelope, prepared_provider as prepared_provider,
    require_audited_local_execution as require_audited_local_execution,
    record_local_execution as record_local_execution,
)

_canonical_json_hash = local_http._canonical_json_hash
_read_local_http_response = local_http._read_local_http_response
_preflight_local_model = local_http._preflight_local_model
_prepare_local_http = local_http._prepare_local_http
_require_original_local_configuration = local_http._require_original_local_configuration

LOCAL_COMPLETION_STATUSES = {
    "completed",
    "content-unsafe",
    "contract-invalid",
    "output-budget-exhausted",
    "empty-final-content",
    "malformed-response",
}


LOCAL_UNUSABLE_RESPONSE_EXIT_CODE = 4


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not a valid integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError(f"{value!r} must be a positive integer")
    return parsed


def local_response_telemetry(local_response: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(local_response, dict):
        return {}
    response_payload = local_response.get("response")
    rendered = json.dumps(response_payload, sort_keys=True) if isinstance(response_payload, (dict, list)) else str(response_payload or "")
    usage = response_payload.get("usage") if isinstance(response_payload, dict) and isinstance(response_payload.get("usage"), dict) else {}
    completion_status = str(local_response.get("completion_status") or "malformed-response")
    if completion_status not in LOCAL_COMPLETION_STATUSES:
        completion_status = "malformed-response"
    usable = completion_status == "completed" and local_response.get("usable_final_content") is True
    preflight = local_response.get("model_preflight") if isinstance(local_response.get("model_preflight"), dict) else {}
    return telemetry_fields(
        telemetry_status="completed" if usable else "failed",
        telemetry_missing_reason=None if usable else f"local-response-{completion_status}",
        completion_status=completion_status,
        agent_model_calls=1 if usable else 0,
        attempted_model_calls=1,
        usable_model_calls=1 if usable else 0,
        incomplete_model_calls=0 if usable else 1,
        retry_count=0,
        input_tokens=usage.get("prompt_tokens") or usage.get("input_tokens"),
        output_tokens=usage.get("completion_tokens") or usage.get("output_tokens"),
        total_tokens=usage.get("total_tokens"),
        elapsed_seconds=local_response.get("elapsed_seconds"),
        local_status_code=local_response.get("status_code"),
        local_response_sha256=artifact_hash(rendered),
        local_response_chars=len(rendered),
        raw_response_sha256=local_response.get("raw_response_sha256"),
        raw_response_chars=local_response.get("raw_response_chars"),
        thinking_parser=local_response.get("thinking_parser"),
        reasoning_stripped=local_response.get("reasoning_stripped"),
        reasoning_malformed=local_response.get("reasoning_malformed"),
        reasoning_chars=local_response.get("reasoning_chars"),
        reasoning_sha256=local_response.get("reasoning_sha256"),
        response_truncated=local_response.get("response_truncated"),
        finish_reasons=local_response.get("finish_reasons"),
        usable_final_content=local_response.get("usable_final_content"),
        final_content_sha256=local_response.get("final_content_sha256"),
        final_content_chars=local_response.get("final_content_chars"),
        response_model_status=local_response.get("response_model_status"),
        model_preflight_status=preflight.get("status"),
        model_preflight_required_model=preflight.get("required_model"),
        model_preflight_response_sha256=preflight.get("response_sha256"),
        model_preflight_response_chars=preflight.get("response_chars"),
        model_preflight_observed_model_count=preflight.get("observed_model_count"),
        model_preflight_elapsed_ms=preflight.get("elapsed_ms"),
        preflight_to_post_ms=preflight.get("to_post_ms"),
        preflight_attempts=1 if preflight else 0,
        preflight_successes=1 if preflight.get("status") == "passed" else 0,
        post_attempts=1,
        usable_post_responses=1 if usable else 0,
        incomplete_post_responses=0 if usable else 1,
        forbidden_response_fields=local_response.get("forbidden_response_fields"),
        forbidden_response_sha256=local_response.get("forbidden_response_sha256"),
        provider_error_present=local_response.get("provider_error_present"),
        provider_error_sha256=local_response.get("provider_error_sha256"),
        payload_validation_error=local_response.get("payload_validation_error"),
        content_security_status=local_response.get("content_security_status"),
    )


def compact_local_response(local_response: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(local_response, dict):
        return None
    fields = (
        "status_code",
        "completion_status",
        "usable_final_content",
        "final_content",
        "final_content_sha256",
        "final_content_chars",
        "elapsed_seconds",
        "raw_response_sha256",
        "raw_response_chars",
        "raw_response_bytes",
        "request_payload_sha256",
        "request_options_sha256",
        "thinking_parser",
        "reasoning_stripped",
        "reasoning_malformed",
        "reasoning_chars",
        "reasoning_sha256",
        "response_truncated",
        "finish_reasons",
        "response_model_status",
        "model_preflight",
        "forbidden_response_fields",
        "forbidden_response_sha256",
        "ignored_empty_response_fields",
        "provider_error_present",
        "provider_error_sha256",
        "payload_validation_error",
        "content_security_status",
        "response_contract",
        "server_structured_outputs_status",
        "response_contract_status",
        "response_contract_errors",
        "response_contract_diagnostics",
        "quarantined_content_sha256",
        "quarantined_content_chars",
        "normalized_return",
        "normalized_return_sha256",
        "normalized_return_chars",
        "evaluation",
    )
    return {key: local_response.get(key) for key in fields if key in local_response}


def compact_local_envelope(envelope: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(envelope, dict):
        return None
    fields = (
        "envelope_type",
        "version",
        "dispatch_id",
        "bead_id",
        "epic_id",
        "executor_key",
        "provider_key",
        "provider_trust_tier",
        "access_profile",
        "local_profile",
        "model_profile",
        "model",
        "auth_mode",
        "expected_return_language",
        "expected_return_language_source",
        "share_boundary",
        "job_description_label",
        "endpoint_path",
        "transport_binding_sha256",
        "timeout_seconds",
        "max_input_chars",
        "thinking_parser",
        "response_sanitization",
        "response_contract",
        "server_structured_outputs_status",
        "forbidden_request_options",
        "allowed_request_options",
        "max_final_chars",
        "quarantine_contract_invalid_content",
        "quarantine_unusable_content",
        "tls_verify",
        "tls_verify_source",
        "tls_binding_sha256",
        "execution_enabled",
    )
    compact = {key: envelope.get(key) for key in fields if key in envelope}
    options = envelope.get("request_options")
    if isinstance(options, dict):
        compact["request_options_sha256"] = artifact_hash(
            json.dumps(options, sort_keys=True, separators=(",", ":"))
        )
        compact["request_option_keys"] = sorted(options)
        for key in ("max_tokens", "reasoning_effort", "include_reasoning"):
            if key in options:
                compact[key] = options[key]
        structured_outputs = options.get("structured_outputs")
        if isinstance(structured_outputs, dict):
            compact["structured_outputs_kind"] = next(
                (
                    key
                    for key in ("json", "regex", "choice", "grammar")
                    if structured_outputs.get(key) is not None
                ),
                None,
            )
            compact["structured_outputs_sha256"] = artifact_hash(
                json.dumps(structured_outputs, sort_keys=True, separators=(",", ":"))
            )
    return compact


def compact_local_route(route: dict[str, Any]) -> dict[str, Any]:
    selected = route.get("selected_executor") if isinstance(route.get("selected_executor"), dict) else {}
    return {
        "route": route.get("route"),
        "task_class": route.get("task_class"),
        "risk_level": route.get("risk_level"),
        "share_boundary": route.get("share_boundary"),
        "recommended_executor": route.get("recommended_executor"),
        "selected_executor": {
            key: selected.get(key)
            for key in (
                "key",
                "display_name",
                "provider_key",
                "provider_trust_tier",
                "dispatch_mode",
                "access_profile",
                "local_profile",
                "model_profile",
            )
            if key in selected
        },
    }


def local_execution_exit_code(local_response: dict[str, Any] | None) -> int:
    if not isinstance(local_response, dict):
        return LOCAL_UNUSABLE_RESPONSE_EXIT_CODE
    if (
        local_response.get("completion_status") == "completed"
        and local_response.get("usable_final_content") is True
    ):
        return 0
    return LOCAL_UNUSABLE_RESPONSE_EXIT_CODE


def record_prepared_dispatch(dispatch_id: str, *, provider: str | None,
                             request_sha256: str, packet_sha256: str | None = None,
                             bead_id: str | None = None, executor: str | None = None,
                             evaluation_metadata: dict[str, Any] | None = None) -> str:
    """Record preparation without turning caller/model labels into identity.

    A manual prompt or local HTTP request does not attest an actual model,
    reasoning effort or session. These unknowns cannot clear peer review.
    """
    return configured_store().write_dispatch(
        dispatch_id=dispatch_id, dispatch_role="executor", provider=prepared_provider(executor, provider),
        model_family=None, model_id=None, reasoning_effort=None, session_id=None,
        request_sha256=request_sha256, packet_sha256=packet_sha256,
        bead_id=bead_id, executor=executor, provider_key=provider,
        evaluation_metadata=evaluation_metadata,
    )


def local_request_sha256(envelope: dict[str, Any]) -> str:
    """Digest the same model request bytes constructed by local execution."""
    payload = {'model': envelope['model'], 'messages': envelope['messages'], 'temperature': 0}
    payload.update(envelope['request_options'])
    return hashlib.sha256(json.dumps(payload).encode('utf-8')).hexdigest()


def audited_dispatch(args: argparse.Namespace) -> bool:
    return args.audit and (args.execute_local or not args.rehearsal)


def _packet_dispatch_epic(packet, args):
    epic = packet.get("epic_id")
    return (epic or args.epic) if args.rehearsal else epic


def require_requested_local_execution(args: argparse.Namespace) -> None:
    if args.execute_local:
        if not local_http.LOCAL_INVOCATION_AVAILABLE:
            raise SystemExit(LOCAL_INVOCATION_UNAVAILABLE)
        require_audited_local_execution(args)


def codex_dispatch_reasoning(route: dict[str, Any]) -> dict[str, str] | None:
    selected = route["selected_executor"]
    if selected.get("provider_key") != "internal_codex":
        return None
    role = {"codex_worker": "worker", "main_thread_review": "reviewer", "main_thread": "lead"}.get(
        selected.get("dispatch_mode"))
    return (route.get("codex_reasoning") or {}).get(role)


def packet_model_metadata(packet: dict[str, Any]) -> dict[str, Any]:
    if packet["executor"] == CLAUDE_CRITIC_EXECUTOR:
        return claude_dispatch_model_metadata(packet["executor"], packet.get("executor_transport"))
    if packet["executor"] != GEMINI_CRITIC_EXECUTOR:
        return {}
    summary = packet["bead_summary"]
    segments = [str(summary.get(key, "")) for key in ("title", "description", "acceptance_criteria")]
    route = classify_work("\n".join(segments), text_segments=segments)
    return {"codex_review_reasoning": route["codex_reasoning"]["reviewer"]}


def codex_dispatch_metadata(route: dict[str, Any]) -> dict[str, Any]:
    reasoning = codex_dispatch_reasoning(route)
    if reasoning is None:
        return {}
    metadata = {"codex_reasoning": reasoning}
    if route.get("codex_retry_evidence"):
        metadata["codex_retry_evidence"] = route["codex_retry_evidence"]
    return metadata


def claude_dispatch_model_metadata(executor: str, transport: object) -> dict[str, Any]:
    if executor != CLAUDE_CRITIC_EXECUTOR:
        return {}
    overlay = configured_overlay()
    configured = configured_claude_critic(overlay=overlay)
    model, effort = configured['model'], configured['effort']
    if not isinstance(transport, dict) or (transport.get('model'), transport.get('effort')) != (model, effort):
        raise SystemExit('The prepared Claude model or effort has changed. Prepare a new dispatch with the current selection.')
    return {'model_selection': model_selection_provenance(CLAUDE_ROLE, model, effort, overlay=overlay)}


def codex_dispatch_command_settings(route: dict[str, Any]) -> dict[str, tuple[str, str]]:
    reasoning = codex_dispatch_reasoning(route)
    return {"codex_effort_arguments": effort_arguments(reasoning["reasoning_effort"])} if reasoning else {}


def _retry_evidence(args: argparse.Namespace, task: str) -> dict[str, Any]:
    if args.retry_dispatch is None:
        return {}
    if not args.bead or args.retry_dispatch == args.dispatch_id:
        raise SystemExit("--retry-dispatch requires the original --bead and a new dispatch ID")
    evidence = failed_default_delivery(configured_store(), args.retry_dispatch, args.bead,
                                       hashlib.sha256(task.encode("utf-8")).hexdigest())
    if evidence is None:
        raise SystemExit("No rejected default-effort return matches the original dispatch, Bead and request")
    return {"failed_delivery": evidence}


def _check_retry_options(args: argparse.Namespace) -> None:
    if args.retry_dispatch is not None and (args.packet or args.execute_local):
        raise SystemExit("--retry-dispatch is available for internal Codex task preparation")
    if args.second_opinion_critic and (not args.workload or args.packet or args.execute_local or args.rehearsal or not args.audit):
        raise SystemExit("--second-opinion-critic requires a standalone audited --workload preparation")


def _select_astra_critic(args, route):
    if args.second_opinion_critic is None:
        return
    members = route["critic_route"].get("second_opinion_panel", {}).get("members", [])
    member = next((row for row in members if row["executor"] == ASTRA_CRITIC_EXECUTOR), None)
    candidate = next((row for row in route["ranked_executors"] if row["key"] == ASTRA_CRITIC_EXECUTOR), None)
    if not member or not candidate or candidate["policy_violations"] or route["hard_stops"]:
        raise SystemExit("The current second-opinion panel must select Astra and satisfy routing policy.")
    route.update(route="architect-review", recommended_executor=ASTRA_CRITIC_EXECUTOR,
                 selected_executor=candidate, external_contract_allowed=False)
    route["codex_reasoning"]["reviewer"]["reasoning_effort"] = member["reasoning_effort"]


def _record_critic_route(args, dispatch_id, task, metadata, executor):
    try:
        workload = read_export_workload(args.workload)
        prepare_codex_critic_request(configured_store(), dispatch_id, request=task.encode('utf-8'),
            bead_id=args.bead, workload=workload, evaluation_metadata=metadata, executor=executor)
    except (WorkloadRefused, CWOPolicyError) as exc:
        raise SystemExit(str(exc)) from exc


def record_route_preparation(args: argparse.Namespace, route: dict[str, Any], task: str,
                             dispatch_id: str, manual_prompt: str | None,
                             local_envelope: dict[str, Any] | None, *, manual_phase: bool = False,
                             outbound_metadata: dict[str, Any] | None = None) -> None:
    if (not args.audit or getattr(args, 'rehearsal', False) or getattr(args, 'execute_local', False)
            or (manual_prompt is not None) != manual_phase):
        return
    metadata = {
        'share_boundary': route.get('share_boundary'),
        'job_description_label': dispatch_job_label(route),
        'dispatch_mode': route['selected_executor']['dispatch_mode'],
        'peer_review_required': route.get('peer_review_required', True),
        'provider_conflict_domains': route.get('provider_conflict_domains', []),
        **codex_dispatch_metadata(route),
        **(outbound_metadata or {}),
        **claude_dispatch_model_metadata(route['recommended_executor'], route['selected_executor'].get('transport')),
    }
    if route['recommended_executor'] in ('codex_architecture_critic', ASTRA_CRITIC_EXECUTOR):
        _record_critic_route(args, dispatch_id, task, metadata, route['recommended_executor'])
        return
    request_sha256 = (
        local_request_sha256(local_envelope) if local_envelope
        else hashlib.sha256((manual_prompt or task).encode('utf-8')).hexdigest()
    )
    record_prepared_dispatch(
        dispatch_id, provider=route['selected_executor'].get('provider_key'),
        request_sha256=request_sha256, bead_id=args.bead, executor=route['recommended_executor'],
        evaluation_metadata=metadata,
    )


def _local_workload_arguments(args, files):
    if args.prepare_local_admission:
        require_audited_local_execution(args)
        if args.execute_local or args.rehearsal or not args.local_workload:
            raise SystemExit('--prepare-local-admission requires --local-workload and a separate audited preparation')
    if not args.local_workload:
        if args.execute_local:
            require_local_http_workload(None)
        return None
    if args.packet or args.file or args.text:
        raise SystemExit('--local-workload supplies the original task and cannot be combined with --packet, --file or text')
    if not args.local_ok or not (args.execute_local or args.prepare_local_admission):
        raise SystemExit('--local-workload requires --local-ok and an explicit preparation or execution mode')
    return local_http_admission.LocalWorkload.read(args.local_workload, files)


def _local_workload_task(args, workload, files):
    if workload is None:
        return read_task_segments(' '.join(args.text).strip() or None, args.file, captures=files)
    route, node = workload.route_node()
    args.bead = args.bead or route.get('parent_id')
    args.epic = args.epic or route.get('aggregate_id')
    args.dispatch_id = args.dispatch_id or node['id']
    return [workload.task(node)]


def require_local_review_inputs(task: str, route: dict[str, Any], bead_id: str | None) -> None:
    if route["selected_executor"]["dispatch_mode"] not in {"local_openai_compatible", "local_secure_review"}:
        return
    profile = managed_review_profile(discover_review_issue(bead_id), text=task)
    if not profile:
        return
    approved_task = redact_text(task, require_policy_patterns=True)
    require_review_inputs(profile["required_inputs"], approved_task)
    if f"Expert profile: {profile['persona_file']}" not in approved_task.splitlines():
        raise SystemExit("review input handoff blocked; add the assigned expert profile reference to the approved task")
    route["assigned_review_job_description_label"] = profile["job_description_label"]


def _stage_requested_local_admission(args, workload, task, route, dispatch_id, files):
    if not args.prepare_local_admission:
        return
    selected = route['selected_executor']
    if selected['dispatch_mode'] not in {'local_openai_compatible', 'local_secure_review'}:
        raise SystemExit('--prepare-local-admission requires a local worker route')
    envelope = build_local_envelope(task=task, route=route, dispatch_id=dispatch_id,
                                    bead_id=args.bead, epic_id=args.epic, args=args)
    _stage_local_envelope(args, workload, envelope, selected, files)


def _stage_local_envelope(args, workload, envelope, selected, files):
    wire = _prepare_local_http(envelope, selected, args, None, files)
    _require_original_local_configuration(envelope, args, wire)
    binding = local_http_admission.stage(workload, envelope, wire.request, wire.preflight)
    wire.capture.require_unchanged(wire.source)
    record = record_local_execution(envelope, selected, wire.request_payload_sha256, admission=binding)
    print(json.dumps({'dispatch_id': envelope['dispatch_id'], 'admission_sha256': binding['binding_sha256'],
                      'host_record_sha256': record}, sort_keys=True))
    raise SystemExit(0)


def _screen_return_workload(args, workload, files):
    if args.screen_return is None:
        return
    if (workload is None or args.rehearsal or args.external_ok or args.allow_disclosure_escalation
            or args.allow_offline_access_profile):
        raise SystemExit('--screen-return requires --local-ok and an audited local workload')
    if args.local_profile not in {None, 'openshift-ai-vllm'}:
        raise SystemExit('return screening uses the openshift-ai-vllm local profile')
    try:
        _run_return_screening(args, workload, files)
    except HostRecordError as exc:
        raise SystemExit(str(exc)) from exc


def _require_return_screening_eligibility(route, text, args):
    sensitivity = resolve_data_sensitivity(text, load_policy('routing-policy'),
                                           data_sensitivity=args.data_sensitivity)['data_sensitivity']
    violations = executor_policy_violations(
        route['selected_executor'], task_class=route['task_class'], risk=route['risk_level'],
        share_boundary=route['share_boundary'], sensitivity=sensitivity, external_ok=False,
        local_ok=args.local_ok, local_profile=args.local_profile,
    )
    if violations:
        raise SystemExit('return screening policy refused: ' + '. '.join(violations))


def _run_return_screening(args, workload, files):
    store = configured_store()
    original, node = workload.route_node()
    text = workload.screening_text(node)
    target = return_advisory.require_target(store, args.screen_return, return_advisory.source_digest(text))
    dispatch_id = args.dispatch_id or node['id']
    if dispatch_id == args.screen_return:
        raise SystemExit('return screening requires a separate classifier dispatch')
    selected = executor_config(return_advisory.EXECUTOR)
    route = {'selected_executor': selected, 'recommended_executor': return_advisory.EXECUTOR,
             'share_boundary': args.share_boundary, 'task_class': 'classification', 'risk_level': 'low'}
    _require_return_screening_eligibility(route, text, args)
    envelope = build_local_envelope(task=return_advisory.render_task(text), route=route, dispatch_id=dispatch_id,
                                    bead_id=args.bead or original['parent_id'],
                                    epic_id=args.epic or original['aggregate_id'], args=args)
    envelope[return_advisory.BINDING_KEY] = return_advisory.binding(target, envelope['model'])
    envelope['messages'][0]['content'] = return_advisory.SYSTEM_PROMPT
    envelope['messages_sha256'] = _canonical_json_hash(envelope['messages'])
    if args.prepare_local_admission:
        require_access_profile_online_for_execution(envelope, args)
        _stage_local_envelope(args, workload, envelope, selected, files)
    response = execute_local_envelope(envelope, selected, args, workload=workload, source_files=tuple(files))
    print(json.dumps(response['return_advisory'], sort_keys=True))
    raise SystemExit(0 if response['usable_final_content'] else LOCAL_UNUSABLE_RESPONSE_EXIT_CODE)


def main() -> None:
    # Diagnostics before the final screen can repeat caller input; withhold any the screen refuses.
    with withheld_diagnostics("dispatch_work"):
        try:
            _main()
        except (InvocationTimeout, ModelRoleOverlayError) as exc:
            raise SystemExit(str(exc)) from exc


def _main() -> None:
    parser = ScreeningArgumentParser("dispatch_work", description="Prepare a manual dispatch artifact from a route result or packet.")
    parser.add_argument("text", nargs="*")
    parser.add_argument("--file")
    parser.add_argument("--packet", help="Boundary-gated JSON contractor packet from build_contractor_packet.py.")
    parser.add_argument("--workload", help="Whole-route sizing JSON and selected node for a managed dispatch.")
    parser.add_argument("--second-opinion-critic", choices=["astra"], help="Prepare an approved Astra review workload.")
    parser.add_argument(
        "--allow-degraded-packet",
        action="store_true",
        help="Allow dispatch of a packet that omits the expert profile after validation.",
    )
    parser.add_argument(
        "--allow-unlinked-packet",
        action="store_true",
        help="Rehearse with a valid packet without a matching packet_built audit event.",
    )
    parser.add_argument(
        "--allow-raw-manual-prompt",
        action="store_true",
        help="Render an external manual prompt without a packet for local rehearsal.",
    )
    parser.add_argument(
        "--rehearsal",
        action="store_true",
        help="Permit degraded/no-audit dispatch preparation only as a local rehearsal.",
    )
    parser.add_argument("--mode", choices=["manual"], default="manual")
    parser.add_argument("--external-ok", action="store_true")
    parser.add_argument("--allow-disclosure-escalation", action="store_true", help=DISCLOSURE_ESCALATION_HELP)
    add_local_route_arguments(parser)
    parser.add_argument("--local-base-url", help="OpenAI-compatible local endpoint base URL.")
    parser.add_argument("--local-model", help="Model name for local OpenAI-compatible dispatch.")
    local_auth = parser.add_mutually_exclusive_group()
    local_auth.add_argument("--local-api-key-env", help="Environment variable containing the local endpoint API key.")
    local_auth.add_argument("--local-api-key-file", help="Private file containing the local endpoint API key.")
    parser.add_argument("--local-timeout", type=int, help="Timeout in seconds for --execute-local.")
    parser.add_argument(
        "--local-max-tokens",
        type=_positive_int,
        help="Override the OpenAI max_tokens request option for local dispatch.",
    )
    parser.add_argument(
        "--local-thinking",
        choices=["default", "on", "off"],
        default="default",
        help="Override local request chat_template_kwargs.enable_thinking.",
    )
    parser.add_argument(
        "--local-allow-private-dns",
        action="store_true",
        help="Allow private DNS route hostnames that resolve only to local/private addresses.",
    )
    parser.add_argument("--local-ca-bundle", help="CA bundle path for HTTPS local endpoint verification.")
    parser.add_argument(
        "--local-insecure-tls",
        action="store_true",
        help="Lab-only: disable TLS verification when the selected local executor profile explicitly allows it.",
    )
    parser.add_argument("--execute-local", action="store_true", help="Actually POST a local-worker envelope to the endpoint.")
    parser.add_argument("--local-workload", help="Original whole-route planning JSON and selected node for local HTTP.")
    parser.add_argument("--screen-return", metavar="SOURCE_DISPATCH_ID",
                        help="Classify the selected workload's exact received return through configured local vLLM.")
    parser.add_argument("--prepare-local-admission", action="store_true",
                        help="Stage the exact screened local HTTP admission in the host chain without sending.")
    parser.add_argument(
        "--local-result-view",
        choices=["full", "compact"],
        default="full",
        help="Emit the historical full sanitized local result or a compact final-content and telemetry view.",
    )
    parser.add_argument(
        "--allow-offline-access-profile",
        action="store_true",
        help="Permit execution when the selected access profile is marked offline. Requires --waiver-reason.",
    )
    add_route_boundary_arguments(parser)
    parser.add_argument("--requested-role", action="append", default=[])
    parser.add_argument("--bead")
    parser.add_argument("--epic")
    parser.add_argument("--dispatch-id")
    parser.add_argument("--retry-dispatch", help="Reference the original rejected default-effort Codex delivery.")
    parser.set_defaults(audit=True)
    parser.add_argument("--audit", dest="audit", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-audit", dest="audit", action="store_false", help="Do not append the default audit event.")
    parser.add_argument("--json", action="store_true")
    add_waiver_reason_argument(parser)
    parser.add_argument("--current-authority", help="Current v3 routing evidence JSON; not a dispatch grant.")
    add_risk_narrowing_arguments(parser)
    args = parser.parse_args()
    refuse_risk_narrowing_arguments(args, source="dispatch_work.py")
    require_requested_local_execution(args)
    _check_retry_options(args)
    if not args.audit and not args.rehearsal:
        raise SystemExit("--no-audit is allowed only with --rehearsal for local tests or rehearsals")
    require_waiver_reason(
        args,
        [
            "allow_degraded_packet",
            "allow_unlinked_packet",
            "allow_raw_manual_prompt",
            "allow_disclosure_escalation",
            "local_allow_private_dns",
            "local_insecure_tls",
            "allow_offline_access_profile",
            "audit",
        ],
    )

    files: list = []
    workload = _local_workload_arguments(args, files)
    _screen_return_workload(args, workload, files)
    if args.packet:
        packet = load_packet_file(args.packet, captures=files)
        inputs = {"packet": packet, "options": vars(args)}
        input_capture = PreparedSource.capture(inputs, files)
        require_packet_export_approval(
            packet, allow_degraded_packet=args.allow_degraded_packet,
            allow_unlinked_packet=args.allow_unlinked_packet, rehearsal=args.rehearsal,
        )
        expected_language, expected_language_source = contractor_packet_language_metadata(packet)
        captured = input_capture.value()
        manual_prompt = label_rehearsal(render_packet_prompt(captured["packet"]), args.rehearsal)
        input_capture.require_unchanged(captured)
        input_capture.require_unchanged(inputs)
        artifact = {
            "dispatch_id": packet.get("dispatch_id"),
            "bead_id": packet.get("bead_id"),
            "epic_id": _packet_dispatch_epic(packet, args),
            "executor_key": packet.get("executor"),
            "provider_key": packet.get("provider_key"),
            "provider_trust_tier": packet.get("provider_trust_tier"),
            "dispatch_mode": "manual_ui",
            "share_boundary": packet.get("share_boundary"),
            "disclosure_stage": packet.get("disclosure_stage"),
            "packet_sha256": packet.get("packet_sha256"),
            "packet_version": packet.get("packet_version"),
            "expected_return_language": expected_language,
            "expected_return_language_source": expected_language_source,
            "manual_prompt": manual_prompt,
            **rehearsal_result(args.rehearsal),
        }
        # The quota check only reads the audit log; consumption is the audit
        # event below. The exact output is screened before that event and
        # before anything is printed.
        quota_info = enforce_contracting_quota(
            artifact["epic_id"],
            packet["executor"],
            "external-contract",
            dispatch_id=packet.get("dispatch_id"),
            packet_sha256=packet.get("packet_sha256"),
        )
        artifact.update(quota_info)
        source = {"inputs": inputs, "artifact": artifact}
        screened_output = screen_export(
            json.dumps(artifact, indent=2, sort_keys=True) if args.json else artifact["manual_prompt"], as_json=args.json
        )
        sizing = require_packet_workload(args.workload, captured["packet"], manual_prompt, files, rehearsal=args.rehearsal)
        input_capture.require_unchanged(inputs)
        prepared = PreparedSource.capture(source, files).bind(source, screened_output)
        if audited_dispatch(args):
            record_prepared_dispatch(
                artifact["dispatch_id"], provider=artifact["provider_key"],
                packet_sha256=artifact["packet_sha256"],
                request_sha256=hashlib.sha256(manual_prompt.encode("utf-8")).hexdigest(),
                bead_id=artifact["bead_id"], executor=artifact["executor_key"],
                evaluation_metadata={
                    "share_boundary": artifact["share_boundary"],
                    "job_description_label": packet.get("job_description_label"),
                    "dispatch_mode": "manual_ui", "peer_review_required": True,
                    "expected_return_language": expected_language,
                    "expected_return_language_source": expected_language_source,
                    "dispatch_workload": sizing,
                    **packet_model_metadata(packet),
                    **prepared.metadata(),
                },
            )
            prepared.require_unchanged(source, screened_output.data)
            profile = packet.get("expert_profile") if isinstance(packet.get("expert_profile"), dict) else {}
            transport = packet.get("executor_transport") if isinstance(packet.get("executor_transport"), dict) else {}
            record_audit_event(
                {
                    "event_type": "dispatch_prepared",
                    "quota_event_type": quota_info.get("quota_event_type"),
                    "quota_stage": "consumed",
                    "dispatch_id": artifact["dispatch_id"],
                    "bead_id": artifact["bead_id"],
                    "epic_id": artifact["epic_id"],
                    "executor_key": artifact["executor_key"],
                    "provider_key": artifact["provider_key"],
                    "provider_trust_tier": artifact["provider_trust_tier"],
                    "access_profile": packet.get("access_profile"),
                    "executor_external": quota_info.get("executor_external"),
                    "dispatch_mode": artifact["dispatch_mode"],
                    "share_boundary": artifact["share_boundary"],
                    "disclosure_stage": artifact["disclosure_stage"],
                    "quota_remaining": quota_info.get("quota_remaining"),
                    "packet_sha256": artifact["packet_sha256"],
                    **prepared.metadata(),
                    **waiver_audit_fields(args, ["allow_degraded_packet", "allow_unlinked_packet", "audit"]),
                    **telemetry_fields(
                        telemetry_kind="manual_dispatch",
                        telemetry_status="prepared",
                        telemetry_missing_reason="manual-dispatch-usage-unavailable",
                        agent_model_calls=1,
                        retry_count=0,
                        model=transport.get("model") or transport.get("default_model_label"),
                        model_label=transport.get("default_model_label"),
                        provider_family=packet.get("provider_family"),
                        provider_retention_class=packet.get("provider_retention_class"),
                        job_description_label=packet.get("job_description_label"),
                        expert_profile=profile.get("path"),
                        expert_profile_path=profile.get("path"),
                        expected_return_language=expected_language,
                        expected_return_language_source=expected_language_source,
                    ),
                }
            )
        write_export(screened_output, prepared=prepared, source=source)
        return

    task_segments = _local_workload_task(args, workload, files)
    task = "\n\n".join(task_segments)
    configure_cli_model_catalog()
    try:
        route = classify_work(
            task,
            text_segments=task_segments,
            **route_decision_options(args),
            local_profile=args.local_profile,
            **_retry_evidence(args, task),
            **current_authority_file_arguments(args.current_authority),
        )
        _select_astra_critic(args, route)
    except CWOError as exc:
        raise SystemExit(str(exc))
    if route.get("route") == "external-contract" and not args.allow_raw_manual_prompt:
        raise SystemExit(
            "external manual dispatch requires --packet; for local rehearsal use --allow-raw-manual-prompt with --rehearsal"
        )
    if route.get("route") == "external-contract" and args.allow_raw_manual_prompt and not args.rehearsal:
        raise SystemExit("--allow-raw-manual-prompt requires --rehearsal and must not be used as production dispatch evidence")
    require_local_review_inputs(task, route, args.bead)
    if args.allow_raw_manual_prompt:
        task = redact_text(task)
    dispatch_id = args.dispatch_id or make_dispatch_id(args.bead or "unassigned")
    inputs = {"task": task, "segments": task_segments, "route": route, "options": vars(args)}
    input_capture = PreparedSource.capture(inputs, files)
    captured = input_capture.value()
    manual_prompt = (label_rehearsal(render_prompt(captured["task"], captured["route"]), args.rehearsal)
                     if route["selected_executor"]["dispatch_mode"] == "manual_ui" else None)
    input_capture.require_unchanged(captured)
    input_capture.require_unchanged(inputs)
    _stage_requested_local_admission(args, workload, task, route, dispatch_id, files)
    # Reads the audit log only; consumption is recorded by the audit event.
    quota_info = enforce_contracting_quota(
        args.epic,
        route["recommended_executor"],
        route["route"],
        dispatch_id=dispatch_id,
    )
    local_envelope = (
        build_local_envelope(
            task=task,
            route=route,
            dispatch_id=dispatch_id,
            bead_id=args.bead,
            epic_id=args.epic,
            args=args,
        )
        if route["selected_executor"]["dispatch_mode"] in {"local_openai_compatible", "local_secure_review"}
        else None
    )
    local_response = None
    # The host record must exist before a local invocation or prompt export.
    record_route_preparation(args, route, task, dispatch_id, manual_prompt, local_envelope)
    if args.execute_local:
        if not local_envelope:
            raise SystemExit("--execute-local is only valid for local worker dispatch routes")
        input_capture.require_unchanged(inputs)
        local_response = execute_local_envelope(local_envelope, route["selected_executor"], args,
                                                workload=workload, source_files=tuple(files))

    artifact = {
        "dispatch_id": dispatch_id,
        "bead_id": args.bead,
        "epic_id": args.epic,
        # A manual export is copied out, so its route carries no credential-named field.
        "route": content_free_route(route) if manual_prompt is not None else route,
        "dispatch_mode": route["selected_executor"]["dispatch_mode"],
        "manual_prompt": manual_prompt,
        "local_envelope": local_envelope,
        "local_response": local_response,
        **rehearsal_result(args.rehearsal),
        **codex_dispatch_command_settings(route),
        **quota_info,
    }
    screened_output = None
    prepared_metadata = {}
    input_capture.require_unchanged(inputs)
    source = {"inputs": inputs, "artifact": artifact}
    capture = PreparedSource.capture(source, files)
    if manual_prompt is not None:
        # A manual export's exact output is screened before the audit event
        # that records the dispatch and before anything is printed.
        screened_output = screen_export(
            json.dumps(artifact, indent=2, sort_keys=True) if args.json else manual_prompt, as_json=args.json
        )
        prepared = capture.bind(source, screened_output)
        prepared_metadata = prepared.metadata()
        record_route_preparation(args, route, task, dispatch_id, manual_prompt, local_envelope,
                                 manual_phase=True, outbound_metadata=prepared_metadata)
        prepared.require_unchanged(source, screened_output.data)
    if audited_dispatch(args):
        selected_executor = route["selected_executor"]
        dispatch_mode = artifact["dispatch_mode"]
        job_label = dispatch_job_label(route)
        is_local_dispatch = dispatch_mode in {"local_openai_compatible", "local_secure_review"}
        base_telemetry = telemetry_fields(
            telemetry_kind="local_dispatch" if is_local_dispatch else ("manual_dispatch" if dispatch_mode == "manual_ui" else "dispatch"),
            telemetry_status="completed" if local_response else "prepared",
            telemetry_missing_reason=None if local_response else "dispatch-usage-unavailable-until-execution",
            agent_model_calls=1 if (local_response or dispatch_mode == "manual_ui") else 0,
            retry_count=0,
            model=(local_envelope or {}).get("model"),
            provider_family=selected_executor.get("provider_family"),
            provider_retention_class=selected_executor.get("provider_retention_class"),
            access_profile=selected_executor.get("access_profile"),
            job_description_label=job_label,
            local_status_code=(local_response or {}).get("status_code") if local_response else None,
            execution_enabled=bool(args.execute_local),
            endpoint_path=(local_envelope or {}).get("endpoint_path"),
            timeout_seconds=(local_envelope or {}).get("timeout_seconds"),
            max_input_chars=(local_envelope or {}).get("max_input_chars"),
            allow_private_dns=(local_envelope or {}).get("allow_private_dns"),
            allow_insecure_tls=(local_envelope or {}).get("allow_insecure_tls"),
            tls_verify=(local_envelope or {}).get("tls_verify"),
            tls_verify_source=(local_envelope or {}).get("tls_verify_source"),
            tls_ca_bundle_env=(local_envelope or {}).get("tls_ca_bundle_env"),
            tls_ca_bundle_configured=(local_envelope or {}).get("tls_ca_bundle_configured"),
            thinking_parser=(local_envelope or {}).get("thinking_parser"),
            response_sanitization=(local_envelope or {}).get("response_sanitization"),
            expected_return_language=(local_envelope or {}).get("expected_return_language"),
            expected_return_language_source=(local_envelope or {}).get("expected_return_language_source"),
        )
        base_telemetry.update(local_response_telemetry(local_response))
        record_audit_event(
            {
                "event_type": "dispatch_prepared",
                "quota_event_type": quota_info.get("quota_event_type"),
                "quota_stage": "consumed",
                "dispatch_id": dispatch_id,
                "bead_id": args.bead,
                **waiver_audit_fields(
                    args,
                    [
                        "allow_raw_manual_prompt",
                        "allow_disclosure_escalation",
                        "local_allow_private_dns",
                        "local_insecure_tls",
                        "allow_offline_access_profile",
                        "audit",
                    ],
                ),
                "epic_id": args.epic,
                "executor_key": route["recommended_executor"],
                "provider_key": route["selected_executor"].get("provider_key"),
                "provider_trust_tier": route["selected_executor"].get("provider_trust_tier"),
                "access_profile": route["selected_executor"].get("access_profile"),
                "executor_external": quota_info.get("executor_external"),
                "dispatch_mode": artifact["dispatch_mode"],
                "share_boundary": args.share_boundary,
                "local_profile": args.local_profile,
                "quota_remaining": quota_info.get("quota_remaining"),
                **prepared_metadata,
                **base_telemetry,
            }
        )
    rendered_artifact = artifact
    if args.local_result_view == "compact" and local_envelope is not None:
        rendered_artifact = {
            "dispatch_id": dispatch_id,
            "bead_id": args.bead,
            "epic_id": args.epic,
            "dispatch_mode": artifact["dispatch_mode"],
            "route": compact_local_route(route),
            "local_envelope": compact_local_envelope(local_envelope),
            "local_response": compact_local_response(local_response),
            "local_telemetry": local_response_telemetry(local_response),
            **quota_info,
        }
    if screened_output is not None:
        write_export(screened_output, prepared=prepared, source=source)
    elif args.json:
        print(json.dumps(rendered_artifact, indent=2, sort_keys=True))
    else:
        # A local route's envelope is shown to the operator, not exported for
        # pasting; its content is screened where it is sent (local HTTP).
        print(json.dumps(rendered_artifact.get("local_envelope") or rendered_artifact.get("route"), indent=2, sort_keys=True))
    if args.execute_local:
        exit_code = local_execution_exit_code(local_response)
        if exit_code:
            raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
