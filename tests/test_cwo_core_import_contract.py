from __future__ import annotations

import ast
import importlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


ALLOWED_IMPORTS = {
    "accepted_tool_library": {
        "audit", "beads", "host_records", "manual_delivery", "native_pool_qualification_patch",
        "private_artifact", "supervision.registered_findings_commands", "supervision.registered_pool_approval",
    },
    "local_http_admission": {
        "host_records", "invocation_ledger", "local_invocation", "offline_admission",
        "offline_admission_receipt", "packets", "return_advisory",
    },
    "local_http_dispatch": {
        "access_profiles", "adjudication", "host_acceptance", "host_records", "invocation_ledger", "local_http_admission",
        "outbound_screen", "policy", "prepared_outbound", "private_artifact", "return_advisory",
        "return_language", "supervision.registered_review", "util",
    },
    "native_worker_packet_builder": {
        "checked_command_sequence", "model_identities", "native_containment", "native_precommit",
        "native_tool_isolation", "native_worker_contracts", "native_worker_packet", "operative_routing",
        "paths", "policy", "util", "work_sizing",
    },
    "supervision.completed_adjudication": {
        "adjudication", "adjudication_binding", "adjudication_source", "host_acceptance", "host_records",
        "host_return_intake", "peer_review", "peer_review_identity", "policy", "supervision",
        "supervision.registered_review",
    },
    "supervision.delegate_internal_work": {
        "model_identities", "native_authority", "native_worker_packet_builder", "offline_admission", "routing",
        "standing_delegation", "supervision", "supervision.registered_n1", "util",
    },
    "supervision.guarded_artifact_target": {
        "maintenance_authority", "native_authority", "offline_validation_snapshot", "supervision",
        "supervision.offline_artifact_validation", "supervision.offline_host_files",
    },
    "supervision.offline_admitted_n1": {
        "invocation_ledger", "offline_admission", "offline_admission_receipt", "supervision",
        "supervision.offline_admitted_methods", "supervision.offline_n1_host",
    },
    "supervision.offline_artifact_validation": {
        "maintenance_authority", "offline_validation_snapshot", "supervision", "supervision.offline_host_files",
        "supervision.offline_n1_host", "supervision.registered_host_roots",
    },
    "supervision.offline_n1_host": {
        "git_store", "native_control", "offline_validation_snapshot", "supervision", "supervision.live_thread",
        "supervision.offline_host_files", "supervision.offline_profile_adapter",
        "supervision.registered_host_roots", "supervision.registered_n1", "supervision.transport.errors",
        "workspace_capture",
    },
    "supervision.registered_finite_input": {
        "native_authority", "ownership_producer", "prepared_outbound", "protocol_frames", "supervision",
        "supervision.registered_n1",
    },
    "supervision.registered_finite_tool_calls": {
        "protocol_frames", "supervision", "supervision.registered_finite_input", "supervision.registered_n1",
        "supervision.transport.registered_tool_observations",
    },
    "supervision.model_selection": {"model_identities", "policy"},
    "supervision.registered_n1": {
        "host_records", "host_return_intake", "maintenance_authority", "model_identities", "native_control",
        "native_live_availability", "native_pool_contracts", "peer_review_identity", "supervision", "supervision.model_selection",
        "supervision.offline_admitted_methods", "supervision.offline_admitted_n1",
        "supervision.offline_artifact_validation", "supervision.registered_containment",
        "supervision.registered_containment_observations", "supervision.registered_finite_tool_calls",
        "supervision.registered_host_roots", "supervision.registered_n1_qualification",
        "supervision.registered_n1_workflow", "supervision.registered_provider_network",
        "supervision.transport", "supervision.transport.app_server", "supervision.transport.errors",
        "supervision.transport.registered", "supervision.transport.registered_requests",
        "supervision.turn_observations", "work_sizing",
    },
    "supervision.registered_n1_workflow": {
        "adjudication_binding", "adjudication_source", "maintenance_authority", "native_authority",
        "supervision", "supervision.completed_adjudication", "supervision.delegate_internal_work",
        "supervision.guarded_artifact_target", "supervision.offline_artifact_validation",
        "supervision.registered_host_roots", "supervision.registered_n1", "supervision.registered_review",
        "supervision.offline_host_files", "supervision.registered_worker_login_config",
    },
    "supervision.registered_review": {
        "invocation_ledger", "local_http_dispatch", "local_invocation", "offline_admission",
        "offline_admission_receipt", "routing",
    },
    "offline_admission": {"invocation_ledger", "offline_admission_receipt", "route_feasibility"},
    "supervision.transport.protocol_pipes": {"ownership_producer", "supervision.transport.errors"},
    "supervision.registered_worker_login_config": {"host_records"},
    "supervision.registered_schema_probe": set(),
    "supervision.registered_pool_qualification_capability": {
        "invocation_ledger", "native_pool_contracts", "native_pool_deferred_context", "native_pool_leases",
        "native_pool_qualification_stage", "native_pool_scheduler", "supervision.callback_timing",
        "supervision.registered_pool", "supervision.registered_pool_approval",
        "supervision.registered_pool_containment", "workspace_capture",
    },
    "supervision.registered_pool_containment": {
        "host_records", "maintenance_authority", "native_live_availability", "native_pool_admission",
        "native_pool_qualification_patch", "native_tool_isolation", "outbound_screen", "supervision",
        "supervision.offline_host_files", "supervision.registered_containment",
        "supervision.registered_host_roots", "supervision.registered_n1_qualification",
        "supervision.registered_pool", "supervision.registered_pool_configuration", "worker_patch",
        "supervision.registered_findings_commands", "supervision.transport.app_server", "worker_findings", "worker_sections",
    },
    "supervision.registered_pool_configuration": {
        "native_pool_qualification_errors", "native_tool_isolation", "policy_schema", "supervision.registered_findings_commands",
        "supervision.registered_n1_qualification", "worker_patch",
    },
    "supervision.registered_pool_approval": {
        "beads", "host_records", "manual_delivery", "invocation_ledger", "model_identities", "native_authority", "native_live_availability",
        "native_pool_admission", "native_pool_contracts", "native_pool_qualification_patch",
        "native_pool_qualification_stage", "native_pool_qualification_tasks", "native_pool_workspace",
        "private_artifact", "supervision.registered_n1_qualification",
        "supervision.registered_pool_qualification_capability",
        "supervision.registered_worker_login_config", "worker_patch", "beads_ready_set", "native_tool_isolation", "worker_findings", "worker_sections",
    },
    "supervision.registered_findings_commands": {
        "outbound_screen", "ownership_producer", "supervision.registered_containment_observations",
        "supervision.transport.protocol_pipes", "worker_findings",
    },
    "supervision.registered_pool": {
        "accepted_tool_library", "beads", "host_records", "native_control", "native_live_availability", "native_pool",
        "native_pool_admission", "native_pool_config", "native_pool_contracts", "native_pool_deferred_attestation",
        "native_pool_deferred_context", "native_pool_leases", "native_pool_preflight",
        "native_pool_qualification_errors", "native_pool_qualification_evidence",
        "native_pool_qualification_stage", "native_pool_qualification_tasks", "native_pool_transaction",
        "native_pool_workspace", "native_session_boundary", "native_tool_isolation", "policy_schema",
        "supervision.registered_findings_commands", "supervision.registered_host_roots", "supervision.registered_pool_configuration",
        "supervision.registered_pool_containment", "supervision.registered_pool_qualification_capability",
        "supervision.registered_pool_rollout", "supervision.registered_request_census",
        "supervision.transport", "supervision.transport.app_server", "supervision.transport.private_io",
        "supervision.transport.registered_requests", "supervision.transport.registered_tool_observations", "worker_patch", "worker_findings",
    },
    "supervision.registered_pool_rollout": {"native_pool_qualification_errors", "native_session_boundary"},
    "supervision.original_wire_receipts": {"protocol_frames", "supervision.registered_pool_rollout"},
    "supervision.registered_request_census": {
        "native_session_boundary", "supervision.original_wire_receipts", "supervision.registered_pool_rollout",
    },
    "supervision.registered_n1_qualification": {
        "codex_protocol_capabilities", "host_records", "maintenance_authority", "model_identities",
        "native_session_boundary", "policy", "supervision", "supervision.registered_schema_probe",
        "supervision.transport.registered_tool_observations",
    },
    "supervision.registered_containment": {
        "invocation_ledger", "native_pool_contracts", "offline_admission_receipt",
        "offline_validation_snapshot", "ownership_producer", "process_identity", "supervision",
        "supervision.registered_containment_observations", "supervision.registered_host_roots",
        "supervision.registered_n1_qualification", "supervision.registered_provider_network",
        "supervision.transport.errors", "supervision.transport.protocol_pipes",
    },
    "supervision.offline_host_files": {
        "supervision.registered_host_roots", "supervision.transport.errors", "workspace_capture",
    },
    "release_effect_routes": set(),
    "atomic_spawn": set(),
    "ownership_producer": {"atomic_spawn", "process_identity"},
    "server_request_preparation": {"protocol_frames"},
    "protocol_frames": set(),
    "native_pool_qualification_errors": set(),
    "native_pool_qualification_patch": {"findings_follow_up", "native_pool_qualification_errors",
                                        "native_tool_isolation", "worker_patch", "workspace_capture", "worker_sections"},
    "native_pool_qualification_tasks": {"native_pool_transaction"},
    "offline_admission_receipt": {"invocation_ledger"},
    "offline_validation_snapshot": set(),
    "standing_delegation": {"native_authority", "offline_admission_receipt", "reasoning_effort", "workspace_capture"},
    "access_profiles": {"codex_hook_enforcement", "errors", "policy"},
    "checked_command": {"checked_command_process", "path_contract"},
    "checked_command_process": set(),
    "checked_command_sequence": {"checked_command"},
    "codex_hook_enforcement": {"errors"},
    "codex_protocol_capabilities": set(),
    "codex_protocol_pin": {"policy"},
    "codex_tool_surface": {"native_tool_isolation"},
    "supervision": set(),
    "supervision.callback_timing": {
        "native_canary_contracts",
        "native_pool_capacity",
        "native_pool_contracts",
        "native_pool_schedulability",
        "supervision.transport.app_server",
        "supervision.transport.errors",
    },
    "supervision.containment": {
        "native_turn_dispatch",
        "supervision.transport.app_server",
        "supervision.transport.errors",
    },
    "supervision.live_thread": {
        "codex_tool_surface",
        "native_live_availability",
        "native_pool_contracts",
        "native_session_boundary",
        "native_tool_isolation",
        "native_worker_contracts",
        "supervision.callback_timing",
        "supervision.containment",
        "supervision.session_evidence",
        "supervision.transport.app_server",
        "supervision.transport.errors",
        "workspace",
    },
    "supervision.session_evidence": {
        "codex_tool_surface",
        "native_canary_contracts",
        "native_pool_contracts",
        "native_session_boundary",
        "native_tool_isolation",
        "native_worker_contracts",
        "supervision.transport.app_server",
        "supervision.transport.errors",
        "supervision.turn_observations",
    },
    "supervision.turn_observations": set(),
    "supervision.registered_host_roots": {"supervision.transport.errors"},
    "supervision.registered_provider_network": set(),
    "supervision.registered_containment_observations": {"protocol_frames", "supervision.transport.errors"},
    "supervision.offline_profile_adapter": {"offline_validation_snapshot", "supervision.live_thread"},
    "supervision.offline_admitted_methods": {"supervision.transport.errors"},
    "supervision.transport": set(),
    "supervision.transport.registered_requests": {"invocation_ledger", "protocol_frames"},
    "supervision.transport.registered_tool_observations": {"protocol_frames", "supervision.registered_findings_commands"},
    "supervision.transport.errors": {"native_turn_dispatch"},
    "supervision.transport.registered": {
        "supervision.transport.app_server", "supervision.transport.protocol_pipes",
    },
    "supervision.transport.private_io": {"native_live_campaign_contracts", "supervision.transport.errors"},
    "supervision.transport.app_server": {
        "invocation_ledger", "supervision.registered_containment", "supervision.registered_finite_input", "supervision.registered_finite_tool_calls", "supervision.registered_n1",
        "codex_protocol_capabilities", "codex_tool_surface", "native_canary_contracts",
        "native_live_allocation_ledger", "native_live_availability", "native_pool_contracts",
        "native_pool_deferred_attestation", "native_pool_deferred_context",
        "native_pool_qualification_errors", "native_pool_qualification_patch", "native_pool_transaction",
        "native_session_boundary", "native_tool_isolation", "native_turn_dispatch", "outbound_screen",
        "prepared_outbound", "protocol_frames", "supervision", "supervision.registered_n1_qualification",
        "supervision.original_wire_receipts", "supervision.registered_pool", "supervision.registered_pool_containment",
        "supervision.registered_request_census",
        "supervision.transport.errors", "supervision.transport.private_io",
        "supervision.transport.protocol_pipes", "supervision.transport.registered_requests",
        "supervision.transport.registered_tool_observations", "supervision.registered_findings_commands", "worker_findings",
    },
    "paths": set(),
    "util": set(),
    "chatgpt_urls": set(),
    "path_contract": set(),
    "private_artifact": set(),
    "browser_provenance": {
        "audit", "candidate_identity", "chatgpt_urls", "outbound_screen",
        "packet_provenance", "private_artifact",
    },
    "process_identity": set(),
    "invocation_ledger": {"paths", "process_identity"},
    "local_invocation": {"invocation_ledger", "policy", "prepared_outbound"},
    "policy": {"errors", "model_identities", "model_role_overlay", "paths", "policy_schema", "util"},
    "policy_schema": {"paths", "release_effect_routes"},
    "qualification_target": {"policy", "policy_schema"},
    "model_identity_scope": {"model_identities", "policy", "policy_schema"},
    "routing": {"access_profiles", "errors", "findings_follow_up", "harness", "model_identities", "native_containment", "operative_routing", "policy", "reasoning_effort", "risk_features", "routing_signals", "synthesis", "types", "util", "work_sizing"},
    "findings_follow_up": {"native_authority", "util", "work_sizing", "worker_findings"},
    "reasoning_effort": {"policy", "return_advisory", "risk_features", "routing_signals", "util"},
    "routing_signals": {"util"},
    "adjudication": {"policy", "synthesis_inputs"},
    "adjudication_binding": {"adjudication", "errors", "path_contract", "policy", "returns", "synthesis_inputs"},
    "adjudication_source": {"adjudication", "adjudication_binding", "errors", "synthesis_inputs"},
    "synthesis": {"adjudication", "model_identities", "policy", "synthesis_inputs", "util"},
    "synthesis_inputs": {"policy"},
    "coach": {"direct_lead", "model_identities", "operative_routing", "routing", "synthesis", "types", "util"},
    "direct_lead": {"model_identities", "path_contract", "risk_features", "work_sizing"},
    "frozen_protocol": set(),
    "epic_convergence": set(),
    "packets": {"errors", "paths", "policy", "return_language", "review_inputs", "util"},
    "review_inputs": {"beads", "policy"},
    "packet_provenance": {"audit", "outbound_approval", "packets"},
    "outbound_approval": {"lead_authority", "workspace_capture"},
    "lead_authority": {"errors", "policy_schema", "private_artifact"},
    "model_identities": {"model_role_overlay", "policy"},
    "model_catalog_startup": set(),
    "model_role_overlay": {"host_records", "model_identities", "policy_schema", "private_artifact"},
    "cyber_fallback": {"invocation_ledger", "lead_authority", "model_identities"},
    "outbound_screen": {"policy"},
    "prepared_outbound": {"outbound_screen"},
    "return_common": {"errors", "policy"},
    "return_language": {"errors", "policy", "return_common", "types"},
    "return_sections": {"errors", "policy"},
    "return_boundary": {"return_common", "return_sections"},
    "return_evidence": {"policy_schema", "return_common", "return_sections", "types"},
    "return_risk": {"errors", "peer_review", "policy", "return_common", "return_evidence", "return_language", "return_sections", "types"},
    "peer_review": {"errors", "peer_review_identity"},
    "peer_review_identity": {"adjudication", "errors", "host_records", "model_identities", "model_role_overlay", "peer_review", "policy"},
    "host_records": {"audit", "audit_segments", "errors", "host_record_inventory", "host_record_quarantine", "paths"},
    "host_record_inventory": {"host_records"},
    "host_record_quarantine": {"audit", "audit_segments", "host_record_inventory", "host_records"},
    "host_acceptance": {"browser_provenance", "errors", "host_records", "peer_review", "peer_review_identity",
                        "policy", "policy_schema", "return_advisory", "returns"},
    "audit_segments": {"audit", "host_records"},
    "host_return_intake": {"errors", "peer_review", "policy_schema"},
    "dispatch_workload": {"paths", "policy_schema", "route_feasibility"},
    "route_feasibility": {"native_authority", "work_sizing"},
    "codex_critic_capture": {"dispatch_workload", "errors", "host_acceptance", "host_return_intake", "model_identities",
                             "native_session_boundary", "peer_review", "peer_review_identity", "policy",
                             "outbound_screen", "policy_schema", "reasoning_effort", "return_advisory", "returns"},
    "manual_gemini_critic": {"errors", "host_records", "host_return_intake", "peer_review_identity", "policy", "policy_schema"},
    "return_advisory": {"host_records", "packets", "policy_schema"},
    "return_structure": {"return_sections"},
    "return_tripwires": {"policy", "return_language", "return_structure"},
    "risk_features": {"errors", "policy"},
    "returns": {"peer_review", "policy", "return_boundary", "return_common", "return_evidence", "return_language", "return_risk", "return_sections", "return_tripwires", "types", "util"},
    "workspace": {"native_authority", "native_pool_leases", "path_contract", "paths", "util", "workspace_capture", "workspace_transition"},
    "workspace_capture": {"git_store", "path_contract"},
    "workspace_transition": set(),
    "git_store": set(),
    "workgraph_markdown": set(),
    "telemetry": {"epic_convergence", "peer_review", "peer_review_identity", "policy", "util"},
    "audit": {"audit_segments", "host_record_quarantine", "host_records", "paths", "policy", "telemetry", "util"},
    "waivers": set(),
    "beads": {"paths", "util"},
    "beads_ready_set": {
        "frozen_protocol",
        "model_identities",
        "native_authority",
        "native_capability",
        "native_pool_capacity",
        "native_pool_schedulability",
        "native_tool_isolation",
        "policy",
        "work_sizing",
    },
    "harness": {"access_profiles", "model_identities", "operative_routing", "policy", "util"},
    "native_authority": set(),
    "native_activation_ledger": {"native_authority"},
    "native_activation_preview": {
        "beads",
        "beads_ready_set",
        "model_identities",
        "native_activation_ledger",
        "native_authority",
        "native_capability",
        "native_pool_admission",
        "native_pool_contracts",
        "native_pool_preflight",
        "native_pool_proportionality",
        "native_pool_workspace",
        "native_tool_activation",
        "native_tool_isolation",
        "policy",
        "work_sizing",
        "workspace",
        "workspace_capture",
    },
    "native_capability": {"native_authority"},
    "native_canary_contracts": {"native_authority", "policy_schema"},
    "native_live_campaign_contracts": set(),
    "proportional_execution": {"native_capability", "native_containment"},
    "native_containment": {"native_release", "policy"},
    "native_precommit": {"maintenance_authority", "audit", "model_identities", "native_authority", "native_session", "native_session_boundary", "operative_routing", "paths", "policy", "policy_schema", "util", "workspace"},
    "native_tool_activation": {
        "native_authority",
        "native_pool_admission",
        "native_recovery_authority",
        "native_tool_isolation",
    },
    "native_tool_isolation": {"native_authority", "native_pool_deferred_context", "policy_schema"},
    "native_stop_scope": {"native_authority"},
    "native_pool_admission": {
        "beads",
        "beads_ready_set",
        "native_authority",
        "native_pool_capacity",
        "native_pool_proportionality",
        "native_recovery_authority",
        "policy",
        "policy_schema",
        "work_sizing",
    },
    "native_pool_capacity": {"paths", "policy"},
    "native_pool_capacity_compat": set(),
    "native_pool_schedulability": set(),
    "native_pool_contracts": {
        "native_authority",
        "native_control",
        "native_pool_admission",
        "native_pool_capacity",
        "native_pool_capacity_compat",
        "native_recovery_authority",
        "native_pool_schedulability",
        "native_stop_scope",
        "native_tool_isolation",
        "policy_schema",
    },
    "native_live_allocation_ledger": {
        "audit",
        "native_authority",
        "native_canary_contracts",
        "native_turn_dispatch",
    },
    "native_turn_dispatch": {"frozen_protocol"},
    "native_pool_scheduler": {"native_pool_contracts"},
    "maintenance_native_runtime": {'native_live_availability', 'maintenance_qualification', 'maintenance_image', 'native_precommit', 'native_pool_config', 'native_pool_contracts', 'native_pool_preflight', 'workspace', 'native_control', 'native_tool_isolation', 'native_pool_transaction', 'maintenance_runtime_support', 'native_pool_leases', 'paths', 'policy', 'native_pool_workspace', 'native_pool_admission', 'native_stop_scope', 'supervision.transport.app_server', 'supervision.transport.errors', 'supervision.turn_observations', 'supervision.callback_timing', 'supervision.containment', 'supervision.live_thread', 'supervision.session_evidence', 'native_worker_packet'},
    "maintenance_runtime_support": {'maintenance_authority', 'native_pool_admission', 'native_pool_contracts'},
    "maintenance_authority": {"native_authority", "native_pool_contracts"},
    "maintenance_image": {"native_pool_contracts", "paths"},
    "maintenance_readiness": {"model_identities", "maintenance_authority", "native_pool_contracts", "native_pool_transaction", "native_precommit", "work_sizing"},
    'maintenance_qualification': {'native_live_availability', 'maintenance_image', 'native_tool_isolation', 'native_pool_contracts', 'maintenance_runtime_support', 'maintenance_authority', 'native_authority', 'native_canary_contracts', 'checked_command', 'native_turn_dispatch', 'codex_tool_surface', 'supervision.transport.app_server', 'supervision.transport.errors', 'supervision.containment'},
    'maintenance_release': {'native_precommit', 'native_pool_contracts', 'maintenance_authority', 'maintenance_qualification', 'operative_routing', 'work_sizing', 'native_worker_packet'},
    'private_authority_input': {'native_precommit', 'operative_routing'},

    "requirement_baseline": set(),
    "typed_artifact_requirement": {"requirement_baseline"},
    "candidate_identity": {"git_store", "requirement_baseline", "workspace_capture"},
    "closure_checks": {"requirement_baseline"},
    "manual_delivery": {"accepted_tool_library", "audit", "beads", "candidate_identity", "closure_checks",
                        "evaluator_delivery", "host_records", "process_identity", "requirement_baseline", "util"},
    "evaluator_delivery": {"host_records", "private_artifact", "process_identity"},
    "stage_evidence": set(),
    "stage_completion": {"stage_evidence", "checked_command", "native_pool_transaction"},
    "native_pool_deferred_context": {"native_pool_deferred_attestation", "native_pool_qualification_stage"},
    "native_pool_deferred_attestation": {"native_pool_deferred_context", "native_pool_transaction", "native_tool_isolation", "worker_patch", "worker_sections"},
    "worker_findings": {"frozen_protocol", "native_authority", "outbound_screen", "policy_schema", "protocol_frames"},
    "worker_patch": {"path_contract"},
    "worker_sections": {"native_tool_isolation", "outbound_screen", "worker_patch"},
    "native_pool_qualification_evidence": {
        "native_pool_deferred_context", "native_session_boundary",
    },
    "native_pool_qualification_stage": {
        "invocation_ledger",
        "native_authority",
        "native_live_availability",
        "native_pool_admission",
        "native_pool_contracts",
        "native_pool_deferred_attestation",
        "native_pool_deferred_context",
        "native_pool_leases",
        "native_pool_transaction",
        "native_pool_withdrawal_receipt",
        "native_tool_isolation",
        "policy_schema", "supervision.registered_pool_approval",
        "workspace_capture",
    },
    "native_pool_withdrawal_receipt": {"native_authority", "policy_schema", "private_artifact"},
    "native_pool_transaction": {
        "maintenance_authority",
        "native_live_availability",
        "native_pool_admitted",
        "native_pool_contracts",
        "native_pool_deferred_context",
        "policy_schema",
        "util",
    },
    "native_pool_leases": {"native_pool_contracts", "policy_schema"},
    "native_pool_workspace": {"native_pool_contracts", "workspace", "workspace_capture"},
    "native_pool": {
        "native_authority",
        "native_control",
        "native_pool_admission",
        "native_pool_capacity",
        "native_pool_contracts",
        "native_pool_deferred_context",
        "native_pool_preflight",
        "native_pool_qualification_errors",
        "native_tool_activation",
        "native_pool_leases",
        "native_recovery_authority",
        "native_pool_scheduler",
        "native_pool_schedulability",
        "native_stop_scope",
        "policy_schema",
    },
    "native_pool_admitted": {"native_pool"},
    "native_pool_config": {
        "native_control",
        "native_pool_capacity",
        "native_pool_admission",
        "native_pool_contracts",
        "native_pool_schedulability",
        "native_pool_leases",
        "native_pool_workspace",
        "native_tool_isolation",
        "policy",
        "policy_schema",
    },
    "native_pool_preflight": {
        "native_authority",
        "native_pool_admission",
        "native_pool_capacity",
        "native_pool_contracts",
        "native_pool_schedulability",
        "native_tool_activation",
        "native_tool_isolation",
        "policy_schema",
    },
    "native_pool_proportionality": {
        "native_authority",
        "native_pool_capacity",
        "native_pool_schedulability",
        "policy",
        "policy_schema",
        "work_sizing",
    },
    "native_pool_reporting": {"audit", "native_pool_contracts"},
    "native_release": {
        "maintenance_release", "model_identities", "work_sizing", "native_precommit", "operative_routing", "paths", "policy", "util"},
    "native_control": {"native_authority", "policy_schema"},
    "native_disposition": set(),
    "native_progress": {"native_authority", "native_stop_scope", "policy"},
    "native_recovery": set(),
    "native_recovery_authority": {
        "native_authority",
        "native_live_allocation_ledger",
        "native_recovery_policy",
        "native_retry",
        "policy_schema",
    },
    "native_recovery_policy": {"native_authority"},
    "native_retry": {"native_authority"},
    "native_replanning": {"native_authority", "policy"},
    "native_session": {"native_disposition"},
    "native_session_boundary": {"native_session", "policy_schema"},
    "native_live_availability": set(),
    "native_worker_contracts": {"native_disposition", "policy_schema"},
    "native_worker_packet": {"checked_command_sequence", "model_identities", "native_containment", "native_disposition", "native_precommit", "native_release", "native_replanning", "native_tool_isolation", "native_worker_contracts", "operative_routing", "paths", "policy", "work_sizing"},
    "operative_routing": {"model_identities", "policy", "reasoning_effort", "work_sizing"},
    "execution_enhancement_metrics": set(),
    "execution_status_report": {"audit", "epic_convergence", "execution_enhancement_metrics", "model_identities", "paths", "telemetry"},
    "work_sizing": {"accepted_tool_library", "checked_command", "model_identities", "native_authority", "native_containment",
                    "native_pool_qualification_patch", "native_precommit", "policy", "worker_findings"},
    "public_copy": set(),
    "errors": set(),
    "types": set(),
}


def core_import_targets(node: ast.AST, module: str, is_package: bool) -> set[str]:
    """cwo_core modules one import depends on, named by longest known dotted prefix."""

    candidates: list[list[str]] = []
    if isinstance(node, ast.Import):
        candidates = [alias.name.split(".")[1:] for alias in node.names if alias.name.startswith("cwo_core.")]
    elif isinstance(node, ast.ImportFrom):
        named = node.module.split(".") if node.module else []
        if node.level == 0:
            if named[:1] != ["cwo_core"]:
                return set()
            base = named[1:]
        else:
            package = module.split(".") if is_package else module.split(".")[:-1]
            if node.level - 1 > len(package):
                return {"<outside cwo_core>"}
            base = package[: len(package) - (node.level - 1)] + named
        candidates = ([base] if base else []) + [base + [alias.name] for alias in node.names if alias.name != "*"]
    targets: set[str] = set()
    for parts in candidates:
        known = [".".join(parts[:end]) for end in range(len(parts), 0, -1) if ".".join(parts[:end]) in ALLOWED_IMPORTS]
        targets.add(known[0] if known else parts[0])
    return targets


class CwoCoreImportContractTests(unittest.TestCase):
    def test_r6_package_does_not_reexport_monolith_symbols(self) -> None:
        import cwo_core  # noqa: E402

        public = {name for name in dir(cwo_core) if not name.startswith("_")}
        self.assertLessEqual(public, set(cwo_core.__all__))
        self.assertNotIn("classify_work", public)
        self.assertNotIn("run_bd", public)

    def test_old_monolith_import_path_is_dead(self) -> None:
        old_module = "orchestration" + "_lib"
        sys.modules.pop(old_module, None)
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module(old_module)

    def test_core_paths_resolve_from_package_layout(self) -> None:
        from cwo_core import paths  # noqa: E402

        self.assertEqual(paths.REPO_ROOT, ROOT)
        self.assertEqual(paths.POLICY_DIR, ROOT / "policy")
        self.assertEqual(paths.AUDIT_DIR, paths.HOST_STATE_ROOT)
        self.assertFalse(paths.HOST_STATE_ROOT.is_relative_to(ROOT))
        self.assertEqual(paths.AUDIT_LOG, paths.HOST_STATE_ROOT / "audit.jsonl")

    def test_no_legacy_import_or_patch_target_references_remain(self) -> None:
        legacy_name = "orchestration" + "_lib"
        offenders: list[str] = []
        for directory in [ROOT / "scripts", ROOT / "tests"]:
            for path in sorted(directory.rglob("*.py")):
                if path == Path(__file__).resolve():
                    continue
                text = path.read_text(encoding="utf-8")
                if legacy_name in text:
                    offenders.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(offenders, [])

    def test_r6_runtime_and_independent_dependency_declarations_match(self) -> None:
        # Keep two independent declarations; never replace this test's table
        # with the runtime table and thereby make the direction check circular.
        path = ROOT / "tools" / "ci" / "cwo-core-imports.json"
        runtime_declaration = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(ALLOWED_IMPORTS, {name: set(targets) for name, targets in runtime_declaration.items()})

    def test_r6_cwo_core_dependency_direction(self) -> None:
        core = ROOT / "scripts" / "cwo_core"
        errors: list[str] = []
        for path in sorted(core.rglob("*.py")):
            if path == core / "__init__.py":
                continue
            parts = path.relative_to(core).with_suffix("").parts
            is_package = parts[-1] == "__init__"
            module = ".".join(parts[:-1] if is_package else parts)
            self.assertIn(module, ALLOWED_IMPORTS, path.relative_to(ROOT).as_posix())
            tree = ast.parse(path.read_text(encoding="utf-8"))
            allowed = ALLOWED_IMPORTS[module]
            for node in ast.walk(tree):
                for imported in core_import_targets(node, module, is_package):
                    if imported != module and imported not in allowed:
                        errors.append(f"{module} imports {imported}")
        self.assertEqual(errors, [])

    def test_dependency_direction_names_subpackage_targets(self) -> None:
        cases = {
            ("from cwo_core.routing import classify_work", "coach", False): {"routing"},
            ("import cwo_core.routing.signals", "coach", False): {"routing"},
            ("from . import checked_command", "maintenance_qualification", False): {"checked_command"},
            (
                "from .supervision.transport.app_server import AppServer",
                "maintenance_qualification",
                False,
            ): {"supervision.transport.app_server"},
            (
                "from cwo_core.supervision.transport.errors import AppServerError",
                "supervision.transport.app_server",
                False,
            ): {"supervision.transport.errors"},
            ("from .errors import AppServerError", "supervision.transport.app_server", False): {
                "supervision.transport.errors"
            },
            ("from ...routing import classify_work", "supervision.transport.app_server", False): {"routing"},
            ("from . import errors", "supervision.transport", True): {
                "supervision.transport",
                "supervision.transport.errors",
            },
            ("from cwo_core.unknown_module import thing", "supervision.transport.app_server", False): {
                "unknown_module"
            },
            ("from .... import paths", "supervision.transport.app_server", False): {"<outside cwo_core>"},
            ("import json", "supervision.transport.app_server", False): set(),
            ("from run_native_pool_live_canaries import AppServer", "maintenance_qualification", False): set(),
        }
        for (source, module, is_package), expected in cases.items():
            with self.subTest(source=source, module=module):
                node = ast.parse(source).body[0]
                self.assertEqual(core_import_targets(node, module, is_package), expected)

    def test_preparation_has_exact_isolated_module_contract(self) -> None:
        module_name = "server_request_preparation"
        self.assertEqual(ALLOWED_IMPORTS[module_name], {"protocol_frames"})
        self.assertFalse(any(module_name in targets for targets in ALLOWED_IMPORTS.values()))
        module = importlib.import_module(f"cwo_core.{module_name}")
        self.assertEqual(set(module.__all__), {
            "CAPTURED_VERSION", "EVIDENCE_QUALIFIER", "CONTEXT_PROVENANCE",
            "COMMAND", "FILE", "PERMISSIONS", "PreparationError",
            "Response", "Notification", "ServerRequest", "Correlation",
            "FakeItemContext", "DecisionWork", "PreparedReply",
            "classify_message", "FakeRequestPreparer",
        })

    def test_preparation_stays_outside_operative_supervision_import_graph(self) -> None:
        core = ROOT / "scripts" / "cwo_core"
        module_name = "server_request_preparation"
        module = importlib.import_module(f"cwo_core.{module_name}")
        source = Path(module.__file__).resolve()
        self.assertEqual(source, (core / f"{module_name}.py").resolve())
        self.assertFalse(source.is_relative_to((core / "supervision").resolve()))
        self.assertFalse((core / "supervision" / "transport" / f"{module_name}.py").exists())
        graph: dict[str, set[str]] = {}
        for path in sorted(core.rglob("*.py")):
            parts = path.relative_to(core).with_suffix("").parts
            is_package = parts[-1] == "__init__"
            name = ".".join(parts[:-1] if is_package else parts)
            tree = ast.parse(path.read_text(encoding="utf-8"))
            graph[name] = set()
            for node in ast.walk(tree):
                graph[name].update(core_import_targets(
                    node, name or "__init__", is_package and bool(name),
                ))
        reachable: set[str] = set()
        pending = ["supervision.transport.app_server", "supervision.transport.registered"]
        while pending:
            name = pending.pop()
            if name in reachable:
                continue
            reachable.add(name)
            self.assertIn(name, graph)
            pending.extend(graph[name])
            # Importing a module also executes its ancestor package initializers.
            parts = name.split(".")
            pending.extend(".".join(parts[:end]) for end in range(len(parts)))
        self.assertNotIn(module_name, reachable)

    def test_all_cwo_core_modules_import(self) -> None:
        for module in ALLOWED_IMPORTS:
            with self.subTest(module=module):
                importlib.import_module(f"cwo_core.{module}")

    def test_routing_and_coach_contract_types_import(self) -> None:
        from cwo_core.types import CoachResult, RouteResult  # noqa: E402

        self.assertEqual(CoachResult.__name__, "CoachResult")
        self.assertEqual(RouteResult.__name__, "RouteResult")


if __name__ == "__main__":
    unittest.main()
