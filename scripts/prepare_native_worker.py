#!/usr/bin/env python3
"""CLI entry points for original native-worker packets and returns."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from cwo_core import native_worker_packet_builder as _builder
from cwo_core.paths import assert_safe_output_path
from cwo_core.util import atomic_write_text
ALLOWED_BUDGET_FIELDS = _builder.ALLOWED_BUDGET_FIELDS
NATIVE_PRECOMMIT_RECEIPT_SCHEMA = _builder.NATIVE_PRECOMMIT_RECEIPT_SCHEMA
NATIVE_PRECOMMIT_STATE_SCHEMA = _builder.NATIVE_PRECOMMIT_STATE_SCHEMA
NATIVE_TOOL_ENFORCEMENT_OVERRIDE_SCHEMA = _builder.NATIVE_TOOL_ENFORCEMENT_OVERRIDE_SCHEMA
NATIVE_WORKER_COMMITMENT_SCHEMA = _builder.NATIVE_WORKER_COMMITMENT_SCHEMA
NATIVE_WORKER_PACKET_SCHEMA = _builder.NATIVE_WORKER_PACKET_SCHEMA
NATIVE_WORKER_RETURN_SCHEMA = _builder.NATIVE_WORKER_RETURN_SCHEMA
NATIVE_WORK_PLAN_SCHEMA = _builder.NATIVE_WORK_PLAN_SCHEMA
OPERATIVE_ROLES = _builder.OPERATIVE_ROLES
_render_prompt = _builder._render_prompt
build_native_worker_packet = _builder.build_native_worker_packet
canonical_work_estimate_sha256 = _builder.canonical_work_estimate_sha256
require_native_operative_dispatch = _builder.require_native_operative_dispatch
validate_native_worker_packet = _builder.validate_native_worker_packet
validate_native_worker_return = _builder.validate_native_worker_return


def __getattr__(name: str) -> object:
    return getattr(_builder, name)


def _load_json_payload(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"unable to read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON in {path}: {exc}") from exc


def _emit_payload(payload: dict[str, Any], output: str | None) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if output:
        atomic_write_text(assert_safe_output_path(Path(output)), rendered)
    else:
        print(rendered)


def validate_schema_files() -> list[str]:
    for relative in [
        NATIVE_WORKER_PACKET_SCHEMA,
        NATIVE_WORKER_RETURN_SCHEMA,
        NATIVE_WORK_PLAN_SCHEMA,
        NATIVE_WORKER_COMMITMENT_SCHEMA,
        NATIVE_PRECOMMIT_STATE_SCHEMA,
        NATIVE_PRECOMMIT_RECEIPT_SCHEMA,
        NATIVE_TOOL_ENFORCEMENT_OVERRIDE_SCHEMA,
    ]:
        path = Path(relative)
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return [f"{relative} is not valid JSON: {exc}"]
    return []


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, validate, and render native-worker packets and returns."
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    build = subcommands.add_parser("build", help="Build a native-worker packet.")
    build.add_argument("--bead-id", required=True)
    build.add_argument("--lane", required=True)
    build.add_argument("--workdir", required=True)
    build.add_argument("--allowed-path", action="append", required=True, dest="allowed_paths")
    build.add_argument("--acceptance-check", action="append", required=True, dest="acceptance_checks")
    build.add_argument("--work-plan")
    build.add_argument("--worker-commitment")
    build.add_argument("--precommit-receipt")
    build.add_argument("--trusted-session-id")
    build.add_argument("--attested-model")
    build.add_argument("--requested-model")
    build.add_argument("--operative-routing", help="Resolved operative route JSON for the exact selected model.")
    build.add_argument("--permitted-tool", action="append", dest="permitted_tools")
    build.add_argument("--tool-profile", choices=["mutating-core-resources-v2", "read-only-core-resources-v2"])
    build.add_argument("--forbidden-tool", action="append", dest="forbidden_tools")
    build.add_argument("--tool-enforcement-override")
    for field in sorted(ALLOWED_BUDGET_FIELDS):
        build.add_argument("--" + field.replace("_", "-"), type=int, dest=field)
    build.add_argument("--validation-root-packet-id")
    build.add_argument("--validation-parent-packet-id")
    build.add_argument("--validation-attempt", type=int, choices=[0, 1], default=0)
    build.add_argument("--output")

    validate_cmd = subcommands.add_parser("validate", help="Validate a native-worker packet.")
    validate_cmd.add_argument("packet")

    render = subcommands.add_parser("render", help="Render a bounded native-worker task prompt.")
    render.add_argument("packet")

    validate_return = subcommands.add_parser(
        "validate-return", help="Validate a native-worker return against a packet."
    )
    validate_return.add_argument("--packet", required=True)
    validate_return.add_argument("--return", required=True, dest="return_path")

    for command in (build, validate_cmd, render, validate_return):
        command.add_argument("--current-authority-file")
        command.add_argument("--current-authority-sha256")
    return parser.parse_args()


def main(
    *,
    current_authority: Any = None,
) -> None:
    args = _parse_args()
    from cwo_core.private_authority_input import private_authority_arguments
    from model_catalog_startup import configure_cli_model_catalog

    try:
        supplied = private_authority_arguments(args.current_authority_file, args.current_authority_sha256)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if supplied:
        if current_authority is not None and supplied['current_authority'] != current_authority:
            raise SystemExit("conflicting current-authority inputs")
        current_authority = supplied['current_authority']
    errors = validate_schema_files()
    if errors:
        raise SystemExit(errors[0])

    if args.command == "build":
        configure_cli_model_catalog(OPERATIVE_ROLES)
        overrides = {
            field: getattr(args, field)
            for field in ALLOWED_BUDGET_FIELDS
            if getattr(args, field) is not None
        }
        work_plan = _load_json_payload(args.work_plan) if args.work_plan else None
        worker_commitment = _load_json_payload(args.worker_commitment) if args.worker_commitment else None
        precommit_receipt = _load_json_payload(args.precommit_receipt) if args.precommit_receipt else None
        operative_routing = _load_json_payload(args.operative_routing) if args.operative_routing else None
        tool_enforcement_override = (
            _load_json_payload(args.tool_enforcement_override)
            if args.tool_enforcement_override
            else None
        )
        packet = build_native_worker_packet(
            bead_id=args.bead_id,
            lane=args.lane,
            workdir=args.workdir,
            allowed_paths=args.allowed_paths,
            acceptance_checks=args.acceptance_checks,
            work_plan=work_plan,
            worker_commitment=worker_commitment,
            precommit_receipt=precommit_receipt,
            trusted_session_id=args.trusted_session_id,
            attested_model=args.attested_model,
            budget_overrides=overrides,
            validation_root_packet_id=args.validation_root_packet_id,
            validation_parent_packet_id=args.validation_parent_packet_id,
            validation_attempt=args.validation_attempt,
            requested_model=args.requested_model,
            operative_routing=operative_routing,
            permitted_tools=args.permitted_tools,
            tool_profile=args.tool_profile,
            current_authority=current_authority,
            forbidden_tools=args.forbidden_tools,
            tool_enforcement_override=tool_enforcement_override,
        )
        _emit_payload(packet, args.output)
        return

    if args.command == "validate":
        packet = _load_json_payload(args.packet)
        errors = validate_native_worker_packet(packet, current_authority=current_authority)
        if errors:
            raise SystemExit("packet validation failed:\n- " + "\n- ".join(errors))
        print("packet valid")
        return

    if args.command == "render":
        packet = _load_json_payload(args.packet)
        work_plan = packet.get("work_plan")
        require_native_operative_dispatch(
            "operative-prompt-render",
            release_evidence=(
                packet.get("release_evidence")
                if isinstance(packet.get("release_evidence"), dict)
                else None
            ),
            expected_packet_id=str(packet.get("packet_id") or ""),
            expected_work_plan_sha256=(
                canonical_work_estimate_sha256(work_plan)
                if isinstance(work_plan, dict)
                else None
            ),
            expected_precommit_receipt_sha256=(
                str(packet.get("precommit_receipt_sha256"))
                if isinstance(packet.get("precommit_receipt_sha256"), str)
                else None
            ),
        )
        configure_cli_model_catalog(OPERATIVE_ROLES)
        errors = validate_native_worker_packet(packet, dispatchable=True, current_authority=current_authority)
        if errors:
            raise SystemExit("packet validation failed:\n- " + "\n- ".join(errors))
        print(_render_prompt(packet))
        return

    if args.command == "validate-return":
        packet = _load_json_payload(args.packet)
        packet_errors = validate_native_worker_packet(packet, current_authority=current_authority)
        if packet_errors:
            raise SystemExit("packet validation failed:\n- " + "\n- ".join(packet_errors))
        native_return = _load_json_payload(args.return_path)
        return_errors = validate_native_worker_return(packet, native_return)
        if return_errors:
            raise SystemExit("return validation failed:\n- " + "\n- ".join(return_errors))
        print("return valid")
        return

    raise SystemExit(f"unknown command: {args.command!r}")


if __name__ == "__main__":
    main()
