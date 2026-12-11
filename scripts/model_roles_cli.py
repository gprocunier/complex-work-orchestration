"""Inspect and manage CWO's user-owned model-role selections."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cwo_core.errors import CWOPolicyError
from cwo_core.model_identities import MODEL_ROLES
from cwo_core.model_role_overlay import OverlaySnapshot, TUNABLE_ROLES, overlay_path, read_overlay, update_overlay
from cwo_core.paths import REPO_ROOT
from cwo_core.policy import effective_model_roles, model_role_rows
from model_catalog_startup import query_cli_model_catalog


def _print_rows(rows: list[dict[str, Any]]) -> None:
    columns = ("role", "model", "effort", "source", "verification_status")
    header = ("Role", "Model", "Effort", "Source", "Verification")
    table = [header, *(tuple(str(row.get(key) or "-") for key in columns) for row in rows)]
    widths = tuple(max(map(len, column)) for column in zip(*table))
    for row in table:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    for row in rows:
        if row.get("reason"):
            print(f"{row['role']}: {row['reason']}")
            if row["source"] == "default":
                print(f"Select a listed model with `cwo models set {row['role']} MODEL`.")


def _catalog(roles: Sequence[str]) -> tuple[dict[str, Any] | None, str | None]:
    if not set(roles).intersection(MODEL_ROLES):
        return None, None
    try:
        return query_cli_model_catalog(), None
    except (OSError, ValueError) as exc:
        return None, str(exc)


def _inspect(args: argparse.Namespace) -> int:
    roles = (args.role,) if args.command == "show" else TUNABLE_ROLES
    overlay = read_overlay()
    config = effective_model_roles(overlay=overlay, fresh=True)
    catalog, error = _catalog(roles)
    rows = model_role_rows(overlay=overlay, config=config, catalog=catalog, roles=roles)
    _print_rows(rows)
    if error:
        print(f"Codex model verification unavailable. {error}", file=sys.stderr)
    return int(args.command == "check" and (
        error is not None or any(row["verification_status"] in {"unchecked", "unavailable"} for row in rows)
    ))


def _validate_snapshot(snapshot: OverlaySnapshot) -> None:
    effective_model_roles(overlay=snapshot, fresh=True)


def _set_role(args: argparse.Namespace) -> None:
    def transform(entries: dict[str, Any]) -> dict[str, Any]:
        prior = entries.get(args.role, {})
        effort = args.effort if args.effort is not None else (
            prior.get("effort") if isinstance(prior, dict) else None
        )
        choice = {"model": args.model}
        if effort is not None:
            choice["effort"] = effort
        return {**entries, args.role: choice}

    def validate(snapshot: OverlaySnapshot) -> None:
        config = effective_model_roles(overlay=snapshot, fresh=True)
        catalog, error = _catalog((args.role,))
        if error:
            raise ValueError(f"Could not verify the selected model for {args.role}. {error}")
        row, = model_role_rows(overlay=snapshot, config=config, catalog=catalog, roles=(args.role,))
        if row["verification_status"] in {"unchecked", "unavailable"}:
            raise ValueError(row.get("reason") or f"Could not verify the selected model for {args.role}.")

    update_overlay(transform, validate=validate)
    print(f"Updated {args.role} in {overlay_path()}.")


def _reset_role(role: str) -> None:
    def transform(entries: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in entries.items() if key != role}

    update_overlay(transform, validate=_validate_snapshot)
    print(f"{role} uses CWO defaults.")


def _migrate(args: argparse.Namespace) -> None:
    from model_roles_migration import apply_migration, plan_migration

    target = args.installed_dir.expanduser().resolve() if args.installed_dir else REPO_ROOT
    migration = plan_migration(target, args.stock_file)
    if migration is None:
        print("The bundled model-role policy matches the recorded installation.")
        return
    snapshot = read_overlay()
    migration.validate(OverlaySnapshot(snapshot.path, migration.merge(snapshot.entries), snapshot.digest))
    for role, fields in migration.changes.items():
        details = ", ".join(f"{key}={json.dumps(value)}" for key, value in sorted(fields.items()))
        print(f"Move {role} to {snapshot.path} with {details}.")
    print(f"Restore the shipped policy at {migration.root / 'policy/model-roles.yaml'}.")
    if not args.yes and not _confirm_migration():
        return
    apply_migration(migration)
    print("Model-role migration complete.")


def _confirm_migration() -> bool:
    if not sys.stdin.isatty():
        print("Run the same command with --yes to apply these changes.")
        return False
    try:
        return input("Apply these changes? [y/N] ").strip().lower() in {"y", "yes"}
    except EOFError:
        return False


def _setup(args: argparse.Namespace) -> None:
    if not args.choose and overlay_path().exists():
        print("Model-role selections already exist. Use `cwo models list` to view them.")
        return
    if not args.choose and not sys.stdin.isatty():
        print("Use `cwo models setup --choose` to see the model selection commands.")
        return
    if not args.choose:
        try:
            value = input("Model roles [1] Use CWO defaults  [2] Choose models  [Enter] Skip\nChoice: ")
        except EOFError:
            return
        if value.strip() != "2":
            return
    print("Run the command for each role you want to customize, replacing MODEL with the model ID.")
    print("Add --effort LEVEL to set its reasoning effort.")
    command = shlex.join(["python3", "-B", str(REPO_ROOT / "scripts/cwo.py"), "models", "set"])
    for role in TUNABLE_ROLES:
        print(f"  {command} {role} MODEL")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cwo models", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List effective model-role selections.")
    sub.add_parser("check", help="Validate selections against the available model catalogs.")
    show = sub.add_parser("show", help="Show one model role.")
    show.add_argument("role", choices=TUNABLE_ROLES)
    select = sub.add_parser("set", help="Set the model and optionally the effort for a role.")
    select.add_argument("role", choices=TUNABLE_ROLES)
    select.add_argument("model", metavar="MODEL")
    select.add_argument("--effort", metavar="LEVEL")
    reset = sub.add_parser("reset", help="Remove a role's override.")
    reset.add_argument("role", choices=TUNABLE_ROLES)
    migrate = sub.add_parser("migrate", help="Move edits from a bundled model-role policy into the overlay.")
    migrate.add_argument("--stock-file", type=Path, help="Exact shipped model-role policy for this installed version.")
    migrate.add_argument("--installed-dir", type=Path,
                         help="Prior installed skill or backup to migrate. Defaults to this installation.")
    migrate.add_argument("--yes", "-y", action="store_true", help="Apply the displayed migration without prompting.")
    setup = sub.add_parser("setup", help="Show the optional first-run model selection choices.")
    setup.add_argument("--choose", action="store_true", help="Print model selection commands without prompting.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command in {"list", "show", "check"}:
            return _inspect(args)
        if args.command == "set":
            _set_role(args)
        elif args.command == "reset":
            _reset_role(args.role)
        elif args.command == "migrate":
            _migrate(args)
        else:
            _setup(args)
    except (CWOPolicyError, OSError, ValueError) as exc:
        print(f"cwo models: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
