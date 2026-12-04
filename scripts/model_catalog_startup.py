"""Load the public Codex catalog for CLI role selection when requested by policy."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from cwo_core import policy
from cwo_core.model_catalog_startup import public_model_catalog
from cwo_core.model_identities import configure_model_catalog, overlaid_codex_roles, requires_model_catalog, resolve_model
from cwo_core.model_role_overlay import EffectiveModelRoles, configure_model_role_snapshot, overlay_problem
from registered_app_server_transport import AppServerError, RegisteredAppServer


class _CatalogServer(RegisteredAppServer):
    """Reuse the stdio handshake with only the catalog RPC available."""

    def __init__(self, executable: str, codex_home: Path):
        self._executable = executable
        self._home = codex_home
        super().__init__(requested_model="model-list-only")

    def _default_executable(self) -> str:
        return self._executable

    def _requested_home(self) -> Path:
        return self._home

    def _launch_process(self, command, environment):
        return subprocess.Popen(
            [command[0], "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1, umask=0o077, env=environment,
        )

    def _write_payload(self, payload, *, method, timeout):
        if payload.get("method") != method or method not in {"initialize", "initialized", "model/list"}:
            raise AppServerError("catalog-only-app-server-method-refused")
        if method == "model/list" and payload.get("params", {}).get("includeHidden") is not False:
            raise AppServerError("catalog-only-app-server-visibility-refused")
        return super()._write_payload(payload, method=method, timeout=timeout)


def query_cli_model_catalog(*, codex_home: Path | str | None = None) -> dict[str, Any]:
    """Query public model metadata using the catalog-only transport."""
    executable = shutil.which("codex")
    if executable is None:
        raise ValueError("Codex model verification requires an installed Codex app server")
    home = Path(codex_home or os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve()
    try:
        server = _CatalogServer(str(Path(executable).resolve()), home)
        try:
            return public_model_catalog(lambda method, params: server.request(method, params, timeout=5))
        finally:
            server.close()
    except (AppServerError, OSError) as exc:
        raise ValueError(f"public Codex model catalog query failed: {exc}") from exc


def _startup_catalog(roles: tuple[str, ...], config: Mapping[str, Any], codex_home: Path | str | None) -> dict[str, Any]:
    try:
        return query_cli_model_catalog(codex_home=codex_home)
    except ValueError as exc:
        if roles and isinstance(config, EffectiveModelRoles):
            raise overlay_problem(config.overlay.path, roles[0], "model", f"could not be verified: {exc}") from exc
        raise


def configure_cli_model_catalog(
    roles: Iterable[str] | None = None, *, codex_home: Path | str | None = None,
    config: Mapping[str, Any] | None = None,
) -> None:
    selected = None if roles is None else tuple(roles)
    try:
        config = policy.load_policy("model-roles") if config is None else config
        effective = config if isinstance(config, EffectiveModelRoles) and config.overlay.entries else None
        if not requires_model_catalog(selected, config=config):
            configure_model_role_snapshot(effective)
            return
        overlaid = overlaid_codex_roles(selected, config=config)
        catalog = _startup_catalog(overlaid, config, codex_home)
        for role in overlaid:
            resolve_model(role, config=config, catalog=catalog)
        configure_model_catalog(catalog)
        configure_model_role_snapshot(effective)
    except (AppServerError, OSError, ValueError) as exc:
        raise SystemExit(f"Unable to resolve Codex models at startup: {exc}") from exc
