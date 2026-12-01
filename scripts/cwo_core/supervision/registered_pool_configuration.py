"""Pinned stock Codex settings for a registered contained pool worker."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import tomllib
from typing import Mapping

from cwo_core.native_pool_qualification_errors import PoolContainmentError, PoolPatchRefused as PoolPatchRefused, require
from cwo_core.native_tool_isolation import CONTAINED_POOL_WRITER_NAME as WRITER_TOOL
from cwo_core.policy_schema import strict_json_loads
from cwo_core.worker_patch import MAX_WORKER_DIFF_BYTES, MAX_WORKER_PATCH_BYTES
from cwo_core.supervision.registered_n1_qualification import APPROVAL_POLICY, FINITE_TOOL_NAMESPACE, HISTORY_MODE, LOGIN_MOUNT, PROVIDER
from .registered_findings_commands import registrations as findings_registrations

PROFILE = 'cwo-pool-contained'
CATALOG_NAME = 'model-catalog.json'
MAX_CATALOG_BYTES = 2_000_000
# Codex uses fast_mode to expose the default tier too. The config and RPC selectors pin the tier.
_DISABLED_FEATURES = (
    'shell_tool', 'unified_exec', 'unified_exec_tty', 'code_mode_only', 'code_mode_only_strict_3p_tools',
    'view_image', 'image_generation', 'standalone_web_search', 'request_permissions_tool',
    'deferred_executor', 'default_mode_request_user_input', 'apps', 'plugins', 'tool_suggest',
    'skill_search', 'multi_agent', 'multi_agent_v2', 'agent_message_board', 'agent_message_board_mcp',
    'current_time_reminder', 'sleep_tool', 'token_budget', 'context_management', 'goals',
    'multi_env_copy_file', 'memories', 'memory_tool', 'browser_use', 'browser_use_external',
    'browser_use_full_cdp_access', 'computer_use', 'js_repl', 'js_repl_tools_only', 'hooks',
    'codex_hooks', 'plugin_hooks', 'undo', 'send_message_to_user_async',
    'executor_capability_discovery', 'executor_capability_discovery_v2',
)
_CATALOG_OPTIONALS = frozenset({'apply_patch_tool_type', 'multi_agent_version'})
_TURN_REQUIRED = {'threadId', 'model', 'effort', 'serviceTier', 'input'}
_TURN_METADATA = {'clientUserMessageId', 'responsesapiClientMetadata'}


def _selected_model(raw: bytes, model: str) -> dict[str, object]:
    require(type(raw) is bytes and 0 < len(raw) <= MAX_CATALOG_BYTES, 'Bounded model catalog required.')
    try:
        catalog = strict_json_loads(raw.decode('utf-8'))
    except (ValueError, RecursionError) as error:
        raise PoolContainmentError('Invalid model catalog.') from error
    require(type(catalog) is dict and type(catalog.get('models')) is list, 'Invalid model catalog shape.')
    selected: list[dict[str, object]] = [
        row for row in catalog['models'] if type(row) is dict and row.get('slug') == model
    ]
    require(len(selected) == 1, 'The catalog must contain the approved worker model once.')
    return selected[0]


def _trimmed(model: Mapping[str, object]) -> dict[str, object]:
    return {**{name: value for name, value in model.items() if name not in _CATALOG_OPTIONALS},
            'tool_mode': 'direct', 'supports_search_tool': False, 'experimental_supported_tools': []}


def trim_model_catalog(source: bytes, *, model: str, source_sha256: str) -> bytes:
    """Derive the optional direct-only catalog from one independently pinned export."""
    selected = _selected_model(source, model)
    require(sha256(source).hexdigest() == source_sha256, 'The source model catalog pin differs.')
    return _catalog_bytes(_trimmed(selected))


def _catalog_bytes(model: dict[str, object]) -> bytes:
    return json.dumps({'models': [model]}, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8') + b'\n'


def require_trimmed_model_catalog(catalog: bytes, sha256_pin: str, *, model: str) -> None:
    require(catalog == trim_model_catalog(catalog, model=model, source_sha256=sha256_pin),
            'The selected trimmed model catalog differs from its pin or projection.')


def configuration_files(worktree: Path, spool: Path, selection: tuple[str, str, str], *,
                        catalog: bytes | None = None, section_edit: bool = False) -> dict[str, bytes]:
    """Return the complete operation-owned configuration to stage read-only."""
    model, effort, tier = selection
    strings = {'default_permissions': PROFILE, 'approval_policy': APPROVAL_POLICY,
               'approvals_reviewer': 'user', 'model': model, 'model_provider': PROVIDER,
               'model_reasoning_effort': effort, 'service_tier': tier,
               'cli_auth_credentials_store': 'file', 'web_search': 'disabled'}
    if catalog is not None:
        strings['model_catalog_json'] = str(spool / CATALOG_NAME)
    lines = [f'{key} = {json.dumps(value, ensure_ascii=False)}' for key, value in strings.items()]
    if section_edit:
        lines.append('project_doc_max_bytes = 0')
    lines.extend(('', '[features]'))
    lines.extend(f'{name} = false' for name in _DISABLED_FEATURES)
    # The stock model's Code Mode routing needs this table to expose the writer directly.
    lines.extend((
        '', '[features.code_mode]', f'enabled = {str(catalog is None).lower()}',
        f'direct_only_tool_namespaces = ["{FINITE_TOOL_NAMESPACE}"]',
        '', '[tools.update_plan]', 'enabled = false',
        '', '[tools.experimental_request_user_input]', 'enabled = false',
        '', '[skills]', 'include_instructions = false',
        '', '[skills.bundled]', 'enabled = false',
        '', '[cloud.skills]', 'enabled = false',
        '', '[agents]', 'enabled = false',
        '', '[mcp_servers]',
        '', f'[permissions.{PROFILE}.filesystem]',
        '"/" = "deny"', f'{json.dumps(str(worktree), ensure_ascii=False)} = "read"',
        f'"{LOGIN_MOUNT}" = "deny"',
        '', f'[permissions.{PROFILE}.network]', 'enabled = false', '',
    ))
    files = {'config.toml': '\n'.join(lines).encode('utf-8'), 'rules/default.rules': b''}
    if catalog is not None:
        files[CATALOG_NAME] = catalog
    return files


def require_named_deny_policy(worktree: Path, content: bytes, *, section_edit: bool = False) -> None:
    """Verify the complete policy for the named, read-only worker profile."""
    try:
        settings = tomllib.loads(content.decode('utf-8'))
    except ValueError as error:
        raise PoolContainmentError('Invalid named login deny policy.') from error
    expected = {'filesystem': {'/': 'deny', str(worktree): 'read', str(LOGIN_MOUNT): 'deny'},
                'network': {'enabled': False}}
    require(settings.get('default_permissions') == PROFILE and settings.get('permissions') == {PROFILE: expected},
            'The named login deny policy or its worker scope differs.')
    if section_edit:
        limit = settings.get('project_doc_max_bytes')
        require(type(limit) is int and limit == 0, 'The section worker must disable automatic project instructions.')


def _writer_registration(*, patch_mode: bool, whole_file: bool, section_names: tuple[str, ...]) -> list[dict[str, object]]:
    input_schema: dict[str, object] = {'type': 'object', 'properties': {}, 'additionalProperties': False}
    namespace = 'Registered qualification writer.'
    description = 'The controller writes the signed fixture already selected for this worker.'
    if patch_mode:
        namespace = 'Registered one-file patch writer.'
        if section_names:
            argument, schema = 'sections', _section_writer_schema(section_names)
            description = 'Submit the complete replacement text for each signed section.'
        elif whole_file:
            argument, schema = 'content', {'type': 'string', 'maxLength': MAX_WORKER_PATCH_BYTES}
            description = 'Submit the complete new UTF-8 contents of the one signed file.'
        else:
            argument, schema = 'diff', {'type': 'string', 'minLength': 1, 'maxLength': MAX_WORKER_DIFF_BYTES}
            description = 'Submit a unified text diff for the signed file already selected for this worker.'
        input_schema.update(properties={argument: schema}, required=[argument])
    tool = {'type': 'function', 'name': WRITER_TOOL, 'inputSchema': input_schema,
            'description': description + ' The worker shell and checkout stay read-only.'}
    return [{'type': 'namespace', 'name': FINITE_TOOL_NAMESPACE, 'description': namespace, 'tools': [tool]}]


def _section_writer_schema(names: tuple[str, ...]) -> dict[str, object]:
    return {'type': 'object', 'additionalProperties': False, 'required': list(names),
            'properties': {name: {'type': 'string', 'maxLength': MAX_WORKER_PATCH_BYTES} for name in names}}


def thread_start_selectors(worktree: str | Path, selection: tuple[str, str, str], *, patch_mode: bool = False,
                           whole_file: bool = False, findings_mode: bool = False,
                           section_names: tuple[str, ...] = ()) -> dict[str, object]:
    require(type(patch_mode) is type(whole_file) is bool and (patch_mode or not whole_file), 'The original writer mode is required.')
    require(not section_names or (patch_mode and not whole_file), 'The original section writer mode is required.')
    require(type(findings_mode) is bool and not (findings_mode and patch_mode), 'The original findings mode is required.')
    tools = ([{'type': 'namespace', 'name': FINITE_TOOL_NAMESPACE, 'description': 'Read-only findings tools.',
               'tools': findings_registrations()}] if findings_mode
             else _writer_registration(patch_mode=patch_mode, whole_file=whole_file, section_names=section_names))
    return {'cwd': str(worktree), 'runtimeWorkspaceRoots': [str(worktree)], 'permissions': PROFILE,
            'approvalPolicy': APPROVAL_POLICY, 'approvalsReviewer': 'user', 'ephemeral': False,
            'model': selection[0], 'modelProvider': PROVIDER, 'serviceTier': selection[2], 'historyMode': HISTORY_MODE,
            'allowProviderModelFallback': False, 'dynamicTools': tools}


def require_thread_readback(worktree: str | Path, response: object, selection: tuple[str, str, str]) -> None:
    if type(response) is not dict:
        raise PoolContainmentError('The actual contained qualification thread is required.')
    model, effort, tier = selection
    expected = {'cwd': str(worktree), 'runtimeWorkspaceRoots': [str(worktree)],
                'activePermissionProfile': {'id': PROFILE, 'extends': None}, 'model': model,
                'approvalPolicy': APPROVAL_POLICY, 'approvalsReviewer': 'user',
                'modelProvider': PROVIDER, 'reasoningEffort': effort, 'serviceTier': tier}
    require(all(response.get(key) == value for key, value in expected.items()),
            'The actual contained qualification thread settings differ.')
    thread = response.get('thread')
    require(type(thread) is dict and type(thread.get('id')) is str and thread['id']
            and thread.get('turns') == [] and thread.get('ephemeral') is False
            and thread.get('historyMode') == HISTORY_MODE,
            'A fresh, persistent qualification thread is required.')


def turn_selectors(thread_id: str, selection: tuple[str, str, str]) -> dict[str, str]:
    return dict(zip(('threadId', 'model', 'effort', 'serviceTier'), (thread_id, *selection), strict=True))


def require_turn_selectors(params: object, *, thread_id: str, selection: tuple[str, str, str]) -> None:
    if type(params) is not dict or not (_TURN_REQUIRED <= params.keys() <= _TURN_REQUIRED | _TURN_METADATA):
        raise PoolContainmentError('Unexpected qualification turn selectors.')
    expected = turn_selectors(thread_id, selection)
    require(type(thread_id) is str and thread_id and all(params.get(key) == value for key, value in expected.items()),
            'The original qualification thread and model must remain selected.')
