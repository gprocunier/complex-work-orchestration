"""Exact-count model identity lint for scripts/ and policy/*.yaml.

The authority-free register preserves historical literals and recognition vocabulary.
The source scan also covers configured profile aliases and publisher model IDs.
"""

from __future__ import annotations

import os
import re
import stat
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .model_identities import validate_model_role_config
from .policy import load_json_compatible_yaml
from .policy_schema import policy_document_errors

_MODEL_VERSION = r"[0-9]+(?:\.[0-9]+)*(?:-[a-z0-9]+)*"
IDENTITY_PATTERN = re.compile(rf"(?<![a-z0-9])gpt-{_MODEL_VERSION}", re.IGNORECASE)
SOURCE_IDENTITY_PATTERN = re.compile(
    rf"(?<![a-z0-9])(?:(?:gpt-|claude-(?:(?:opus|sonnet|haiku|instant)-)?|gemini-){_MODEL_VERSION}"
    r"|(?:gpt-(?:reserve)|codex-(?:auto-review))(?![a-z0-9-]))", re.IGNORECASE,
)
SOURCE_PATTERN_BY_PATH = {
    "scripts/cwo_core/model_identities.py": IDENTITY_PATTERN,
    "scripts/cwo_core/policy.py": IDENTITY_PATTERN,
}
REGISTER_FILE = "model-identity-scope.yaml"
ROLE_POLICY_FILE = "model-roles.yaml"
NATIVE_POLICY_FILE = "native-worker-execution.yaml"
SOURCE_ROOT = "scripts"
POLICY_ROOT = "policy"


def find_identities(text: str, pattern: re.Pattern[str] = IDENTITY_PATTERN) -> list[str]:
    return [match.lower() for match in pattern.findall(text)]


def _escape(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def _policy_findings(value: Any, pointer: str, out: list[tuple[str, str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{pointer}/{_escape(str(key))}"
            out.extend((child, literal) for literal in find_identities(str(key)))
            _policy_findings(item, child, out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _policy_findings(item, f"{pointer}/{index}", out)
    elif isinstance(value, str):
        out.extend((pointer, literal) for literal in find_identities(value))


def _registered_policy_findings(document: Any, filename: str, luna_model: str) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    _policy_findings(document, "", findings)
    if filename != NATIVE_POLICY_FILE or not isinstance(document, dict):
        return findings
    governance = document.get("governance")
    worker = governance.get("native_operative_worker") if isinstance(governance, dict) else None
    if isinstance(worker, dict) and worker.get("preferred_model") == luna_model:
        findings.remove(("/governance/native_operative_worker/preferred_model", luna_model))
    return findings


def _contains(location: str, pointer: str) -> bool:
    return location == "" or pointer == location or pointer.startswith(location + "/")


def _source_files(root: Path, errors: list[str]) -> list[Path]:
    """Every file under the source root; symlinks and unreadable entries fail closed."""
    files: list[Path] = []
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            errors.append(f"model identity lint cannot list {directory}: {exc}")
            continue
        for entry in entries:
            path = Path(entry.path)
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError as exc:
                errors.append(f"model identity lint cannot inspect {path}: {exc}")
                continue
            if stat.S_ISLNK(mode):
                errors.append(f"model identity lint does not follow symlinks: {path}")
            elif stat.S_ISDIR(mode):
                if entry.name != "__pycache__":
                    pending.append(path)
            elif stat.S_ISREG(mode):
                files.append(path)
            else:
                errors.append(f"model identity lint found an unsupported file type: {path}")
    return sorted(files)


def _lint_policy_errors(register: dict[str, Any], roles: dict[str, Any], profiles: dict[str, Any]) -> list[str]:
    errors = [
        f"policy/{filename}: {error}"
        for filename, document in ((REGISTER_FILE, register), (ROLE_POLICY_FILE, roles), ("model-profiles.yaml", profiles))
        for error in policy_document_errors(filename, document)
    ]
    if errors:
        return errors
    try:
        validate_model_role_config(roles)
    except ValueError as exc:
        return [f"policy/{ROLE_POLICY_FILE}: {exc}"]
    return []


def _source_pattern(profiles: dict[str, Any]) -> re.Pattern[str]:
    identities = {profile[field] for profile in profiles.values()
                  for field in ("model_alias", "huggingface_model_id") if profile[field]}
    entries = [rf"(?<![\w./-]){re.escape(literal)}(?![\w./-])" for literal in sorted(identities)]
    return re.compile("|".join([*entries, SOURCE_IDENTITY_PATTERN.pattern]), re.IGNORECASE)


def _index_entries(entries: list[dict[str, Any]], first: str, second: str, duplicate_message: str,
                   errors: list[str]) -> dict[tuple[str, str], dict[str, Any]]:
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in entries:
        key = entry[first], entry[second]
        if key in index:
            errors.append(duplicate_message.format(*key))
        index[key] = entry
    return index


def _lint_locations(policy_dir: Path, entries: list[dict[str, Any]], roles: dict[str, Any], nonoperative: set[str],
                    errors: list[str]) -> None:
    locations = _index_entries(entries, "file", "pointer", "model identity register repeats policy location {}{}", errors)
    found: defaultdict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for path in sorted(policy_dir.glob("*.yaml")):
        if path.name in (REGISTER_FILE, ROLE_POLICY_FILE):
            continue
        try:
            document = load_json_compatible_yaml(path)
        except SystemExit as exc:
            errors.append(str(exc))
            continue
        findings = _registered_policy_findings(document, path.name, roles["roles"]["luna"]["current"])
        for pointer, literal in findings:
            owners = [key for key in locations if key[0] == path.name and _contains(key[1], pointer)]
            if not owners:
                errors.append(f"unclassified model identity {literal!r} at policy/{path.name}#{pointer}")
                continue
            found[max(owners, key=lambda key: len(key[1]))][literal] += 1
    for key, entry in locations.items():
        label = f"policy/{key[0]}#{key[1]}"
        if not (policy_dir / key[0]).is_file() or key[0] in (REGISTER_FILE, ROLE_POLICY_FILE):
            errors.append(f"model identity register names a policy file that is not scanned: {label}")
            continue
        errors.extend(_count_errors(label, entry, found[key], nonoperative, IDENTITY_PATTERN))


def _lint_sources(root: Path, entries: list[dict[str, Any]], profiles: dict[str, Any], nonoperative: set[str],
                  errors: list[str]) -> None:
    sources = _index_entries(entries, "path", "literal", "model identity register repeats source literal {1!r} in {0}", errors)
    observed: Counter[tuple[str, str]] = Counter()
    source_pattern = _source_pattern(profiles["profiles"])
    for path in _source_files(root / SOURCE_ROOT, errors):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"model identity lint cannot read {relative} as UTF-8: {exc}")
            continue
        pattern = SOURCE_PATTERN_BY_PATH.get(relative, source_pattern)
        observed.update((relative, literal) for literal in find_identities(text, pattern))
    for (relative, literal), count in sorted(observed.items()):
        if (relative, literal) not in sources:
            errors.append(f"unclassified model identity {literal!r} in {relative} ({count} occurrence{'s' if count != 1 else ''})")
    for (relative, literal), entry in sorted(sources.items()):
        label = f"{relative} {literal!r}"
        if not relative.startswith(SOURCE_ROOT + "/"):
            errors.append(f"model identity register names a source outside {SOURCE_ROOT}/: {label}")
            continue
        declared = {**entry, "literals": {literal: entry["count"]}}
        actual = {literal: observed[relative, literal]}
        errors.extend(_count_errors(label, declared, actual, nonoperative, source_pattern))


def lint_model_identities(repo_root: Path) -> list[str]:
    """Errors for unclassified, miscounted or misclassified model identities in scope."""
    root = Path(repo_root)
    policy_dir = root / POLICY_ROOT
    try:
        register = load_json_compatible_yaml(policy_dir / REGISTER_FILE)
        roles = load_json_compatible_yaml(policy_dir / ROLE_POLICY_FILE)
        native = load_json_compatible_yaml(policy_dir / NATIVE_POLICY_FILE)
        profiles = load_json_compatible_yaml(policy_dir / "model-profiles.yaml")
        schema_errors = _lint_policy_errors(register, roles, profiles)
    except SystemExit as exc:
        return [f"model identity lint cannot load policy: {exc}"]
    if schema_errors:
        return schema_errors
    nonoperative = _nonoperative_models(native)
    errors: list[str] = []
    _lint_locations(policy_dir, register["policy_locations"], roles, nonoperative, errors)
    _lint_sources(root, register["source_literals"], profiles, nonoperative, errors)
    return errors


def _nonoperative_models(native: dict[str, Any]) -> set[str]:
    routing = native.get("historical_task_selected_routing_v3")
    roles = routing.get("operative_roles") if isinstance(routing, dict) else None
    if not isinstance(roles, dict):
        return set()
    return {model for model, role in roles.items() if role == "historical-nonoperative"}


def _count_errors(label: str, entry: dict[str, Any], counts: dict[str, int], nonoperative: set[str],
                  pattern: re.Pattern[str]) -> list[str]:
    errors: list[str] = []
    declared: dict[str, int] = entry["literals"]
    for literal in sorted(set(declared) | set(counts)):
        if not pattern.fullmatch(literal) or literal != literal.lower():
            errors.append(f"{label}: register literal {literal!r} is not a normalized identity")
            continue
        expected, actual = declared.get(literal, 0), counts.get(literal, 0)
        if expected != actual:
            errors.append(f"{label}: {literal!r} found {actual} time(s), register pins {expected}")
        if entry["class"] == "nonoperative" and (actual or expected) and literal not in nonoperative:
            errors.append(
                f"{label}: nonoperative location names {literal!r}, which archived v3 routing does not mark "
                "historical-nonoperative"
            )
    return errors
