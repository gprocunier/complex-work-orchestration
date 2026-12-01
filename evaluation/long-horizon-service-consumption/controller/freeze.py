"""Record and verify a freeze manifest without storing private input paths."""

import argparse
import json
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict

from .identity import digest_file, digest_json, write_json
from .seal import tree_entries


class FrozenInput(TypedDict):
    kind: str
    sha256: str


class FreezeManifest(TypedDict):
    version: int
    inputs: dict[str, FrozenInput]
    configuration: dict[str, object]
    sha256: str


def identify_input(path: Path) -> FrozenInput:
    mode = path.lstat().st_mode
    if stat.S_ISDIR(mode):
        return {"kind": "tree", "sha256": digest_json(tree_entries(path))}
    if stat.S_ISREG(mode):
        return {"kind": "file", "sha256": digest_file(path)}
    raise ValueError(f"freeze input is not an ordinary file or directory: {path.name}")


def create_manifest(
    destination: Path,
    inputs: Mapping[str, Path],
    configuration: Mapping[str, object],
) -> FreezeManifest:
    if not inputs or any(not name for name in inputs):
        raise ValueError("the freeze requires named inputs")
    for path in inputs.values():
        if destination.resolve().is_relative_to(path.resolve()):
            raise ValueError("freeze manifest must be outside its inputs")
    frozen = {name: identify_input(path) for name, path in inputs.items()}
    payload = {"version": 1, "inputs": frozen, "configuration": dict(configuration)}
    manifest: FreezeManifest = {
        "version": 1,
        "inputs": frozen,
        "configuration": dict(configuration),
        "sha256": digest_json(payload),
    }
    write_json(destination, manifest)
    return manifest


def verify_manifest(manifest: FreezeManifest, inputs: Mapping[str, Path]) -> None:
    payload = {name: manifest[name] for name in ("version", "inputs", "configuration")}
    if manifest["version"] != 1 or digest_json(payload) != manifest["sha256"]:
        raise ValueError("freeze manifest digest does not match")
    if inputs.keys() != manifest["inputs"].keys():
        raise ValueError("freeze input set differs from the manifest")
    differences = [
        name
        for name, path in inputs.items()
        if identify_input(path) != manifest["inputs"][name]
    ]
    if differences:
        raise ValueError(f"freeze inputs changed: {', '.join(sorted(differences))}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("manifest", type=Path)
    parser.add_argument(
        "inputs", type=Path, help="JSON mapping of input names to paths"
    )
    parser.add_argument(
        "--configuration", type=Path, help="JSON configuration for a new freeze"
    )
    args = parser.parse_args()
    inputs = {
        name: Path(path) for name, path in json.loads(args.inputs.read_text()).items()
    }
    if args.command == "create":
        if args.configuration is None:
            parser.error("create requires --configuration")
        manifest = create_manifest(
            args.manifest, inputs, json.loads(args.configuration.read_text())
        )
    else:
        manifest = json.loads(args.manifest.read_text())
        verify_manifest(manifest, inputs)
    print(manifest["sha256"])


if __name__ == "__main__":
    main()
