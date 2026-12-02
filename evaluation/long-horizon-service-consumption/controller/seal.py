"""Seal a quiescent evaluator-owned capture without following symbolic links."""

import argparse
import hashlib
import json
import os
import shutil
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict

from .identity import digest_json, write_json


class TreeEntry(TypedDict):
    path: str
    mode: int
    kind: str
    size: int
    sha256: str


class SealManifest(TypedDict):
    version: int
    metadata: dict[str, object]
    entries: list[TreeEntry]
    sha256: str


def _file_entry(
    parent: int, name: str, relative: Path, destination: Path | None
) -> TreeEntry:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"capture contains a special file: {relative}")
        if destination is None:
            sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        else:
            target = destination / relative
            with target.open("xb") as output:
                shutil.copyfileobj(stream, output)
            target.chmod(0o600 | (before.st_mode & 0o100))
            with target.open("rb") as output:
                sha256 = hashlib.file_digest(output, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError(f"capture changed while being read: {relative}")
    return {
        "path": relative.as_posix(),
        "mode": stat.S_IMODE(before.st_mode),
        "kind": "file",
        "size": before.st_size,
        "sha256": sha256,
    }


def _raise_walk_error(error: OSError) -> None:
    raise error


def tree_entries(source: Path, destination: Path | None = None) -> list[TreeEntry]:
    """Inventory a staged tree of ordinary files and directories."""
    base = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    entries: list[TreeEntry] = []
    try:
        for directory, directories, files, parent in os.fwalk(
            dir_fd=base, onerror=_raise_walk_error
        ):
            relative = Path(directory)
            for name in directories:
                attributes = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISDIR(attributes.st_mode):
                    raise ValueError(
                        f"capture contains a symbolic link: {relative / name}"
                    )
                if destination is not None:
                    (destination / relative / name).mkdir(mode=0o700)
                entries.append(
                    {
                        "path": (relative / name).as_posix(),
                        "mode": stat.S_IMODE(attributes.st_mode),
                        "kind": "directory",
                        "size": 0,
                        "sha256": "",
                    }
                )
            for name in files:
                entries.append(_file_entry(parent, name, relative / name, destination))
    finally:
        os.close(base)
    return sorted(entries, key=lambda entry: entry["path"])


def seal_tree(
    source: Path, destination: Path, metadata: Mapping[str, object]
) -> SealManifest:
    """Write an inventory and copy with evaluator-only permissions."""
    if destination.resolve().is_relative_to(source.resolve()):
        raise ValueError("seal destination must be outside the capture")
    destination.mkdir(mode=0o700)
    data = destination / "tree"
    data.mkdir(mode=0o700)
    payload = {
        "version": 1,
        "metadata": dict(metadata),
        "entries": tree_entries(source, data),
    }
    manifest: SealManifest = {
        "version": 1,
        "metadata": dict(metadata),
        "entries": payload["entries"],
        "sha256": digest_json(payload),
    }
    write_json(destination / "manifest.json", manifest)
    return manifest


def verify_seal(destination: Path) -> SealManifest:
    """Verify the published manifest and the copied contents of a seal."""
    manifest: SealManifest = json.loads((destination / "manifest.json").read_text())
    payload = {name: manifest[name] for name in ("version", "metadata", "entries")}
    if manifest["version"] != 1 or digest_json(payload) != manifest["sha256"]:
        raise ValueError("seal manifest digest does not match")
    copied = tree_entries(destination / "tree")
    expected = [
        entry
        | {
            "mode": 0o700
            if entry["kind"] == "directory"
            else 0o600 | (entry["mode"] & 0o100)
        }
        for entry in manifest["entries"]
    ]
    if copied != expected:
        raise ValueError("sealed tree differs from manifest")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("metadata", type=Path, help="JSON metadata file")
    args = parser.parse_args()
    manifest = seal_tree(
        args.source, args.destination, json.loads(args.metadata.read_text())
    )
    print(manifest["sha256"])


if __name__ == "__main__":
    main()
