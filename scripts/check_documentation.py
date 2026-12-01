#!/usr/bin/env python3
"""Check maintained Markdown targets and retained Pages routes/fragments."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
_HTML_IDS = re.compile(r'\bid=["\']([^"\']+)')
_FENCED_BLOCKS = re.compile(r"```.*?```", re.S)


def markdown_ids(text):
    identifiers = set(_HTML_IDS.findall(text))
    counts = {}
    for title in re.findall(r"^#{1,6}\s+(.+?)\s*#*\s*$", _FENCED_BLOCKS.sub("", text), re.M):
        slug = re.sub(r"[^\w\s-]", "", re.sub(r"<[^>]+>", "", title).lower()).replace(" ", "-")
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        identifiers.add(slug + (f"-{count}" if count else ""))
    return identifiers


def check(root=ROOT):
    errors = []
    read_ids = {".md": markdown_ids, ".html": _HTML_IDS.findall}
    paths = [root / "README.md", root / "CONTRIBUTING.md", *sorted((root / "references").glob("*.md")),
             *sorted((root / "examples/first-project").rglob("*.md")),
             *sorted((root / "examples/worked-evidence").rglob("*.md"))]
    for path in paths:
        if not path.is_file():
            errors.append(f"missing maintained document: {path.relative_to(root)}")
            continue
        text = _FENCED_BLOCKS.sub("", path.read_text())
        for href in re.findall(r"\]\(([^\s)]+)(?:\s+[^)]*)?\)", text):
            parsed = urlsplit(href)
            if parsed.scheme or not parsed.path:
                continue
            target = (path.parent / unquote(parsed.path)).resolve()
            if not target.is_relative_to(root.resolve()) or not target.exists():
                errors.append(f"{path.relative_to(root)}: missing/outside target {href}")
            elif parsed.fragment and target.suffix in read_ids:
                if unquote(parsed.fragment) not in read_ids[target.suffix](target.read_text()):
                    errors.append(f"{path.relative_to(root)}: missing fragment {href}")
    manifest = json.loads((root / "tests/fixtures/site-legacy-routes.json").read_text())
    for name, anchors in manifest.items():
        path = root / "docs" / name
        if not path.is_file():
            errors.append(f"retired route without alias: {name}")
            continue
        ids = set(_HTML_IDS.findall(path.read_text()))
        errors.extend(f"missing legacy route: {name}#{anchor}"
                      for anchor in anchors if anchor not in ids)
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--json", action="store_true", help="Emit a versioned machine-readable report instead of human text")
    args = parser.parse_args(argv)
    errors = check()
    if args.json:
        print(json.dumps({"version": 1, "ok": not errors, "errors": errors}))
    else:
        for error in errors:
            print("ERROR:", error)
        if not errors:
            print("Maintained Markdown links and legacy Pages routes passed.")
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
