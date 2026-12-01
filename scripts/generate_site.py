#!/usr/bin/env python3
"""Generate Pages HTML and the search index from their Markdown sources."""
import os
import subprocess
import sys
from pathlib import Path

from cwo_core.policy_schema import strict_json_loads

ROOT = Path(__file__).resolve().parents[1]
SITE_TEMPLATES = ROOT / "templates" / "site"
NAVIGATION = strict_json_loads((SITE_TEMPLATES / "navigation.json").read_text(encoding="utf-8"))
REPO_URL = NAVIGATION["repository"]
PAGES, PAGE_PARENTS = NAVIGATION["pages"], NAVIGATION["parents"]
PRIMARY_NAV = [tuple(link) for link in NAVIGATION["primary"]]
FOOTER_NAV = [tuple(link) for group in NAVIGATION["footer_groups"] for link in group["links"]]
ARTICLE_PAGES = frozenset(PAGES) - {"index.html"}


def run(argv: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", str(ROOT / "tools/site/generate.mjs"), *argv],
                          env=dict(os.environ, CWO_SITE_PYTHON=sys.executable), capture_output=capture,
                          text=True, check=capture)


def main(argv: list[str] | None = None) -> int:
    try:
        return run(sys.argv[1:] if argv is None else argv).returncode
    except FileNotFoundError:
        print("Site generation requires Node.js 20 or newer.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
