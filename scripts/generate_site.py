#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from string import Template

from cwo_core.policy_schema import strict_json_loads
from cwo_core.util import atomic_write_text

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SITE_TEMPLATES = ROOT / "templates" / "site"
NAVIGATION = strict_json_loads((SITE_TEMPLATES / "navigation.json").read_text(encoding="utf-8"))
PAGE_SHELL = Template((SITE_TEMPLATES / "shell.html").read_text(encoding="utf-8"))
REPO_URL, FAVICON = NAVIGATION["repository"], NAVIGATION["favicon"]
PAGES, PAGE_PARENTS = NAVIGATION["pages"], NAVIGATION["parents"]
PRIMARY_NAV = [tuple(link) for link in NAVIGATION["primary"]]
FOOTER_GROUPS = [(group["name"], [tuple(link) for link in group["links"]]) for group in NAVIGATION["footer_groups"]]
FOOTER_NAV = [link for _, links in FOOTER_GROUPS for link in links]
ARTICLE_PAGES = frozenset(PAGES) - {"index.html"}

TITLE_RE = re.compile(r"<title>(?P<title>.*?)</title>", re.DOTALL)
DESCRIPTION_RE = re.compile(r'<meta\s+name="description"\s+content="(?P<description>.*?)"\s*>', re.DOTALL)
MAIN_RE = re.compile(r'\n    <main id="main"(?: tabindex="-1")?>.*?\n    </main>\n', re.DOTALL)


def extract_required(pattern: re.Pattern[str], text: str, path: Path, name: str) -> str:
    match = pattern.search(text)
    if not match:
        raise ValueError(f"{path.relative_to(ROOT)} missing {name}")
    return match.group(name).strip()


def render_link(href: str, label: str, current_page: str) -> str:
    current_attr = (' aria-current="page"' if href == f"./{current_page}" else
                    ' aria-current="true"' if href == f"./{PAGE_PARENTS.get(current_page)}" else "")
    return f'          <a href="{href}"{current_attr}>{label}</a>'


def render_theme_control() -> str:
    return (SITE_TEMPLATES / "theme-control.html").read_text(encoding="utf-8").rstrip("\n")


def render_page(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    title = extract_required(TITLE_RE, text, path, "title")
    description = extract_required(DESCRIPTION_RE, text, path, "description")
    main_match = MAIN_RE.search(text)
    if not main_match:
        raise ValueError(f"{path.relative_to(ROOT)} missing <main id=\"main\"> shell boundary")
    main = main_match.group(0).strip("\n").replace(
        '<main id="main">', '<main id="main" tabindex="-1">', 1
    )
    primary_nav = "\n".join(render_link(href, label, path.name) for href, label in PRIMARY_NAV)
    footer_groups = ""
    for label, links in FOOTER_GROUPS:
        footer_groups += (f'<nav class="footer-group" aria-label="Footer {label}"><strong>{label}</strong>'
                          + "".join(f'<a href="{href}">{name}</a>' for href, name in links) + "</nav>")
    rendered = PAGE_SHELL.substitute(description=description, title=title, favicon=FAVICON,
                                    primary_nav=primary_nav, theme_control=render_theme_control(),
                                    main=main, footer_groups=footer_groups)
    return rendered.replace("\n    \n  </head>", "\n  </head>")



def check_pages(*, write: bool, pages: list[str] | None = None) -> list[Path]:
    changed: list[Path] = []
    for page in pages or PAGES:
        path = DOCS / page
        rendered = render_page(path)
        current = path.read_text(encoding="utf-8")
        if current == rendered:
            continue
        changed.append(path)
        if write:
            atomic_write_text(path, rendered)
    return changed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate the shared docs HTML shell while preserving page bodies.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Fail if generated site shell output is not current.")
    mode.add_argument("--write", action="store_true", help="Rewrite docs pages with the generated site shell.")
    parser.add_argument("--pages", nargs="+", choices=PAGES, help="Restrict shell generation to explicit pages")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    write = bool(args.write)
    changed = check_pages(write=write, pages=args.pages)
    if changed and not write:
        print("Generated site shell is out of date:")
        for path in changed:
            print(f"  {path.relative_to(ROOT)}")
        print("Run: python scripts/generate_site.py --write")
        return 1
    if changed:
        print("Updated generated site shell:")
        for path in changed:
            print(f"  {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
