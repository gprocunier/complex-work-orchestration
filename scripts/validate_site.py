#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from collections.abc import Iterable, Iterator
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import ParseResult, urlparse

from cwo_core.policy_schema import strict_json_loads
from cwo_core.public_copy import find_public_copy_issues
from generate_site import FOOTER_NAV, PAGES, PRIMARY_NAV, REPO_URL, SITE_TEMPLATES
from site_code import without_token_spans

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
CLAIMS_REGISTER = ROOT / "references" / "claims-register.md"
GITHUB_HOSTS = {"github.com", "www.github.com"}
INCIDENT_PLAYBOOK_URL = f"{REPO_URL}/blob/main/references/incident-response-playbook.md"
NATIVE_SUPERVISION_POOL_REFERENCE_URL = (
    f"{REPO_URL}/blob/main/references/native-supervision-pools.md"
)
NATIVE_SUPERVISION_REFERENCE_URL = (
    f"{REPO_URL}/blob/main/references/native-supervision.md"
)
SOURCE_LINKS = strict_json_loads((SITE_TEMPLATES / "source-links.json").read_text(encoding="utf-8"))
SOURCE_BLOB_LINK_ALLOWLIST = {
    f"{REPO_URL}/blob/{revision}/{name}" for revision, names in SOURCE_LINKS["repository_blobs"].items() for name in names
}
SOURCE_LINK_PATTERNS = [*SOURCE_LINKS["sources"], *sorted(SOURCE_BLOB_LINK_ALLOWLIST), *SOURCE_LINKS["documentation"]]
# Shell/navigation inventory has one producer. Content safety stays independent.
REQUIRED_PAGES = list(PAGES)
PRIMARY_NAV_HREFS = [href for href, _ in PRIMARY_NAV]
FOOTER_HREFS = [href for href, _ in FOOTER_NAV]
PRIMARY_PAGES = {"index.html", "get-started.html", "workflows.html", "use-cases.html", "reference.html", "explanation.html"}
LANDMARKS = ("main", "nav", "header", "footer")

PRIVATE_PATTERNS = [
    re.compile(r"/home/[A-Za-z0-9_.-]+"),
    re.compile(r"file:///"),
    re.compile(r"codex@local"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|api[_ -]?key|token)\s*[:=]\s*[^\\s<]+"),
]
INTERNAL_LABEL_REFERENCE_PAGES = {"reference.html"}
INDEX_FIRST_SCREEN_FORBIDDEN_TERMS = [
    "Beads",
    "contractor",
    "synthesis",
    "sabotage",
    "malpractice",
    "quarantine",
    "adjudication",
    "RHOAI",
    "model profile",
    "execution environment",
    "evidence lane",
    "PM",
    "architect",
    "workerbee",
    "Dolt",
    "OpenCode",
    "airgapped",
]
INDEX_EXPERT_ROUTE_HREFS = [
    "./workflows.html",
    "./native-supervision.html",
    "./use-cases.html",
    "./explanation.html",
    "./reference.html",
    REPO_URL,
]

ONBOARDING_STEPS = [
    "manage_instruction_profile.py install --profile architect",
    "manage_instruction_profile.py verify --profile architect",
    "scripts/create_first_project.py",
    '<code>codex -C "$HOME/cwo-first-project"',
    "Fix only errors(config)",
]


ONBOARDING_PAGE_STEPS = {"install.html": ONBOARDING_STEPS[:2], "first-project.html": ONBOARDING_STEPS[2:]}
SEMANTIC_ROUTES = {
    "beads-graph": ("./beads-memory.html#example", "bd show TASK_ID --json"),
    "validate-handoff": ("./beads-memory.html", "cat HANDOFF.md"),
    "optional-lanes": ("./external-contracting.html#collaboration", None),
}

AVAILABILITY_SUBJECTS = {
    "Configured local model dispatch": r"(?:configured )?local(?: model| vllm| review| endpoint)? dispatch",
    "ChatGPT Pro browser review": r"chatgpt pro(?: desktop| browser)? review|(?:desktop )?browser review",
    "Legacy browser live transport": (
        r"(?:legacy )?cdp(?: browser)? transport|legacy browser (?:send and share )?transport|share url or html intake"
    ),
    "Concurrent native pool contract": (
        r"concurrent (?:native )?(?:pools?|groups?)|(?:registered )?(?:contained |native )?pools?(?: execution| routes?)?"
    ),
    "Native live campaigns": (
        r"(?:(?:legacy |concurrent )?(?:native )?pools?(?: routes?)?(?:, | and ))?"
        r"(?:(?:live|legacy|native) )*campaigns?(?: routes?| execution| launch(?:er)?)?"
    ),
    "Optional cyber fallback": r"(?:optional )?cyber(?:_| )fallback(?: role)?",
}
PROSE_BLOCKS = {
    "p", "li", "dt", "dd", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "figcaption", "blockquote", "summary", "title",
}
PROSE_BREAK = "\0"
NON_PROSE_TAGS = {"pre", "script", "style", "template"}
HOLD_WORDING = (
    r"(?:is|are|remains?|stays?) (?:still )?(?:held|on hold|(?:under )?(?:a )?source hold)"
    r"|(?:retains?|keeps?) (?:their |its )?source holds?"
)
UNAVAILABLE_WORDING = r"(?:is|are|remains?|stays?) (?:still )?(?:unavailable|disabled|not (?:available|supported|enabled))"
AVAILABLE_WORDING = r"(?:is|are|remains?|stays?) (?:still )?(?:available|enabled|supported|the default)"
STATUS_WORDING = {
    "Shipped": f"{HOLD_WORDING}|{UNAVAILABLE_WORDING}",
    "Retired": f"{HOLD_WORDING}|{UNAVAILABLE_WORDING}|{AVAILABLE_WORDING}",
    "Held": AVAILABLE_WORDING,
}


def availability_statuses() -> dict[str, str]:
    register = CLAIMS_REGISTER.read_text(encoding="utf-8")
    rows = re.findall(r"^\| ([^|]+?) \| \*\*(Shipped|Retired|Held)\.\*\* ", register, re.MULTILINE)
    statuses = dict(rows)
    missing = AVAILABILITY_SUBJECTS.keys() - statuses.keys()
    if missing:
        raise ValueError(f"claims register missing availability status for {', '.join(sorted(missing))}")
    if len(rows) != len(statuses):
        raise ValueError("claims register contains duplicate availability rows")
    return statuses


def validate_availability(prose: list[str], source: Path, statuses: dict[str, str] | None) -> list[str]:
    if statuses is None:
        statuses = availability_statuses()
    sentences = [
        sentence for block in "".join(prose).split(PROSE_BREAK)
        for sentence in re.split(r"(?<=[.!?])\s+", " ".join(block.split()))
    ]
    errors = []
    for area, status in statuses.items():
        subject = AVAILABILITY_SUBJECTS.get(area, re.escape(area))
        claim = re.compile(
            rf"^(?:the |cwo['’]s )?(?:{subject})(?:, [^.;:!?]+?| and [^.;:!?]+?)? "
            rf"(?:{STATUS_WORDING[status]})"
            r"(?: (?:in|for) (?:this|the current) (?:release|version))?"
            r"(?: under (?:the )?(?:default-off )?source holds?)?[.!?]?$", re.IGNORECASE,
        )
        for sentence in sentences:
            if claim.fullmatch(sentence):
                errors.append(f"{source} has stale availability for {area} ({status.lower()} in {CLAIMS_REGISTER.name}): {sentence}")
    return errors


def validate_onboarding(contents: dict[str, str]) -> list[str]:
    from html import unescape
    errors = []
    for page, steps in ONBOARDING_PAGE_STEPS.items():
        plain = unescape(without_token_spans(contents.get(page, "")))
        positions = [plain.find(step) for step in steps]
        if any(p < 0 for p in positions) or positions != sorted(positions):
            errors.append(f"docs/{page} must preserve canonical onboarding steps in order")
    entry = contents.get("get-started.html", "")
    stages = [entry.find(f'href="./{page}"') for page in ("install.html", "first-project.html", "continue-project.html")]
    if any(p < 0 for p in stages) or stages != sorted(stages):
        errors.append("docs/get-started.html must link the install, first task and continuation stages in order")
    return errors


def validate_semantic_routes(source: str) -> list[str]:
    parser = SiteParser(fragment_ids=SEMANTIC_ROUTES)
    parser.feed(source)
    return _semantic_route_errors(parser)


def _semantic_route_errors(parser: SiteParser) -> list[str]:
    errors = []
    for anchor, (href, command) in SEMANTIC_ROUTES.items():
        hrefs, text = parser.fragments[anchor]
        if anchor not in parser.found_fragments or href not in hrefs or (command and command not in "".join(text)):
            errors.append(f"docs/workflows.html#{anchor} must provide its promised task and exact continuation link")
    return errors


class SiteParser(HTMLParser):
    def __init__(self, *, allow_internal_labels: bool = False, fragment_ids: Iterable[str] = ()) -> None:
        super().__init__()
        self.allow_internal_labels = allow_internal_labels
        self.ids: set[str] = set()
        self.duplicate_ids: set[str] = set()
        self.hrefs: list[str] = []
        self.headings: list[tuple[str, str]] = []
        self.landmarks: set[str] = set()
        self.internal_copy_errors: list[str] = []
        self.prose: list[str] = []
        self._non_prose_depth = 0
        self.title = ""
        self._in_title = False
        self._pre_depth = 0
        self._code_depth = 0
        self._public_copy_allow = False
        self._section_stack: list[str | None] = []
        self.fragments: dict[str, tuple[list[str | None], list[str]]] = {anchor: ([], []) for anchor in fragment_ids}
        self.found_fragments: set[str] = set()
        self._current_heading: str | None = None
        self._heading_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_dict = dict(attrs)
        if tag in PROSE_BLOCKS:
            self.prose.append(PROSE_BREAK)
        if tag in NON_PROSE_TAGS:
            self._non_prose_depth += 1
            self.prose.append(PROSE_BREAK)
        if "id" in attrs_dict:
            element_id = attrs_dict["id"] or ""
            if element_id in self.ids:
                self.duplicate_ids.add(element_id)
            self.ids.add(element_id)
        if tag == "a":
            href = attrs_dict.get("href")
            if href:
                self.hrefs.append(href)
            for hrefs, _ in self._active_fragments():
                hrefs.append(href)
        if tag in LANDMARKS:
            self.landmarks.add(tag)
        if tag == "title":
            self._in_title = True
        if tag == "pre":
            self._pre_depth += 1
        if tag == "code":
            self._code_depth += 1
        if tag == "section":
            self._open_section(attrs_dict.get("id"))
        if tag in {"h1", "h2", "h3"}:
            self._current_heading = tag
            self._heading_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag in PROSE_BLOCKS:
            self.prose.append(PROSE_BREAK)
        if tag in NON_PROSE_TAGS and self._non_prose_depth:
            self._non_prose_depth -= 1
        if tag == "title":
            self._in_title = False
        if tag == "pre" and self._pre_depth:
            self._pre_depth -= 1
        if tag == "code" and self._code_depth:
            self._code_depth -= 1
        if tag == "section" and self._section_stack:
            self._section_stack.pop()
        if self._current_heading == tag:
            self.headings.append((tag, " ".join(self._heading_text).strip()))
            self._current_heading = None
            self._heading_text = []

    def handle_comment(self, data: str) -> None:
        normalized = data.strip().lower()
        if normalized.startswith("cwo-public-copy: allow-start"):
            if 'reason="' not in data:
                self.internal_copy_errors.append(
                    "public-copy allow-start is missing reason (section=document)"
                )
            self._public_copy_allow = True
        elif normalized.startswith("cwo-public-copy: allow-end"):
            self._public_copy_allow = False

    def handle_data(self, data: str) -> None:
        for _, text in self._active_fragments():
            text.append(data)
        if not self._non_prose_depth:
            self.prose.append(data)
        if self._in_title:
            self.title += data
        if self._current_heading:
            self._heading_text.append(data)
        self._record_internal_copy_errors(data)

    def _open_section(self, section_id: str | None) -> None:
        self._section_stack.append(section_id)
        if section_id is not None and section_id in self.fragments:
            self.found_fragments.add(section_id)

    def _active_fragments(self) -> Iterator[tuple[list[str | None], list[str]]]:
        return (fragment for anchor, fragment in self.fragments.items() if anchor in self._section_stack)

    def _record_internal_copy_errors(self, data: str) -> None:
        if self._pre_depth or self._public_copy_allow:
            return
        section = (self._section_stack[-1] or "") if self._section_stack else "document"
        for issue in find_public_copy_issues(
            data,
            allow_internal_labels=self.allow_internal_labels,
            check_editorial_patterns=not self._code_depth,
            section=section,
        ):
            self.internal_copy_errors.append(issue.render())


def first_screen_term_text(first_screen: str, term: str) -> str:
    """Allow a definition-first Beads introduction only in its memory section.

    The owner requested a named explanation of durable memory. This is not a
    blanket exemption for unexplained brand/internal terms on the landing page.
    """
    if term == "Beads":
        section = re.search(r'<section id="durable-memory"[^>]*>.*?</section>', first_screen, re.DOTALL)
        if section:
            plain = re.sub(r"<[^>]+>", " ", section.group(0))
            plain = " ".join(plain.split())
            first_beads = re.search(r"\bBeads\b", plain, re.IGNORECASE)
            if first_beads and plain[first_beads.start():].startswith("Beads is the task database CWO uses for durable project memory."):
                first_screen = first_screen[:section.start()] + first_screen[section.end():]
    return re.sub(r"<[^>]+>", " ", first_screen)


def _missing_links(text: str, relative: Path, hrefs: list[str], label: str) -> list[str]:
    return [f"{relative} missing {label} link: {href}" for href in hrefs if f'href="{href}"' not in text]


def _navigation_errors(text: str, relative: Path) -> list[str]:
    errors: list[str] = []
    if '<aside class="page-nav"' in text:
        errors.append(f"{relative} uses aside for page navigation instead of nav")
    if '<div class="nav-links">' in text:
        errors.extend(_missing_links(text, relative, PRIMARY_NAV_HREFS, "primary navigation"))
        if relative.name in PRIMARY_PAGES and f'href="./{relative.name}" aria-current="page"' not in text:
            errors.append(f"{relative} missing current-page navigation state")
    if '<footer class="site-footer">' in text:
        errors.extend(_missing_links(text, relative, FOOTER_HREFS, "footer navigation"))
    return errors


def _page_errors(text: str, relative: Path, parser: SiteParser) -> list[str]:
    if relative.name == "prompt-coach.html":
        return [f"{relative} missing prompt-coach output level: {term}"
                for term in ("External Contract", "Local Worker") if term not in text]
    if relative.name == "index.html":
        first_screen = text.split('<section id="walk"', 1)[0]
        errors = [f"{relative} introduces advanced term before novice ramp: {term}"
                  for term in INDEX_FIRST_SCREEN_FORBIDDEN_TERMS
                  if re.search(rf"\b{re.escape(term)}\b", first_screen_term_text(first_screen, term), re.IGNORECASE)]
        return errors + _missing_links(text, relative, INDEX_EXPERT_ROUTE_HREFS, "expert route")
    if relative.name == "workflows.html":
        return _semantic_route_errors(parser)
    if relative.name in {"external-contracting.html", "local-workers.html"} and "Publication handoff" not in text:
        return [f"{relative} missing publication handoff note"]
    return []


def _external_link_errors(href: str, parsed: ParseResult, relative: Path) -> list[str]:
    errors: list[str] = []
    if parsed.scheme in {"http", "https"} and not any(
        href == pattern or href.startswith(pattern + "#") for pattern in SOURCE_LINK_PATTERNS
    ):
        errors.append(f"{relative} links to non-source external URL: {href}")
    if parsed.hostname in GITHUB_HOSTS:
        if "/blob/main/" in parsed.path and href not in SOURCE_BLOB_LINK_ALLOWLIST:
            errors.append(f"{relative} links to GitHub markdown/source blob instead of local docs: {href}")
        if "/tree/main/" in parsed.path:
            errors.append(f"{relative} links to GitHub tree instead of local docs: {href}")
    return errors


def _link_errors(href: str, path: Path, relative: Path, ids: set[str]) -> list[str]:
    parsed = urlparse(href)
    if parsed.scheme in {"http", "https", "mailto"}:
        return _external_link_errors(href, parsed, relative)
    if href.startswith("#"):
        anchor = href[1:]
        return [f"{relative} links to missing anchor {href}"] if anchor and anchor not in ids else []
    target = (path.parent / parsed.path).resolve()
    errors = [f"{relative} link leaves published docs directory: {href}"] if parsed.path.startswith("../") else []
    if not target.is_relative_to(ROOT):
        errors.append(f"{relative} links outside repo: {href}")
    elif parsed.path and not target.exists():
        errors.append(f"{relative} links to missing file: {href}")
    elif parsed.fragment and target.suffix == ".html":
        fragment = re.escape(parsed.fragment)
        if not re.search(rf'\bid=["\']{fragment}["\']', target.read_text(encoding="utf-8")):
            errors.append(f"{relative} links to missing fragment: {href}")
    return errors


def validate_html(path: Path, statuses: dict[str, str] | None = None) -> list[str]:
    text = path.read_text(encoding="utf-8")
    fragment_ids = SEMANTIC_ROUTES if path.name == "workflows.html" else ()
    parser = SiteParser(allow_internal_labels=path.name in INTERNAL_LABEL_REFERENCE_PAGES, fragment_ids=fragment_ids)
    parser.feed(text)
    relative = path.relative_to(ROOT)
    errors = validate_availability(parser.prose, relative, statuses)
    if not parser.title.strip():
        errors.append(f"{relative} missing <title>")
    h1_count = sum(tag == "h1" for tag, _ in parser.headings)
    if h1_count != 1:
        errors.append(f"{relative} must contain exactly one h1; found {h1_count}")
    errors.extend(f"{relative} contains duplicate id: {element_id}" for element_id in sorted(parser.duplicate_ids))
    errors.extend(_navigation_errors(text, relative))
    errors.extend(_page_errors(text, relative, parser))
    errors.extend(f"{relative} missing {landmark} landmark" for landmark in LANDMARKS if landmark not in parser.landmarks)
    for href in parser.hrefs:
        errors.extend(_link_errors(href, path, relative, parser.ids))
    errors.extend(f"{relative} contains private or secret-looking content: {pattern.pattern}"
                  for pattern in PRIVATE_PATTERNS if pattern.search(text))
    errors.extend(f"{relative} contains {error}" for error in parser.internal_copy_errors)
    if parser._public_copy_allow:
        errors.append(f"{relative} contains unclosed public-copy allow block")
    return errors


def main() -> int:
    errors: list[str] = []
    try:
        statuses = availability_statuses()
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    required = [DOCS / page for page in REQUIRED_PAGES] + [DOCS / "styles.css", DOCS / ".nojekyll"]
    for path in required:
        if not path.exists():
            errors.append(f"missing required site file: {path.relative_to(ROOT)}")
    for path in sorted(DOCS.glob("*.html")):
        errors.extend(validate_html(path, statuses))
    errors.extend(validate_onboarding({page: (DOCS / page).read_text() for page in ["get-started.html", *ONBOARDING_PAGE_STEPS] if (DOCS / page).is_file()}))
    if (DOCS / "styles.css").exists():
        css = (DOCS / "styles.css").read_text(encoding="utf-8")
        if "@media" not in css:
            errors.append("docs/styles.css missing responsive media query")
        if ":focus-visible" not in css:
            errors.append("docs/styles.css missing focus-visible styling")
        for required_term in ["doc-layout", "page-nav", "callout", "tile-grid"]:
            if required_term not in css:
                errors.append(f"docs/styles.css missing docs component: {required_term}")
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("Site validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
