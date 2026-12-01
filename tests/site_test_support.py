"""HTML inspection helpers for documentation tests."""
from __future__ import annotations

from html.parser import HTMLParser


class CodeBlocks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.blocks: list[tuple[dict[str, str | None], str]] = []
        self._attrs: dict[str, str | None] | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self._attrs = dict(attrs)
            self._text = []

    def handle_data(self, data):
        if self._attrs is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "pre" and self._attrs is not None:
            self.blocks.append((self._attrs, "".join(self._text)))
            self._attrs = None


class FragmentContent:
    """Inspect one section using the site validator's parser."""

    def __init__(self, target: str) -> None:
        from validate_site import SiteParser

        self.target = target
        self._parser = SiteParser(fragment_ids=(target,))
        self.hrefs, self.text = self._parser.fragments[target]

    @property
    def found(self) -> bool:
        return self.target in self._parser.found_fragments

    def feed(self, source: str) -> None:
        self._parser.feed(source)
