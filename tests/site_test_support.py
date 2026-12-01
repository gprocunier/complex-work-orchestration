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
