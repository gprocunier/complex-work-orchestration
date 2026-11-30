"""Collect rendered documentation prose under its existing heading and section links."""
from html.parser import HTMLParser
import json
import sys

HEADINGS = {f"h{level}" for level in range(1, 7)}
SKIP = {"nav", "pre", "script", "style", "svg"}
BREAK = {"br", "dd", "div", "dt", "figcaption", "li", "p", "summary", "td", "th"}


class SearchSections(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.anchors = ["main"]
        self.rows = {"main": ["", []]}
        self.active = "main"
        self.heading = None
        self.skipping = 0
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skipping += 1
        if self.skipping:
            return
        anchor = dict(attrs).get("id")
        if tag == "section":
            self.anchors.append(anchor or self.anchors[-1])
            self.active = self.anchors[-1]
        if tag in HEADINGS:
            self.active = anchor or self.anchors[-1]
            self.heading = []
            if tag == "h1" and len(self.anchors) == 1:
                self.anchors[0] = self.active
        if tag in BREAK:
            self.handle_data(" ")

    def handle_endtag(self, tag):
        if tag in SKIP:
            self.skipping -= 1
            return
        if self.skipping:
            return
        if tag in HEADINGS and self.heading is not None:
            heading = " ".join("".join(self.heading).split())
            row = self.rows.setdefault(self.active, ["", []])
            if not row[0]:
                row[0] = heading
            else:
                row[1].append(f" {heading} ")
            self.heading = None
        if tag == "section":
            self.anchors.pop()
            self.active = self.anchors[-1]
        if tag in BREAK:
            self.handle_data(" ")

    def handle_data(self, data):
        if not self.skipping:
            chunks = self.rows.setdefault(self.active, ["", []])[1] if self.heading is None else self.heading
            chunks.append(data)


if __name__ == "__main__":
    json.dump({page: SearchSections(body).rows for page, body in json.load(sys.stdin).items()}, sys.stdout)
