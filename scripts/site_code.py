"""Stdlib-only inspection of committed, build-time-highlighted site code."""
from __future__ import annotations

import re


def without_token_spans(source: str) -> str:
    """Keep HTML/ordering intact while checking literal code across token spans."""
    return re.sub(
        r"<pre\b[^>]*>.*?</pre>",
        lambda block: re.sub(r"</?span\b[^>]*>", "", block[0]),
        source,
        flags=re.DOTALL,
    )
