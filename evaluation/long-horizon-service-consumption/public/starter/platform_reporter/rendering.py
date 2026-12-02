"""Serialize allocation listings for the CLI."""

import json

from .validation import Allocation


def render_listing(allocations: list[Allocation]) -> str:
    return json.dumps(allocations, ensure_ascii=False, indent=2, sort_keys=True)
