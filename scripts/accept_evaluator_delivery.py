#!/usr/bin/env python3
"""Accept the exact delivered candidate with a host-submitted AI evaluator decision."""
from __future__ import annotations

import argparse
import json
import sys

from cwo_core import manual_delivery
from cwo_core.evaluator_delivery import LABEL


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bead", required=True, help="Delivered Bead ID.")
    manual_delivery.add_delivery_arguments(parser, required=True, repo_required=True)
    parser.add_argument("--evaluator-decision", required=True, help="The decision JSON in the protected evaluation-decisions directory.")
    parser.add_argument("--json", action="store_true", help="Print the closure and audit references as JSON.")
    args = parser.parse_args(argv)
    try:
        result = manual_delivery.accept_evaluator_delivery(args)
    except (ValueError, OSError, SystemExit) as exc:
        print(f"{LABEL} refused: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"{LABEL} for {result['candidate_sha256']} closed {result['bead_id']}.")
        print(f"Host audit receipt {result['closure_event']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
