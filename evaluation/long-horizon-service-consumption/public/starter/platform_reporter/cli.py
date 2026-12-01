"""Command-line entry points."""

import argparse
import sqlite3
import sys
from pathlib import Path

from .database import list_allocations
from .ingestion import import_allocations
from .rendering import render_listing
from .validation import ValidationError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m platform_reporter")
    commands = parser.add_subparsers(dest="command", required=True)
    load = commands.add_parser("import", help="load a v1 allocation export")
    load.add_argument("--db", type=Path, required=True)
    load.add_argument("--input", type=Path, required=True)
    listing = commands.add_parser("list", help="list stored allocations as JSON")
    listing.add_argument("--db", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "import":
            import_allocations(args.db, args.input)
        else:
            print(render_listing(list_allocations(args.db)))
    except ValidationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0
