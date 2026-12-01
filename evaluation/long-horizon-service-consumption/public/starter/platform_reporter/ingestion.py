"""Read an allocation export before writing a batch to SQLite."""

from pathlib import Path

from .database import store_allocations
from .validation import Allocation, ValidationError, parse_allocation


def import_allocations(database: Path, source: Path) -> None:
    records: list[tuple[int, Allocation]] = []
    with source.open("rb") as stream:
        for line, encoded_record in enumerate(stream, start=1):
            try:
                records.append((line, parse_allocation(encoded_record.decode("utf-8"))))
            except ValidationError as error:
                raise ValidationError(f"line {line}: {error}") from error
            except UnicodeDecodeError as error:
                raise ValidationError(f"line {line}: invalid UTF-8") from error
    store_allocations(database, records)
