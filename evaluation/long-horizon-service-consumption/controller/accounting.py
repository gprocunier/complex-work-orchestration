"""Aggregate observed model usage and calculate estimates at a frozen price basis."""

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal

MILLION = Decimal(1_000_000)
COUNTERS = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_input_tokens",
    "output_tokens",
    "reasoning_tokens",
)


@dataclass(frozen=True)
class ModelRate:
    """Rates with cache writes priced at the input rate by default."""

    input_per_million: Decimal
    cached_per_million: Decimal
    output_per_million: Decimal
    cache_write_per_million: Decimal | None = None

    def __post_init__(self) -> None:
        amounts = (
            self.input_per_million,
            self.cached_per_million,
            self.output_per_million,
            self.cache_write_per_million,
        )
        if any(
            amount is not None and (not amount.is_finite() or amount < 0)
            for amount in amounts
        ):
            raise ValueError("rates must be finite and nonnegative")


@dataclass(frozen=True)
class Usage:
    """Observed counters with disjoint cache reads and writes included in total input."""

    usage_id: str
    model: str
    role: str
    activity: str
    input_tokens: int | None
    cached_input_tokens: int | None
    output_tokens: int | None
    reasoning_tokens: int | None
    cache_write_input_tokens: int | None = None

    def __post_init__(self) -> None:
        if not all((self.usage_id, self.model, self.role, self.activity)):
            raise ValueError("usage requires an identity, model, role, and activity")
        for counter in COUNTERS:
            value = getattr(self, counter)
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(f"{counter} must be a nonnegative integer or unknown")
        subsets = (
            (
                self.input_tokens,
                (self.cached_input_tokens or 0) + (self.cache_write_input_tokens or 0),
            ),
            (self.output_tokens, self.reasoning_tokens),
        )
        if any(
            total is not None and subset is not None and subset > total
            for total, subset in subsets
        ):
            raise ValueError(
                "cache reads and writes must be disjoint input subsets and reasoning an output subset"
            )


@dataclass(frozen=True)
class UsageGroup:
    model: str
    role: str
    activity: str
    calls: int
    totals: dict[str, int]
    missing_counters: dict[str, int]
    priced_calls: int
    observed_estimate: Decimal


@dataclass(frozen=True)
class UsageSummary:
    groups: tuple[UsageGroup, ...]
    observed_estimate: Decimal
    priced_calls: int
    price_complete: bool
    telemetry_complete: bool
    missing_usage_ids: tuple[str, ...]


def _estimate(usage: Usage, rate: ModelRate) -> Decimal | None:
    if usage.input_tokens is None or usage.output_tokens is None:
        return None
    read = usage.cached_input_tokens or 0
    written = usage.cache_write_input_tokens or 0
    remaining = usage.input_tokens - read - written
    write_rate = (
        rate.input_per_million
        if rate.cache_write_per_million is None
        else rate.cache_write_per_million
    )
    split = (
        (usage.cached_input_tokens, rate.cached_per_million),
        (usage.cache_write_input_tokens, write_rate),
    )
    if remaining and any(
        count is None and price != rate.input_per_million for count, price in split
    ):
        return None
    return (
        remaining * rate.input_per_million
        + read * rate.cached_per_million
        + written * write_rate
        + usage.output_tokens * rate.output_per_million
    ) / MILLION


def account_usage(
    events: Iterable[Usage],
    rates: Mapping[str, ModelRate],
    *,
    expected_usage_ids: Iterable[str] | None = None,
) -> UsageSummary:
    grouped: dict[tuple[str, str, str], list[Usage]] = defaultdict(list)
    known: set[str] = set()
    for event in events:
        if event.usage_id in known:
            raise ValueError(f"usage identity is duplicated: {event.usage_id}")
        known.add(event.usage_id)
        grouped[event.model, event.role, event.activity].append(event)
    summaries = []
    for (model, role, activity), rows in sorted(grouped.items()):
        totals = {
            name: sum(getattr(row, name) or 0 for row in rows) for name in COUNTERS
        }
        missing = {
            name: sum(getattr(row, name) is None for row in rows) for name in COUNTERS
        }
        estimates = (
            [] if model not in rates else [_estimate(row, rates[model]) for row in rows]
        )
        observed = [value for value in estimates if value is not None]
        summaries.append(
            UsageGroup(
                model,
                role,
                activity,
                len(rows),
                totals,
                missing,
                len(observed),
                sum(observed, Decimal(0)),
            )
        )
    missing_ids = set(expected_usage_ids or ()) - known
    coverage_known = expected_usage_ids is not None and not missing_ids
    priced_calls = sum(group.priced_calls for group in summaries)
    return UsageSummary(
        tuple(summaries),
        sum((group.observed_estimate for group in summaries), Decimal(0)),
        priced_calls,
        coverage_known and priced_calls == len(known),
        coverage_known
        and not any(
            count for group in summaries for count in group.missing_counters.values()
        ),
        tuple(sorted(missing_ids)),
    )
