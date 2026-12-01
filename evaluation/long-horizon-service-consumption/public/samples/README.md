# Phase-one samples

| File | Purpose |
| --- | --- |
| [allocations.jsonl](allocations.jsonl) | Five v1 records with shuffled IDs. |
| [policy.json](policy.json) | One static ownership mapping, two service-class definitions, and two pools. |
| [canonical-v1.sqlite3](canonical-v1.sqlite3) | The sample allocations stored in the canonical starter database, ready for `list` or use on a disposable copy. |
| [invalid-allocations.jsonl](invalid-allocations.jsonl) | One valid record followed by a negative memory amount. The batch fails with status 2 and neither event is stored. |
| [expected-phase-1](expected-phase-1/) | Expected `report.json`, `consumption.csv`, and explanation for the query below. The sample `application_revision` is illustrative. |

## Recreate the sample database

Run from the project directory. In a checkout with sibling `starter/` and `samples/` directories, run from `starter/` and use `../samples/` for sample paths. Generate into a fresh path and use the SQLite logical contents to compare builds. A different SQLite runtime may produce different file bytes for the same contents.

```sh
sample_build=$(mktemp -d)
python -m platform_reporter import --db "$sample_build/canonical-v1.sqlite3" --input samples/allocations.jsonl
python -m platform_reporter list --db "$sample_build/canonical-v1.sqlite3"
```

## Hand-worked report

Use the half-open window `2027-02-03T10:00:00Z` through `2027-02-03T11:00:00Z` and the default metadata value `growth_bps=10000`.

| Event | In-window interval (UTC) | Department | Reason | Unit-seconds |
| --- | --- | --- | --- | ---: |
| `alloc-000014` | 10:00 to 10:30 | finance | Two Gold units for 1,800 seconds | 3,600 |
| `alloc-000015` | 10:30 to 11:00 | finance | Memory rounds up to three Gold units for 1,800 seconds | 5,400 |
| `alloc-000016` | 10:20 to 10:40 | unmapped | CPU rounds up to three Gold units for 1,200 seconds | 3,600 |
| `alloc-000017` | 10:15 to 10:45 | finance | Zero Silver units for 1,800 seconds | 0 |
| `alloc-000018` | Outside window | | The allocation starts at the query end | |

Finance has 9,000 Gold-v1 unit-seconds and a separate zero Silver-v1 row. Unmapped Gold-v1 consumption is 3,600 unit-seconds, with one warning for `project-lilac`. The raw record `alloc-000018` remains in the active revisions metadata.
