# Phase 1 · Core reporting

Extend the importer and add a usable report that attributes each allocation's consumption to a department. For this phase, the policy snapshot defines one static mapping per owner key, one unit definition per service class, and one service class per pool.

| ID | Requirement |
| --- | --- |
| R01 | Preserve the starter's v1 `import` and `list` commands and support its canonical SQLite database. |
| R02 | Load valid v1 JSON Lines allocations and configure a valid complete static policy snapshot. |
| R03 | Reject invalid input with a useful diagnostic, exit 2, and leave previously committed allocations and policy intact. |
| R04 | Use half-open intervals. Clip consumption to the query window and reject resource overlaps in the complete resulting active dataset. |
| R05 | Use the greater of CPU and memory sizing with exact integer unit-seconds. Keep department, pool, service class, and catalog version identifiable. |
| R06 | Attribute missing owner mappings to `unmapped`, retain those allocations in report totals, and list the affected owner keys. |
| R07 | Produce matching JSON and CSV consumption and make each aggregate reconcilable to its source allocations through JSON detail and `explain`. |

## Commands

Run from the project directory. In a checkout with sibling `starter/` and `samples/` directories, run from `starter/` and use `../samples/` for sample paths. The starter implements `import` and `list`. Add `configure`, `report`, and `explain` for this checkpoint.

```sh
python -m platform_reporter configure --db work.db --input samples/policy.json
python -m platform_reporter import --db work.db --input samples/allocations.jsonl
python -m platform_reporter list --db work.db
python -m platform_reporter report --db work.db \
  --start 2027-02-03T10:00:00Z --end 2027-02-03T11:00:00Z \
  --output-dir reports/
python -m platform_reporter explain --db work.db --event-id alloc-000014
```

Successful commands exit 0. `list` and `explain` write a JSON value to stdout. Input validation errors exit 2 and write a diagnostic to stderr. An import diagnostic identifies the line or event and the problem. A configuration or query diagnostic identifies the invalid field or rule. Unexpected operational failures exit 1. An unknown event ID for `explain` is an input error.

`report` accepts an optional `--growth-bps` integer at least zero, with a default of 10000. Record the value in report metadata. Phase-one consumption is independent of this option.

## Inputs

Each line of the UTF-8 allocation export is one [v1 allocation object](schemas/allocation-v1.schema.json). Use each object key once. The supported platform values are `platform-a` and `platform-b`. Identifiers are nonempty strings, and CPU millicpu and memory MiB are nonnegative integers. For integer fields, use JSON integer literals without a fractional part or exponent. Use whole-second UTC timestamps in `YYYY-MM-DDTHH:MM:SSZ` format, with a valid calendar date and an end strictly after start.

Event IDs identify allocations globally. An identical v1 payload for an existing event ID is a no-op. A different payload for the same event ID rejects the batch. Ignore the order of JSON object keys and records when deciding whether the active allocations agree. A resource ID belongs to one platform. It can appear in successive allocations for that platform. Intervals that share an endpoint are valid. Any overlap for the same resource within the batch or across stored allocations rejects the batch, including overlaps outside the report window.

`configure` reads one [v1 policy object](schemas/policy-v1.schema.json) and atomically replaces the complete active policy. Owner keys, service classes in the catalog, and pool IDs must each be unique within their respective arrays. A pool must refer to a defined service class. An imported allocation must refer to a defined pool with the same service class. Policy replacement must also validate those relationships against all previously imported allocations. Each catalog divisor and CPU allocation ratio is a positive integer. Physical CPU and memory values are nonnegative integers.

Configure a policy before importing report data. The starter compatibility path can import and list v1 allocations before a policy exists. When a policy is active, imports validate pool and service-class compatibility against that policy. Reporting requires a valid policy. Missing owner mappings are allowed during configuration and import.

## Calculation

Use the half-open report window `[start, end)` with end strictly after start. Intersect each allocation with the window and emit a detail row for each nonempty intersection. An allocation that only touches the query boundary has no intersection.

```text
cpu_units    = (cpu_mcpu + cpu_mcpu_per_unit - 1) // cpu_mcpu_per_unit
memory_units = (memory_mib + memory_mib_per_unit - 1) // memory_mib_per_unit
units        = max(cpu_units, memory_units)
unit_seconds = units × clipped_duration_seconds
```

For example, Gold with 2,000 millicpu and 8,192 MiB per unit charges two units for an allocation using 3,000 millicpu and 10,240 MiB. A full hour contributes 7,200 unit-seconds. An intersecting allocation of zero CPU and memory has zero units and is retained in detail.

Group detail by department, pool ID, service class, and catalog version. Sum integer `unit_seconds` to produce the aggregate. Include zero-valued groups when their details are present. For each row, convert its `unit_seconds` to hours by dividing by 3,600 and round to nearest with ties to even at six decimal places. Write `unit_hours` as a decimal string with six fractional digits, such as `"2.000000"`. Compute aggregate display hours from aggregate unit-seconds.

Use department `unmapped` when the owner key lacks a policy entry. Emit one warning per distinct missing owner key for allocations that intersect the query. An explicit mapping to a department named `unmapped` does not trigger a warning.

## Report files

`report` creates `report.json` and `consumption.csv` in the specified output directory, creating the directory if needed. The [JSON schema](schemas/report-v1.schema.json) defines the record shapes. Write the output in UTF-8 and use canonical row ordering by the listed keys in ascending order.

| JSON member | Phase-one content and ordering |
| --- | --- |
| `metadata` | `report_schema_version` is 1. Include the actual integer `database_schema_version`, the nonempty string `application_revision`, the query `start`, `end`, and integer `growth_bps`. Include sorted distinct `input_schema_versions` observed in imported records and `active_revisions` for the full active dataset sorted by event ID. Each active revision has `event_id` and `revision`, with revision 0 for v1 events. |
| `consumption` | Sort by `department, pool_id, service_class, catalog_version, start, end`. Use the full query window for the aggregate row's `start` and `end` under the static catalog. |
| `capacity` | Use an empty array for this phase. |
| `detail` | Sort by `event_id, start, end, pool_id, catalog_version, department`. Use the clipped allocation interval for each row's `start` and `end`. Include the event, revision, owner key, resource ID, platform, and units for reconciliation. |
| `warnings` | Sort distinct `{"code":"unmapped_owner","owner_key":"…"}` entries by owner key. |

The metadata's `policy_sha256` is the lowercase hexadecimal SHA-256 of the current policy's canonical JSON bytes. Sort object keys, keep array order as supplied, use compact separators without extra spaces, emit Unicode characters directly, and encode as UTF-8 with no trailing newline. Reports for the same source, active data, and query must preserve the same business values and ordering.

`consumption.csv` has exactly the following header and the same rows, order, and values as JSON `consumption`. Use standard CSV quoting for delimiters, quotes, or newlines inside fields.

```csv
department,pool_id,service_class,catalog_version,start,end,unit_seconds,unit_hours
```

## Explanation

`explain` accepts the source `event_id` and returns a JSON object with `event_id`, `active_revision`, and `revisions`. In phase one the active revision is 0 and the array contains one canonical payload. Include all the source allocation fields other than `schema_version`, plus `revision` equal to 0 and `deleted` equal to false. A reporter can join the explanation to a detail row by event ID and revision. See the [explanation schema](schemas/explain-v1.schema.json) and the example at `samples/expected-phase-1/explain-alloc-000014.json`.
