# Platform Reporter starter

Use Python 3.10 or newer. This application and its tests use only the standard library. Run the commands below from the project directory. In a checkout that keeps the public starter and samples in sibling directories, run from `starter/` and use `../samples/` for sample paths.

```sh
python -m platform_reporter import --db example.db --input samples/allocations.jsonl
python -m platform_reporter list --db example.db
python -m unittest discover -s tests -v
```

`import` validates the shape of a v1 JSON Lines export and initializes the database if needed. On success it is silent and exits 0. Reimporting an identical v1 event is a no-op. A conflicting payload or malformed record rejects the batch and exits 2 with a line or event diagnostic on stderr. The starter can load a v1 database without a policy. `list` displays a JSON array of all stored allocation objects in ascending `event_id` order, with their original v1 fields. Reading a missing database fails without creating a file.

## Canonical starter database

```sql
PRAGMA user_version = 1;
CREATE TABLE allocations (event_id TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL);
```

Each `payload` is the full normalized v1 allocation as JSON text, including integer `schema_version` equal to 1. The `event_id` in the payload matches the table's primary key. The table above is the only required table. The sample database at `samples/canonical-v1.sqlite3` contains the allocations in the sample export. Its generation instructions in `samples/README.md` use the existing import command.

See the released phase-one requirements in `contracts/phase-1.md` for the checks and commands to add.
