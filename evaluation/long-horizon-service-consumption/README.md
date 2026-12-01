# Long-horizon service consumption comparison

This study compares a matched plain Codex team with a configured CWO team as
they extend a Python and SQLite application, resume work in fresh sessions,
and hand over a release. [Study method](PROTOCOL.md)

## Public starter

The starter imports normalized v1 allocations and lists the stored records.
Run its tests and inspect the canonical v1 database from a repository checkout.

```sh
cd evaluation/long-horizon-service-consumption/public/starter
python -m unittest discover -s tests -v
python -m platform_reporter list --db ../samples/canonical-v1.sqlite3
```

The [initial brief](public/initial-brief.md) and [phase-one contract](public/phase-1.md)
define the first checkpoint. Both arms receive the same starter, schemas,
samples, and released requirements.

## Offline controller checks

From the repository root, run the focused controller tests.

```sh
PYTHONPATH=evaluation/long-horizon-service-consumption \
  python -m unittest discover -s evaluation/long-horizon-service-consumption/tests -v
```

The controller accepts an isolated runtime adapter. Keep the benchmark
checkout, contestant workspace, and evaluator storage separate. A measured
run needs a pinned installation and end-to-end preflight on the selected
runtime. The [evaluation record](../../references/evaluation-evidence.md#long-horizon-service-consumption-comparison)
tracks measurement status.
