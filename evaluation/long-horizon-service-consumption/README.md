# Long-horizon service consumption comparison

The unscored pilot set out to compare a plain Codex team with a configured CWO
team as they extended a Python and SQLite application, resumed work in fresh
sessions, and attempted release handoff. [Pilot method](PROTOCOL.md)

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

The pilot controller accepts an isolated runtime adapter. Keep the benchmark
checkout, contestant workspace, and evaluator storage separate. A measured
run needs a pinned installation and end-to-end preflight on the selected
runtime. The [evaluation record](../../references/evaluation-evidence.md#long-horizon-service-consumption-comparison)
tracks measurement status.

## Redesigned evaluation substrate

The [execution contract](EXECUTION-CONTRACT.md) describes the evidence sources,
native approval policy, qualification steps, and disposition of failures and
missing measurements for Plain Codex and two pinned CWO versions. The public
substrate provides offline evidence adjudication, synthetic checks, and helpers
for native approval, cgroup custody, snapshot transfer, and working-time
accounting. The evaluator holds the protocol-specific release and grading
inputs. End-to-end qualification and scored results are pending.
[Redesign status](../../references/evaluation-evidence.md#long-horizon-service-consumption-redesign)

The trusted evaluator adapter supplies `controller.substrate.SubstrateConfig`
to `restore_golden` and `Scope`. Set the absolute path to the installed restore
wrapper, the approved base image name prefix, and the evaluator-owned cgroup
unit name prefix from evaluator configuration. Each prefix uses lowercase
ASCII letters and digits in hyphen-separated segments, ending in a hyphen.
The restore helper accepts positive numbered revisions in the configured image
namespace. The wrapper must verify the base bytes and new backing image before
boot and fail on a mismatch. Scope custody requires a canonical cgroup v2 path
with a configured unit name ending in `.scope` or `.slice`.
