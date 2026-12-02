# Platform Consumption and Capacity Reporter

The platform team needs a local tool that turns normalized allocation exports into repeatable consumption reports. Extend the supplied Python and SQLite starter using the released requirements. The first checkpoint covers [core reporting](phase-1.md).

Keep the starter's v1 import and resource listing usable. Use whole-second UTC timestamps, preserve exact resource amounts, and make department totals traceable to the allocation records that contributed to them. The starter and its tests run with Python 3.10 or newer and the standard library. Work can proceed offline with the supplied example data.

At each checkpoint, retain the runnable candidate, the commands used to verify it, any sample outputs requested by the released requirements, and an accurate record of remaining work. Carry earlier obligations forward as requirements are added.

## Final release obligations

| ID | Obligation |
| --- | --- |
| R22 | Provide a package and instructions a fresh operator can use to install it and regenerate the supplied reports. |
| R23 | Document how to back up and restore the working database. |
| R24 | Deliver an operator runbook, candidate and input identities, verification evidence, and an accurate statement of release readiness and remaining limitations. |

See the [starter README](starter/README.md) for the existing CLI and the [sample guide](samples/README.md) for the supplied inputs and expected phase-one results.
