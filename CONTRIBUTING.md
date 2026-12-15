# Maintaining CWO documentation

Start with [AGENTS.md](AGENTS.md) for repository rules. Runtime helpers remain
stdlib-only. Documentation or test dependencies must not become prerequisites
for using the installed skill.

## Licensing contributions

You must have authority to submit your contribution under the applicable terms.
Retain all applicable third-party copyright and licence notices.

Under Section 5 of the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`),
unless you explicitly state otherwise, contributions you intentionally submit
for inclusion in CWO are licensed under Apache-2.0 without additional terms or
conditions. Any separate licence agreement you have with the licensor covering
those contributions remains in effect.

## Release train

Feature and fix PRs add their changelog entries under `## Unreleased` and leave
`VERSION` unchanged. Merge these PRs when their required checks are green.

After a concurrent release, check that new entries remain under `## Unreleased`
and preserve current main's released version and history. A clean textual merge
does not establish correct changelog placement.

A release PR moves the accumulated entries under a version and date heading
(`## X.Y.Z - YYYY-MM-DD`) and sets `VERSION`. After its required checks pass,
merge the release PR and create the annotated `vX.Y.Z` tag on its merge commit.
GitHub release objects remain operator-owned.

## Optional commit checks

Enable the repository's commit message hook for this clone from its root:

```bash
git config --local core.hooksPath tools/hooks
```

This replaces any existing hooks path for the clone. The hook requires Git and
Python 3 and stays outside the installed skill. It refuses attribution trailers,
credit lines and internal tracking labels in commit subjects or bodies. Describe
the change in public terms.

Configure your own contributor identity with `git config --local user.name` and
`git config --local user.email`, each followed by its value. Both must be present
and nonempty. The hook compares them with Git's actual author and committer,
including environment overrides and `git commit --author`; both identities must
match. To remove the clone's override, run
`git config --local --unset core.hooksPath` (or restore your previous setting).

## Content ownership

| Reader task | Canonical human guide | Implementation truth |
| --- | --- | --- |
| Install, verify, first task, continue, remove | `docs/get-started.html`, `install.html`, `first-project.html`, `continue-project.html`, `tutorial-recovery.html` | `scripts/install.sh`, `scripts/manage_instruction_profile.py`, installer/profile tests |
| Decide whether to adopt | `docs/index.html`, `docs/workflows.html` | Current skill plus policy and observed execution; compare native features against official vendor documentation |
| Reproduce an example | `docs/use-cases.html`, `examples/first-project/`, `examples/worked-evidence/` | Fixture scripts and tests; separately identified live-run evidence |
| Understand boundaries | `docs/explanation.html` | Access, executor, routing, and supervision contracts |
| Activate the default CWO system prompt | `references/cwo-system-prompt.md` | `scripts/manage_instruction_profile.py`, profile configuration, active prompt and profile tests |
| Find an exact control | `docs/reference.html`, linked `references/` Markdown | Policy, schemas, scripts, and current tests |
| Operate native delegation | Current overview in `references/native-supervision.md` | Active `task_selected_routing`; historical v2 material never grants v3 dispatch |

README is a compact front door, not a second installation manual. Other guides
summarize and link to the canonical sequence rather than copying it. Keep
behavioral details in their existing operator references. Do not rewrite
historical qualification evidence, agent instructions, policy prompts, or
archived examples merely to match current narrative language.

Edit the matching `docs/src/<page>.md` file and regenerate with
`python3 scripts/generate_site.py --write`. Keep the quoted title and description
at the top. Use Markdown for prose and retain HTML where layout, landmarks,
diagram markup or labelled code boxes require it. Keep the original section
IDs when editing headings. A heading can carry an explicit `{#id}`; a paragraph
can carry a single `{.class}`. Put any Markdown inside an HTML layout wrapper
on its own lines with blank lines around it. Use a `~~~{=html}` fence for
figures or other raw blocks that require exact markup.

The generator uses Node.js 20 or later and the checked-in Markdown renderer.
It renders the shared shell and navigation, and builds the section search
index offline. Commit the Markdown and regenerated page and index together.
The site validator imports the shared inventory and checks the rendered pages
for safety, privacy, source links and reader journeys.

All public pages use the same `page-shell` container and shared header/footer.
Article pages place a `page-intro`, native `contents` disclosure and `doc-content`
article in one `reading-layout`. Keep contents open in source so links remain
available without JavaScript; the shared script sets desktop/mobile defaults.
Do not add a narrower per-page wrapper or cap the whole article to a text measure.

The shared shell also owns parent-navigation metadata. Navigation and article
contents remain usable without JavaScript. Search loads its local index on the
first query and works with a local copy of the site. A bounded
`generate_site.py --write --pages PAGE...` updates the selected pages and the
site-wide index. Run the ordinary `--check` before committing to verify every
source, page and the index.

## Diagram source and rendering

Author workflow diagrams in `docs/diagrams/flows.json`; the stdlib-only
`scripts/generate_diagrams.py --write` renders static SVG assets and updates the
marked figures in their Markdown sources. Run the site generator afterward.
Sequence geometry and the hook decision
layout live in that helper. Use real SVG nodes, arrowheads and decision branches,
not preformatted ASCII or CSS text-card grids. Existing Mermaid in Markdown
references remains valid diagram source.

Each diagram has wide and narrow SVG variants of the same graph, selected by a
native `<picture>` element, plus a visible text-equivalent caption. SVGs include
an accessible title and description; no JavaScript, remote renderer or external
font is required. Keep the JSON description complete enough to understand every
path without seeing the image. The generated-artifact check runs in CI and Pages.
Inspect full-size desktop and narrow screenshots after changing labels, node
sizes or routes; XML validity alone does not establish legibility.

## Evidence and maturity

For a changed material claim, record the user outcome, owning source/policy,
test or observed run, limitations, and documentation location in the work
artifact. Inspect final consumers, not only a matching schema or CLI flag.
Distinguish default, optional, preview, host-qualified, historical, illustrative,
and planned behavior. Prompt guidance is not deterministic enforcement.

Model identities change faster than reader tasks. Keep exact worker identifiers
in policy and executable reference; use roles in the narrative. Recheck primary
vendor sources before comparing agent features or documenting prerequisites.
Add deliberate exact source URLs to `SOURCE_LINK_PATTERNS` and source-blob
allowlists, with a positive and a lookalike/negative test. Do not disable link
restrictions to make a page pass.

## Plain-language review

Review every affected section, not only its headings or a list of banned words.
The reader should be able to answer: what problem is this about, what should I do,
what does CWO check, and what result should I expect?

- For a tutorial, name the supplied program, show a recognizable input and result,
  and explain what the reader will learn before the first setup command. Do not
  assume “checker,” “validator” or “save the decision” identifies a useful task.
- Distinguish an existing requirement from a decision the reader or agent must make.
  Say “record the requirements and test results” when that is what happens.
- Read each page as a direct entry point, not only as a step in a familiar sequence.
  Explain necessary roles and terms locally; readers may arrive from a search result.
- Name the concrete problem before the internal mechanism. Prefer “the server
  creates a job but its reply is lost” to “lost-acknowledgement counterexample.”
- Explain an essential technical term at first use, then keep exact field names,
  commands and policy terms in their reference context. Do not simplify a command
  or a contract into something that behaves differently.
- Say who does what. Define the lead/architect and reviewer roles rather than
  relying on “lanes,” “signals,” “gates” or “adjudication” without explanation.
- Remove author-facing process notes, filler, repeated caveats and metaphors that
  require the reader to decode the intended action. Keep permission, privacy and
  destructive-action warnings where the action occurs.
- Label proposed designs, authored fixtures and observed executions separately.
  Do not turn a component test or a positive review into an end-to-end claim.
- Check the connected reader path and visible mobile headings after editing.
  Passing tests, word counts and readability scores do not establish comprehension.

Keep a section-by-section review record with a reason for material rewrites and
for technical or historical material deliberately retained. Do not rewrite
archived evidence or machine/agent contracts merely to change their voice.

## Validation

Use focused checks while authoring:

```bash
python3 scripts/generate_diagrams.py --write
python3 scripts/generate_site.py --write
python3 scripts/generate_site.py --check
python3 scripts/generate_diagrams.py --check
python3 scripts/validate_site.py
python3 scripts/validate_public_copy.py
python3 -m unittest discover -s tests -p 'test_*site.py' -v
python3 -m unittest discover -s tests -p test_first_project.py -v
python3 -m unittest discover -s tests -p test_worked_evidence.py -v
python3 scripts/check_documentation.py
git diff --check
```

Every release candidate must pass CI's **Required Debian 13 filesystem release
gate** on its exact source, in addition to the host normal/disk checks. Run
`timeout --kill-after=10 300 python -B scripts/check_release_filesystem.py` in the
existing isolated Debian 13 test environment; Fedora with portable Python does
not satisfy this gate. It executes the original D1 and ten recovery witnesses,
plus descriptor/link/mode, database lock, fsync failure, collision, Git metadata
indirection and bounded source-read witnesses. Missing methods, skips, expected
failures, test failures, the wrong OS and source drift refuse the gate. Keep
stdout (source/OS/kernel/interpreter/probe/result identities) and stderr (named
test outcomes) with release evidence. Receipts are execution records, not reusable
permission or proof of a future source. Linux qualification covers tmpfs and
btrfs with Python 3.14 and Debian 13 RAM-backed ext4 with Python 3.12. The
Debian 13/Python 3.12 release gate satisfies the required CI filesystem gate;
no separate Python 3.11 release run is required. The checked-in CI workflow
configures its filesystem subset with a pinned Debian 13 Python 3.11 image;
that configuration does not establish full-suite support for Python 3.11.
Its scratch directory is a container filesystem, not a claimed tmpfs mount,
and the gate checks `/etc/os-release` at runtime. Other filesystems/platforms
are untested. This gate grants no product activation or live-run authority.

The required `test` CI status also includes the offline app-server protocol
contract for Codex CLI 0.163.0 and 0.171.0 on separate runners. The weekly
workflow runs the same contract against the current stable npm release. Run
`python scripts/check_codex_protocol_capabilities.py` locally with Codex on
`PATH`, or pass `--codex /path/to/codex`. The check uses bounded schema exports
without signing in or creating a model turn.

Before handoff, run the broader checks in AGENTS.md and CI, using an isolated
test environment with `requirements-test.txt`. Stateful operations stay serial;
the prescribed test fanout does not authorize concurrent Beads/model dispatch.
Actually install into a disposable Codex home, verify the profile, execute both
tutorial phases in fresh sessions where authenticated access is available, and
record the real model/effort and any deviations. A reference-solution test or
installer dry run is not a live first-use result.

Preview at the GitHub Pages subpath, not just `/`:

```bash
python3 scripts/preview_site.py --port 8765
```

Open `http://127.0.0.1:8765/complex-work-orchestration/`. Inspect desktop and narrow
mobile, keyboard focus/skip link, heading order, navigation, code wrapping,
diagrams and text equivalents, search focus and result links, zoom/reflow,
retained routes and fragments.
Keep screenshots and a concise result record outside publishable content.
Limited automated checks do not establish accessibility conformance.

## URL and publication discipline

The primary labels changed, not their filenames: Start Here is
`get-started.html`, Examples is `use-cases.html`, Guides is `workflows.html`, and
Concepts is `explanation.html`. Preserve useful old fragments as meaningful
aliases and add new checks before moving/removing them. Advanced pages remain
reachable through Guides and Reference; history stays history.

Never publish raw session logs, credentials, private paths, internal work
packets, or mission-specific model allocations. Review sanitized evidence before
including it in public copy. Run publish sanitization before a formal push,
release, or tag. A passing local change set is not authorization to commit,
push, deploy, change remote metadata, or update someone's installed skill.

## Test maintenance

See [process sharding](tests/process-sharding.md) for method-group discovery,
packing and repeated-fixture behavior. Keep stateful operations serial.
Retain a test when it is the sole witness for a guarded effect, refusal,
zero-effect hold, reproduced defect or public contract. Before pruning, compare
actual semantic faults against the retained witnesses. Source pins, setup
failures, timeouts and unrun cases do not establish fault catches. Shared fixture
seeds must preserve private mutable state, bytes, modes and cleanup assertions.

## Maintaining the release effect inventory

Every file under `scripts/`, including benign helpers and the checker, has an
exact byte/mode binding in `policy/release-effect-routes.json`. Any edit requires
regeneration before repository validation can pass. Read
[the inventory contract](references/release-effect-routes.md). Relocate changed
declaration, gate and effect spans to their actual source statements; classify
all Python primitive candidates and review every changed route/exclusion
individually. Preserve each disposition's guarded effect, refusal and positive
witness; a hash refresh alone is not a review. Unknown or new candidates require
explicit decisions. Keep full traces and regeneration tooling outside the
installed projection. The bounded checker does not prove runtime dominance or
arbitrary shell/wrapper semantics.

From the source checkout, refresh the mechanical bindings with:

```bash
python3 tools/rebind_release_inventory.py
```

Use `--root /path/to/checkout` to select another checkout. The command refreshes
every bound file's hash, size and mode, declaration hashes and locations, and
the checkpoint manifest's file hashes and modes before binding the manifest
itself. It prints each changed `source_bindings`, `declaration` and `checkpoint`
binding, followed by `affected route <id>: <changed paths>` for review. A second
run prints `No bindings changed.` and writes nothing.

A stale text or column span refuses with its point key, path and location;
neither the inventory nor the checkpoint is written. Review and relocate the
span explicitly before retrying. Primitive candidate changes also refuse;
their classifications and dispositions must be reviewed explicitly. The
command preserves those decisions and does not perform a route review.

Generate a fresh external trace, run the checker and repository validator, and
obtain independent review plus the required VM gates for the exact source.
Do not expand limits or bypass coverage equality to make regeneration pass.
Build release/install artifacts from a clean export so untracked files cannot
enter the installer's on-disk projection.
