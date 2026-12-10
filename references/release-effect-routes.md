# Compact release route inventory

`policy/release-effect-routes.json` records supported entrypoints, guarded
effects, exact gate statements, refusal assertions and matched positive controls.
An entry names the effect that must remain zero; earlier inspection, lifecycle,
private preparation or containment effects can be legitimate. Generic operator
programs retain their selected arguments, environment and downstream limits.
Native holds do not become universal Beads or operator command authorization.

Shared contracts, source points and witnesses avoid repeating the same data for
entry aliases. Point arrays store a file index plus either symbol/line/raw-body
digest or line/exact source text. These are explicit references, with no inferred
call resolution. A raw declaration digest uses source bytes, with no AST dump ABI.
The optional `point_digest_encoding: "sha256-base64url-v1"` stores literal
declaration digests as 43 unpadded base64url characters. Readers restore the
complete hexadecimal SHA256. Existing shared-string references, source text
spans, and primitive digests keep their current layout. Legacy declaration rows
with full hexadecimal digests use the same checks.
Existing declaration and line/text points retain their semantics. An exact text
span can additionally select UTF-8 byte columns with `col`, `end_line` and
`end_col`; its compact point is `[file_index, line, text, col, end_line, end_col]`.
This represents assigned, nested and multiline calls without treating an entire
statement or nearby gate as that primitive.
The compact inventory has a finite 620 KiB (634,880 byte) limit. Complete script bindings and individual primitive dispositions share this
capacity; source/file/count bounds and deadlines remain finite. Full traces, graphs and intermediates stay
external; compression is not a substitute for compact authored installed data.

The file remains a single JSON document. Its canonical layout sorts object keys
at every level, uses compact records without indentation, and separates records
with one blank line so even adjacent independent edits can merge. Each top-level
map entry and array row has its own line; `primitive_coverage` additionally splits
its exclusion entries, hit rows and path entries. Nested objects within a record
also have sorted keys. Arrays retain their authored order: file/path indices,
guard chains and other ordered references are never renumbered or rearranged.
There is exactly one final newline. The checker and rebind command refuse
one-line, indented, reordered-key and otherwise noncanonical byte layouts.

An optional `shared_strings` map stores complete repeated strings under stable
decimal IDs from `0` to `11999`. An exact `{"$":12}` object selects ID `"12"`;
Boolean, missing or malformed references and extra marker fields refuse.
Entries must be unique, nonempty strings, and every entry must be used. Full
paths, hashes, test IDs and wording expand before existing validation. Expansion
allows at most 32 nested levels and 2 MiB of canonical decoded JSON bytes.
Each shared entry retains its own line. Rebinding prunes only obsolete entries
after a validated mechanical update, keeping surviving IDs and references
unchanged; malformed input refuses before either binding file is written.

Independent source bindings can merge without a textual conflict. Changes to a
shared record still overlap: in particular, two checkpoint dependency edits both
change the checkpoint's full-file SHA256 binding. Those require reconciliation
and rebinding after the merge. The checkpoint manifest keeps its indented,
sorted object keys; an unchanged manifest remains byte-identical.

Source bindings declare `source_binding_columns: ["sha256", "mode", "size"]`
and retain one complete identity row per path. The checker expands these rows
to the same named identity fields before comparing actual source. Column order,
row width, digest, integer mode and nonnegative integer size are validated;
Boolean modes or sizes refuse. Legacy named-field inventories remain supported.
This lossless layout removes repeated field names without dropping bindings or
changing the finite byte cap, route decisions or source identity checks.

An optional `witness_columns` declaration uses the fixed order
`["assertion", "body", "kind", "positive", "support", "test_id"]`.
Witnesses with exactly those fields store one positional row. The first four
fields and the test ID are strings. The support field is a list of point keys.
Named witnesses with optional fields or additional limits keep their named
form and full contents. The checker expands positional rows before resolving
the original test declaration, support points and witness assertions.

Point and witness keys are internal references, independent of route IDs and
fully qualified test IDs. Short keys retain the same explicit source points and
witness bodies; they do not infer call edges or replace any source identity.
The `route-columns-v1` contract encoding uses the same positional fields as
route rows. The checker expands each template before applying route overrides.

An inventory can declare `manual_decision_columns` to store each manual
decision as a positional row. The checker expands the row before reviewing the
decision and accepts older inventories that store decisions with named fields.
Decision identifiers and route references use the same validation in both
layouts.

The inventory is authored decision data. Every route has an explicit manual
conclusion and limits. Neither its presence nor a matching source hash approves
that conclusion. Constructors, virtual calls, callbacks, context entry, dynamic
imports and other constructed calls are reviewed against their actual supported
selection. The tracer never marks unknown code safe. It uses conservative
file-local alias unions within declared primitive families; they can produce
false positives and are not whole-program receiver or control-flow resolution.

Every current `scripts/` file must appear in `source_bindings`, including benign
files and the checker itself. Added, removed, changed or unbound scripts refuse.
The bounded Python classifier covers process creation (`subprocess`, `os` exec/
spawn), socket/HTTP constructors and requests, Playwright entry/method candidates,
AppServer constructors/RPC candidates, Beads helpers (including bare and qualified
`run_bd_structured`), and `shutil` copy/move calls. The reviewed module-local
`_bd` adapters in qualified closure and activation preview, and `bd_json` helpers
in continuation and resume summaries, seed the same file-local alias unions.
Unrelated functions with these local names do not inherit that classification.
All copies are candidates; destination safety remains a manual decision. Imported
aliases, simple assigned aliases, literal `importlib` and `getattr` expressions
are resolved within these families. Alias unions preserve possible effects across
reassignments. Declared method candidates survive constructed receivers such as
`page.locator(...).first.click()` and `super().request(...)`. Attribute/call/
subscript wrappers and literal list/tuple/dict value unions conservatively retain
possible declared namespaces; they do not establish a wrapper's actual return
type or choose a runtime key/index. Assigned methods and literal `getattr` use the
same rule. Unknown receivers retain only the explicitly declared method families;
unknown targets outside those families remain external review scope. A missing classifier hit cannot be excused by an exclusion. Resolution retains
the existing eight alias passes and twelve expression levels. A chain
that exceeds the alias budget refuses. Unknown imports/getattr targets and other
unresolved dynamic call candidates require individual named exclusions. This
finite classifier does not detect arbitrary reflection, generated code, arbitrary
wrapper calls or shell command semantics. For every `.sh` file under `scripts/`
and `scripts/cwo-codex`, lexical `bd`, `systemctl` and `curl` tokens create
Beads, process and network candidates respectively. Each matching whole line
requires a disposition for each family present, including help, comments, quoted
strings and here-documents. These are candidates for manual review, not inferred
command execution. Token boundaries exclude adjacent letters, digits, underscores
and hyphens; expansions and generated command names remain outside this bounded
scan. Shell files still require complete byte/mode bindings.

`primitive_coverage` supports the expanded `bounded-primitives-v1` schema and
the compact `bounded-primitives-v2` schema. Expanded `hits` rows are
`[path, line, col, end_line, end_col, family, sha256, disposition]`.
Compact coverage adds an explicit `paths` table of unique current script paths;
each hit replaces only its path with a zero-based integer table index:
`[path_index, line, col, end_line, end_col, family, sha256, disposition]`.
For example, `"paths":["scripts/example.py"]` makes index `0` select that path.
Boolean, negative, noninteger and out-of-range indices refuse, as do malformed,
duplicate, missing-source or unused table entries. The table retains the existing
source-file count bound; an empty hit set uses an empty table. Expanded v1 data
has no `paths` table and remains supported, including EXAMPLE fixtures.

Both forms bind exact UTF-8 call bytes or whole shell line bytes without the
newline to a full SHA256. The optional `hit_digest_encoding: "sha256-base64url-v1"`
stores literal hit digests in 43 unpadded base64url characters. Readers restore
the complete hexadecimal digest and leave shared-string references in place
when writing. Columns remain UTF-8 byte
offsets and the span end remains excluded. Trace evidence expands compact rows
before applying the same exact hit, route and exclusion checks. Rebinding keeps
the selected representation and canonical record layout, preserves all primitive decisions and
is a byte-for-byte no-op when bindings are current. The 620 KiB inventory cap,
all source/file/count bounds, alias budgets and deadlines are unchanged; source
bindings, gates, manual decisions and named witnesses retain their full semantics.
The observed and authored hit sets must match exactly,
without duplicate, missing, stale or extra rows. A disposition is either
`["route", route_id, point_key]`, selecting an exact effect point of that route,
or `["exclude", exclusion_id]`. Expanded EXAMPLE routes may supply the effect
point dict directly. Mapped points must equal the complete classified call or shell line span.
Each exclusion is used once and supplies a nonempty `reason` and `conclusion`,
optionally naming an existing route. Thus its name and decision bind one specific
source span, never a file-wide exemption. Orphan/duplicate/unknown exclusions
refuse. Dynamic-family candidates can only be excluded individually; a route name
does not resolve their unknown target. These manual dispositions remain review
trust, not evidence that an effect is unreachable or authorized.

Either primitive schema can declare
`exclusion_columns: ["reason", "conclusion", "route"]`. Each individually named
exclusion then stores a three-item row, with `null` meaning no optional route.
Its reason and conclusion are literal strings or integer indices into an
optional `exclusion_texts` array. A list of one to twelve string/index fragments
concatenates their exact text, without nesting or inserted separators. For
example, `"exclusion_texts":["inspection only.","No execution authority."]`
and `"EXAMPLE":[["Exact lookup is ",0],1,null]`
retain both complete texts for that one exclusion. Shared text does not share an
exclusion's identity or disposition: every span still selects its own unique
exclusion ID. The checker expands these rows before applying the same exact
coverage, route-link, nonempty-reason and conclusion checks. Column order, row
width, nonstring/empty/duplicate/unused text entries, Boolean or invalid indices,
and unknown routes refuse. Text tables require declared columns; legacy named
exclusion objects remain supported. Rebinding preserves the authored column
rows, table order and text references, and an unchanged inventory is byte-identical.
Each decoded exclusion text is bounded at 580 KiB (593,920 bytes) before
concatenation. All decoded exclusion reasons and conclusions together share
the existing 2 MiB file byte bound.

Gate points are checked against the complete bounded Python AST. They must
anchor a conditional header/predicate, a Raise statement, or an exact reviewed
guard/validator call. Direct assigned validator results are supported; ordinary
assignments, declarations, message fragments, context/lock entry and constructor
keywords are not guards. The finite dotted-callee list is in the checker; a
`require_*` suffix or caller-authored policy cannot add a guard family. Literal
constant conditions refuse. Existing line/prefix points bind the complete AST
payload, while exact column points can select a full conditional predicate.

Canonical guard/effect intervals use UTF-8 byte offsets with an excluded end.
Conditional suites are outside their header interval. Explicit effect columns
stay exact; line/prefix effect points resolve to their enclosing call span where
present. Any nonempty intersection with an authored effect point (even another
key/route), classified primitive, or the named durable `capability.claim` call
refuses. Claims and reservation/context/read ordering remain distinct manual
facts; an earlier durable effect cannot serve as its own admission gate.

Shell guards use exact refusal and dry-run predicates anchored to whole source
lines. Ordinary/ANSI quoted strings,
here-documents and continued commands cannot present their contents as guards;
unsupported here-document forms refuse. This is bounded lexical context, not a
general Bash parser, expansion evaluator or control-flow proof. Unknown selected
forms refuse; external review still checks the complete shell programme.

Every operative gate must structurally precede an effect of its route, and every
guarded effect must have such a gate. Python checks stay within one function and
suite: a sibling branch, nested function, optional nested check, later statement
or caught refusal cannot establish order. Enclosing conditionals select their
own suites; a preceding conditional must contain a terminating refusal, with
caught or deferred refusals excluded. A try suite can
establish order beyond the try only when every handler terminates and there is
no finally suite. Shell checks bind the same function and lexical branch, with
the finite dry-run returns, checker failure and projection refusal forms above.
This is bounded structural analysis, not a general Python or Bash interpreter.

Cross-function bindings use explicit `gate_chains`, each naming a gate, effect
and ordered `calls`. Every edge names an exact call point, a digest-bound target
declaration and direction (`into` the callee or `return` from a validator).
The call must match a local function, explicit import, same-class `self` method
or a directly constructed or uniquely assigned local receiver (an earlier
`None` initialization is allowed). Unlinked
same-named targets refuse. Each step must preserve local order; a returning
validator must raise on refusal and cannot return successfully before its check.
Async, generator and decorated targets refuse.
No chain, exemption or manual fallback is invented by the checker or rebinder.
Named targets are reviewed lexical links, not proof of runtime import/module
identity, virtual dispatch, callbacks or arbitrary downstream code.

`review_gates` retains exact source/form/overlap checks for contextual observations
with explicit `gate_limits`; those observations receive no dominance credit.
Sibling entry checks, optional profile/hash checks, lifecycle registration and
retrospective identity checks are distinguished from operative gates. Raw helper
and dormant browser candidates retain individual manual dispositions rather than
borrowing a caller's gate. Conditional command validation, the fixed measurement
path loop and constructed transports still need their named witnesses and manual
review. Ruff annotation checks bind the actual version refusal. Installer
uninstall and validator routes bind their own dry-run returns; manifest writing
is intentional persistence requested through the staged projection checker,
with the direct writer covered by its manual programme contract. Its enabling
option supplies no refusal credit, and postactivation validation cannot undo an
install.

The fixed private PID diagnostic binds masked-capability preservation, post-exec
parent-death rearming and death during handoff to named inspection witnesses.
The original parent pidfd is observation only; quarantine, verified cleanup and
the original three-second exit and twenty-second outer bounds remain. These
controls grant no hosted success, selected-profile qualification or host-policy
change. A test-only prerequisite may report only the exactly measured primitive
cursor WRITE denial as unperformed after verified original cleanup; source,
credential, parent, type and cleanup faults still fail. Supported positives remain
required; the selected-package counterpart cannot inherit this disposition.
The finite-poll fixture separately binds original refusal publication
within its existing shared five-second bound, including the unchanged third-poll
no-effect and full-charge checks.

These checks establish source form, interval consistency and the stated bounded
ordering relationships. They cannot prove predicate correctness, runtime value
or callback identity, all runtime paths, or refusal causality. Functioning
refusal/positive witnesses and independent semantic review remain required.

Release review combines the effect-path trace, milestone assessment, actual
platform gates and semantic fault witnesses. The trace checker alone does not
establish release readiness. A changed guard requires an actual refusal witness,
a matched positive control and restored source; hashes or printed fault names
are not fault catches. Full traces, fault logs and release decisions stay outside
the product. Gate records do not enable held effects.

From the source checkout, generate evidence outside the product:

```sh
python -B scripts/check_release_effect_routes.py --generate-trace --evidence-dir /workspace/evidence/release-routes
python -B scripts/check_release_effect_routes.py --evidence-dir /workspace/evidence/release-routes --review selected-review.json --review-sha256 SELECTED_SHA256
```

The first command is an explicit evidence step. It reads bounded regular source
files without importing inventoried modules, binds exact bytes and modes, and
retains lexical calls/imports, shell lines and classified per-hit dispositions. The full trace and index must stay
outside the product checkout.
The second command regenerates that trace and compares exact source, inventory,
declaration, gate, witness, trace and selected-review identities. Both commands
refuse stale source; no normal product runtime loads the full trace.

The selected review uses `release-route-review-v1`, role `independent-reviewer`,
an explicit reviewer, `ACCEPT`, and exact source, inventory and trace hashes.
Its decisions must cover every inventory route exactly, with matching decision
hashes and a semantic conclusion. Each named witness has a matching body hash,
source hash, the witness kind's semantic selection and selected
receipt/log paths and hashes. Paths are relative to the evidence directory.
The existing recorder's complete zero-exit receipt must match its actual raw log.
Named success records accept verbose unittest output with the description read
from that exact test declaration, including its normal second-line form.
The independent reviewer checks that the named test passed, that the selected
assertion was reached, that the positive worked, and that the receipt really
belongs to this source. The checker does not infer those semantics from a green
exit or a method name. JSON selection is external review trust, not authentication
of people, independent origin or protection from an unrestricted same-user writer.
`zero-effect-refusal`, `matched-positive`, `operator-contract` and
`inspection-only` witnesses retain different credit. A manual programme entry
does not inherit another entry's zero-effect assertion. In particular raw Beads
argv, direct socket helpers, operator launchers and dormant share helpers have
explicit selection or exclusion limits; no universal native hold is invented.

All custody files are re-read after source/review comparison. Files, bytes and
directory entries can still change and revert between observations; this is a
bounded retrospective check, not an atomic snapshot or operating-system sandbox.
The trace is lexical evidence for the manual audit, not full-program resolution
or proof that arbitrary external programs have no additional effects.

`tests.test_release_effect_routes` supplies functioning EXAMPLE-only acceptance,
executed fake-effect refusal/positive pairs and stale/unrelated/missing/mismapped
input cases. Coherently rebound primitive fixtures exercise direct, aliased,
importlib/getattr calls and exact mapped/excluded positives without stale-file
checks masking classifier failures. Capacity tests load valid data above the old
cap and at 620 KiB, then refuse cap+1. No actual author approval is supplied. Without an explicitly
selected independent acceptance the real CLI refuses release trace completion.
Selected bounded completion still leaves milestone, platform and safety-slice
work as separate obligations.

The actual installer copies `check_installed_skill.py --list-files` from
`policy/install-projection.yaml`; its source-tree enumeration excludes Python
caches. Only the compact inventory and small source helpers belong in that
projection. Full trace data, raw evidence, indexes and intermediate artifacts
must never be created inside it. Projection evidence uses harmless disposable
copies and installer dry-run, with no activation.
