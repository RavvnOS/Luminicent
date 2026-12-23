# JavaScript/TypeScript security regression benchmark

Benchmark version: **1.9.0**

This small, labeled corpus exercises the existing `analyzeProduction` static
analyzer. It is a regression baseline, not a representative sample of
real-world applications and not a claim about real-world precision or recall.
Cases are defined in [`cases.json`](./cases.json); each includes its expected
outcome, relevant check, fixture source, expected finding locations/evidence,
and rationale. Every expected finding explicitly declares whether its sink
identity is verified.

The labels have not received independent review. Static `eval()` and timer
calls with literal strings and no attacker-controlled input are safe
vulnerability expectations; the analyzer suppresses those literal-only cases
while retaining findings for dynamic expressions. The argument-array command
case and synthetic credential/CORS indicators are partial because target
argument semantics, credential validity, and endpoint context are unresolved.
See the P1.0.2 [corpus audit](../corpus/legacy-audit.json).

Version 1.4.0 added a verified Promise rejection-callback command-flow case and
selected EJS template-source cases. Version 1.5.0 adds partial Next.js App Router
request-source and static-destination cases plus selected NestJS and Koa
route-source coverage. Version 1.6.0 adds a partial Node.js MD5 detection case
with a SHA-256 safe negative. Version 1.7.0 adds partial browser-location-to-`insertAdjacentHTML` XSS coverage,
index-sensitive Promise.all command-flow coverage, and partial flows that mutate
`Object.prototype` from request data, alongside ordinary-object and trusted
static-property safe negatives. Version 1.8.0 adds a verified shell-command
case for tainted data returned along one branch of a local helper. Version 1.9.0
adds partial global `Object.prototype` mutation coverage for request-controlled
`Object.defineProperty` arguments, with ordinary-object and static-value safe
negatives. These are synthetic first-party regression cases, not independently
reviewed ground truth; the EJS, SSRF, weak-hash, and prototype-pollution checks
remain bounded and partial.

## Run

From the `backend` directory:

```powershell
node scripts/run-js-ts-benchmark.js
```

The runner prints a concise category and metric summary. Its machine-readable
JSON report is written by default to the operating system temporary directory
as `luminicent-js-ts-benchmark-1.9.0.json`. To choose another report location:

```powershell
node scripts/run-js-ts-benchmark.js --json-out "$env:TEMP\luminicent-js-ts-benchmark.json"
```

Use `--fail-on-mismatch` to return a nonzero exit code when a supported
vulnerable/safe expectation differs from observed results, or when an expected
partial outcome is not reported as partial. Expected-unsupported cases are
always excluded from accuracy scoring.

## Exit-code contract

- `0` means the benchmark completed, the validated report was written successfully,
  and no mismatch failure was requested. Mismatches are still reported by the
  summary and are non-fatal unless `--fail-on-mismatch` is enabled.
- `1` means benchmark execution or report-validation failed, report output failed,
  or `--fail-on-mismatch` was enabled and mismatches remain after a successful
  report write.
- `2` means invalid CLI arguments or option usage, including unknown options,
  missing `--json-out` values, and invalid option combinations.
- `--help` and `-h` exit `0` and do not start the benchmark or write a report.
- With `--fail-on-mismatch`, mismatch exit `1` is decided only after the report
  has been replaced successfully. An exit `1` for mismatches means the benchmark
  report was written; it does not mean the report is missing.
- `--verify-reproducibility` is an opt-in two-run check. It executes the benchmark
  twice with independent temporary project directories, validates both reports,
  serializes each complete report using the existing deterministic JSON format,
  and compares every byte. The requested destination is written only when both
  reports validate and are byte-identical.
- Reproducibility byte mismatch or any first/second-run execution or validation
  failure exits `1` and does not replace an existing destination.
- `--verify-reproducibility` works with `--json-out` and `--fail-on-mismatch`.
  It remains opt-in: normal benchmark invocation executes once.
- Matching reports demonstrate repeatability under the tested environment only;
  this flag does not guarantee cross-machine, cross-operating-system,
  cross-runtime, or cross-scanner-version determinism.

Benchmark reports are replaced only after report execution and validation
complete. The CLI writes the complete JSON to a uniquely named sibling temporary
file in the destination's parent directory, closes and flushes it, and then
atomically renames/replaces it at the destination using filesystem support
available in Node.js and the host platform. Missing parent directories are
created as before. Existing destinations are overwritten only after successful
replacement. A destination that is itself a directory or a detectable symbolic
link or Windows junction/reparse point is rejected.

If benchmark execution or report validation fails before replacement, an existing
report remains byte-for-byte untouched and the CLI reports that this run did not
produce or replace it. Temporary-file creation, write, close, or replacement
failures also attempt to preserve the existing destination and clean up the
sibling temporary file. Atomic replacement is subject to normal platform and
filesystem limitations; the implementation does not claim protection against every
parent-directory symlink or concurrent filesystem race.

The runner creates isolated temporary project directories, invokes the
existing production analyzer with `staticOnly: true` and OSV disabled, and
removes each fixture directory after analysis. The injected fetch function
throws if called; the benchmark does not require network access, install
fixture dependencies, execute fixture code, or write result files into the
repository unless an explicit in-repository `--json-out` path is selected.
The benchmark output intentionally omits scan timestamps and timing fields to
keep report data deterministic.

## Benchmark report contract

Generated reports identify their own contract with top-level
`schemaVersion: "2.0.0"`. Version 2.0.0 is a major report-schema change because
non-null trace summaries now require a nested evidence payload, and endpoint
presence requires meaningful expression and file values. This identifier is
separate from `benchmark.version` (the benchmark/case-manifest version,
currently `1.9.0`), the corpus manifest's `schemaVersion` (currently `1.0.0`),
and the production analyzer's report schema (currently `2.0.0`). The report
and analyzer schema identifiers are independent contracts even though their
current numeric versions coincide. Benchmark case or corpus updates do not by
themselves change the benchmark report schema version.

The report contains `schemaVersion`, `benchmark`, `caseCount`,
`categoryOutcomeCounts`, `metrics`, `mismatchCount`, `mismatchIds`, and
`cases`. `cases` contains each evaluated case and its analysis/expectation
status, exclusion information, expected and observed findings, and finding
outcomes. `metrics` contains case-level and finding-level micro metrics,
per-case metrics, the category/language/file/repository breakdowns, excluded
case diagnostics, evidence and detection summaries, and analysis status
counts. Mismatch IDs are the sorted case IDs whose expectation status is not
one of the established successful, identity-unverified, partial-as-expected,
or unsupported-excluded statuses. `mismatchCount` must equal the list length
and the per-case statuses. The validator derives each status from the case
outcome, analyzer status, expected and actual findings, identity diagnostics,
and execution error; it does not use the serialized status or mismatch fields
as sources of truth. The mismatch IDs are then derived from those validated
statuses and must match exactly, with no duplicates and deterministic sorting.

For finding-level matches, validation repeats the evaluator's deterministic
maximum-cardinality, one-to-one assignment against the actual finding array.
Every matched expected finding must match an actual finding by its existing
rule, file/location, and exact sink identity semantics. The corresponding
`evidenceFindings` record must reference that expected finding and the matched
actual finding's array index. Evidence status is independently recomputed from
the serialized finding evidence and the expected finding's existing evidence
requirements; incomplete-evidence records and evidence-completeness metrics
are reconciled against those results rather than trusted from the report.
Each non-null trace summary contains a nested `evidence` payload with the
serialized source and sink endpoint expression/file records and trace-step
module endpoints. Alternate traces carry the same payload. A source or sink
is present only when both its expression and file are non-empty and are not
the analyzer's `<literal>` or `<redacted>` placeholder. Validation derives
source/sink presence, expressions, and cross-file evidence from that payload,
then checks the summary fields against it; summary booleans and counts never
establish trace completeness by themselves. An incomplete endpoint can remain
in a structurally valid report, but it cannot satisfy an evidence requirement
that needs that endpoint. Cross-file steps require meaningful, non-placeholder
`fromModule` and `toModule` strings that identify different modules; empty,
whitespace-only, missing, null, malformed, and placeholder module values do not
demonstrate cross-file propagation. Matched, missing, unverified, unexpected, incomplete
evidence, and evidence-pair records are validated as unordered collections;
explicit finding indexes and pair references still have to identify the same
semantic match after any valid reordering. `matchedExpectedFindings`,
`missingExpectedFindings`, and `unexpectedFindings` must reconcile with the
assignment; one actual finding cannot satisfy multiple expected findings.
Expected finding identity status is explicitly `verified` or `unverified`.
Verified identities require the existing rule/file/line and stable span or
sink-identity fields; unverified expectations retain their identity reason and
remain excluded from clean accuracy.

### Validator security boundary

The validator checks report structure and internal semantic consistency. It
recomputes evidence completeness from the serialized evidence payload and
checks the duplicated summaries and metrics against that payload. It does not
cryptographically authenticate evidence provenance: a fully fabricated but
internally consistent unsigned JSON payload may pass structural validation.
Authenticity would require a separately designed signing or integrity
mechanism, which is outside this milestone. A valid report therefore does not
prove that a trace genuinely originated from the analyzer.

Expectation status follows the evaluator's existing precedence:

1. A recorded execution error yields `execution_failed`.
2. An `unsupported` expected outcome yields `excluded_unsupported`.
3. A `partial` expected outcome yields `outcome_not_reproduced` unless the
   analyzer status is `partial`; then missing/unexpected findings yield
   `partial_incomplete`, unresolved identities yield
   `partial_identity_unverified`, and otherwise the status is
   `partial_as_expected`.
4. For other outcomes, a non-completed analysis yields
   `analysis_incomplete`; missing/unexpected findings yield `mismatch`;
   unresolved actual finding identities yield `identity_unverified`;
   unverified expected identities yield
   `as_expected_with_identity_unverified` when verified expectations also
   exist, or `identity_unverified` otherwise; all remaining cases yield
   `as_expected`.

The runner enforces the report contract before returning a report. Validation
checks required structure and types, nonnegative integer counts, precision,
recall, F1 and their denominators, eligible case outcomes, exclusions,
unresolved expected identities, and reconciliation of each breakdown against
the case outcomes and global eligible totals. Each group uses its own summed
TP/FP/FN counts (micro aggregation). An outcome is attributed at most once
per dimension; unassigned outcomes and metadata reasons remain in the
dimension's `unattributed` diagnostics. Excluded cases remain visible in case
and exclusion diagnostics but do not contribute to clean accuracy totals.

Precision is `null` when TP+FP is zero; recall is `null` when TP+FN is zero.
F1 is `null` only when 2TP+FP+FN is zero. Otherwise the ratios must agree with
the counts without rounding. Empty groups therefore retain `null` ratios.
Invalid constructed reports cause `runBenchmark` to throw an error with code
`BENCHMARK_REPORT_INVALID` and deterministic `validationErrors` entries of
`{ code, path }`; paths are report-relative and errors do not include machine
paths or run-specific values. Unexpected property-access exceptions are
converted to the stable `{ code: "validation_exception", path: "$" }` error.
The CLI reports this as a benchmark failure.

These are enforced structural and semantic invariants, not a claim of scanner
accuracy. This contract does not establish byte-for-byte reproducibility or
change the CLI's existing output overwrite, atomicity, or exit-code behavior.

## Labels and metrics

- `vulnerable` cases specify one or more expected sinks. Each sink is matched
  independently by rule, file, line, and exact AST source span or sink
  identity. There is no line-only fallback. Matching uses a deterministic
  maximum-cardinality one-to-one assignment, so each expected sink and actual
  finding can participate in at most one match, including when accepted rule
  IDs overlap. Duplicate verified expected identities invalidate the case
  rather than inflate the expected-finding count.
- Exact resolved scanner duplicates with the same normalized file, check, rule,
  and sink span are reconciled into one finding while retaining producer
  origins and alternate evidence. Different rule or span identities remain
  separate, including distinct sinks on the same line. Findings without a
  stable sink identity are retained as unresolved and excluded from clean
  accuracy; they are not deduplicated using category, line, or evidence text.
- Source-to-sink trace requirements are evidence assertions, not additional
  finding identity. A sink identity may count as detected while missing or
  mismatched trace evidence is reported separately as evidence-incomplete.
- Expectations for which the analyzer does not provide a stable span
  (currently text/configuration findings) are labeled `identityStatus:
  "unverified"` with a reason. They are reported separately and excluded from
  verified finding-level precision/recall. Findings without stable identity
  remain visible but cannot satisfy a verified expectation.
- `safe` cases have no expected findings; findings for their relevant check are
  false positives.
- `partial` cases are excluded from supported precision/recall and are counted
  separately in analysis completeness metrics. Their per-case TP/FP/FN counts
  remain visible so missing expected sinks cannot be hidden by partial status.
- `unsupported` cases are excluded from accuracy metrics and never treated as
  clean negatives. Their actual analyzer check status is still recorded.

Case-level and finding-level TP/FP/FN are reported separately. A vulnerable
case is a case-level true positive when at least one expected sink is matched;
it is a false negative only when no expected sink matches. A safe case with any
finding is a false positive at case level. At finding level, every matched
expected sink is one TP, every missing expected sink is one FN, and every
unexpected finding is one FP. Extra findings in vulnerable cases are finding
false positives but do not negate the case-level TP. Same-identity producer
representations are reconciled before these counts.

Per-case finding precision, recall, and F1 are included in
`metrics.findingLevel.perCase` alongside each case's TP/FP/FN and
`includedInAccuracy` flag. Excluded cases retain their counts and
`exclusionReasons` for review but have `null` per-case scores. Any case with an
unresolved expected-finding identity is excluded from clean per-case and
aggregate accuracy, even when other expected findings in that case have
verified identities; verified outcomes remain available as diagnostics. The
aggregate `findingLevel` scores are micro
metrics: TP, FP, and FN are summed across eligible cases before calculating the
ratios. No macro average is reported. `caseLevel` scores are likewise calculated
from the aggregate case-level confusion counts.

Evidence completeness is the number of detected expected sinks satisfying their
evidence assertions divided by all detected expected sinks in scored
(non-partial, non-unsupported, completed) cases. Missing sinks affect detection
recall, not evidence completeness; an existing finding with an incomplete trace
or provenance is a detection TP and an evidence-incomplete finding. Explicit
provenance assertions check status and any specified resolution, API/callee, or
confidence value; a missing field fails that assertion.
Analysis completion and partial rates use all non-unsupported cases as their
denominator; failed and skipped cases remain visible in status counts and are
excluded from accuracy rather than treated as clean. Unsupported case count is
reported separately. Precision is TP/(TP+FP) and recall is TP/(TP+FN); a zero
denominator makes that metric `null`. F1 uses the equivalent count form
2TP/(2TP+FP+FN), so it is 0 when errors exist but there are no true positives,
and `null` only when there are no eligible TP, FP, or FN at all. Thus an empty
safe case does not receive artificial 100% precision, recall, or F1. Numeric
ratios are not rounded before they are returned. JSON reports include the
numeric denominators, per-case metrics, verified/unverified expectation counts,
matched/missing detection counts, evidence-complete/incomplete detection
counts, and analysis status counts. Finding-level accuracy excludes partial,
unsupported, failed, skipped, and identity-unverified findings/expectations;
separate reporting retains their counts.

### Finding breakdowns

`metrics.breakdowns` provides category, language, file, and repository
breakdowns. Each dimension has `aggregation: "micro"`, a deterministically
sorted `groups` array, an `unattributed` accumulator, and an
`excludedCaseCount`. Each group reports its stable `id`, eligible `caseCount`,
summed TP/FP/FN, precision, recall, F1, and their denominators. Group ratios
are calculated from each group's summed counts, not from averages of case
ratios. Zero denominators produce `null`; groups seeded by eligible cases but
with no findings therefore do not appear perfect.

Each eligible finding outcome is attributed once; labels and metadata
references never fan an outcome out to multiple groups. Category IDs use the
one-to-one legacy-to-canonical mappings in the benchmark corpus manifest.
Missing, invalid, ambiguous, or unmapped categories are recorded under
`unattributed` rather than guessed. Language uses explicit case language
metadata only when it exactly matches one of the canonical identifiers
`javascript`, `typescript`, `python`, or `yaml` (after trimming whitespace).
No language aliases are currently accepted. Each finding is attributed
independently using its resolved file extension: `.js`, `.cjs`, `.mjs`, and
`.jsx` map to `javascript`; `.ts`, `.cts`, `.mts`, and `.tsx` map to
`typescript`; `.py` and `.pyi` map to `python`; `.yaml` and `.yml` map to
`yaml`. A valid explicit case language must agree with each finding's known
extension. Conflicting metadata is unattributed with
`language_metadata_extension_conflict`; unsupported values such as `rust`,
invalid or ambiguous values, and unknown extensions are also unattributed
with their corresponding reason (`unsupported_language_metadata`,
`invalid_language_metadata`, or `ambiguous_language_metadata`). A finding
with a usable path but no extension is reported as
`file_extension_missing`; an unrecognized extension is
`unsupported_file_extension`; and the known non-programming `.json` extension
is `non_programming_file_extension`. A finding with no usable file path keeps
the separate `missing_finding_file` reason. All four cases remain
unattributed; none is assigned a language from directory names, case IDs, or
other unrelated metadata. Missing language metadata (including an empty list)
falls back to the supported extension map. Empty or whitespace-only strings
are invalid, not a fallback. JSON and other configuration formats are not
classified as programming languages. Mixed-language cases can therefore
attribute each finding to its own known extension; one conflicting finding
does not relabel the other findings in that case.

File IDs use the finding's direct file path, or a single unique path among its
locations; path separators are normalized and one leading `./` is removed.
Missing or conflicting finding paths remain unattributed. Repository IDs
require an explicit `repositoryId`; fixture directory names and case IDs are
not treated as repositories.

For each dimension, `unattributed` contains the TP/FP/FN counts, defined or
undefined scores, `reasonCounts` for outcome attribution failures, and
metadata diagnostics (`metadataUnavailableCaseCount` and
`metadataReasonCounts`). The dimension-level `attributionComplete` is true
only when every eligible case's dimension metadata and every eligible finding
outcome are attributable. Excluded cases never seed clean groups or contribute
clean TP/FP/FN. Their existing TP/FP/FN diagnostics and exclusion reasons
remain in `metrics.breakdowns.excludedCaseDiagnostics`; every dimension also
reports the number excluded.

The current legacy benchmark has no `repositoryId` values, so its
repository-level findings are explicitly unattributed until stable repository
metadata is added in a separately authorized corpus change. Some configuration
fixture extensions also do not identify a programming language, and any
finding without an unambiguous file remains unattributed. These limits are
visible in the report rather than repaired by inference.

The corpus includes deliberate false-positive traps and a same-line,
two-sink case. A mismatch is baseline evidence to review, not a reason to alter
analyzer behavior or weaken the case expectation.

## Test the benchmark implementation

From the `backend` directory:

```powershell
node --test benchmarks/js-ts/runner.test.js
```
