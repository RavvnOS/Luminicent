# Luminicent benchmark corpus

`manifest.json` defines the P1.0.2 corpus schema and the external fixture seed.
Fixture paths are relative to `backend/benchmarks`; all source, configuration,
and dependency fixtures live under `corpus/fixtures/`. The `fixtures` path
component keeps source/config examples out of static rule selection. Dependency
manifest templates use a trailing `.fixture` suffix (for example,
`package-lock.json.fixture`) so ordinary dependency discovery cannot mistake
them for project manifests. A future benchmark runner must materialize them
under their native filenames in an isolated temporary project.

The original 27 JavaScript/TypeScript baseline cases remain in
[`../js-ts/cases.json`](../js-ts/cases.json) with their IDs and inline fixture
maps intact. Benchmark 1.4.0 adds three labeled JavaScript cases for Promise
rejection callbacks and EJS template injection; benchmark 1.5.0 adds partial
Next.js App Router query, JSON-property, and static-negative SSRF cases plus
selected NestJS controller and Koa router cases; benchmark 1.6.0 adds a
partial weak-cryptography case for imported Node.js MD5 use. The baseline audit
remains scoped to the original 27 IDs. `manifest.json` links the existing cases by ID and adds Python
pattern examples and npm/PyPI dependency cases without copying the legacy
fixtures. `legacyCategoryMappings` is the authoritative one-to-one mapping
from each legacy category to its canonical category. In coverage entries,
`legacyCaseIds` are primary membership; `legacyEdgeCaseIds` and
`relatedLegacyCases` are supplementary and do not add membership. In
particular, `command-argument-array-tainted` remains a partial
`argument_injection` case related to command-injection edge coverage, not a
confirmed command-injection case. `legacyReconciliation` records the expected
case and outcome totals and the corpus tests recalculate them from the cases.
`legacy-audit.json` records the case-label corrections and the four finding
identities that remain text/configuration-only and unverified.

The 12 `regressionCaseIds` are **regression-protection/baseline-guard cases**.
Their inclusion does not claim that a historical defect or regression was
previously observed; no such provenance is recorded. Their IDs and category
relationships are locked by corpus validation.

## Ground truth and limits

All case labels are pending independent review. The language/code examples are
synthetic first-party fixtures and do not claim independent provenance. The two
dependency records cite public OSV advisories and include bounded snapshots for
reproducible future evaluation; this does not verify live OSV integration.

JavaScript/TypeScript remain the primary AST and selected-taint benchmark.
The benchmark runner does not score Python AST behavior. The production
analyzer has separate, selected Python AST unit and integration regressions;
the Python weak-hash fixture remains a separately documented corpus reference.
These checks do not imply a comprehensive Python AST/data-flow benchmark or
coverage claim. Configuration
labels describe explicit patterns, not universal exploitability. Partial and
unsupported outcomes must not be counted as safe or as clean detections.

The corpus is data and validation only. It does not add scanner rules, run
fixture code, install fixture dependencies, query OSV, or produce benchmark
metrics. P1.0.3 should implement deterministic evaluation using the checked-in
advisory snapshots and must preserve the separation between ground truth and
scanner output.

## Case schema

Each normalized case records a stable `id`, `language` and
`languageVersion`, `analysisMode`, `category`, applicable `cwe` identifiers,
`expectedOutcome`, contained `fixtureFiles`, `expectedRuleFamily`, exact
`expectedFindingCount`, and `expectedFindings`. A finding records `ruleIds`,
an identity, optional source/propagation/sink evidence, and CWE labels.
`identity.status: "verified"` requires a stable, file-anchored identity;
`identity.status: "unverified"` requires a reason and is excluded from
finding-level accuracy. Dependency findings use a verified package/version/
advisory identity rather than a code sink.

Each case also records its rationale, pending ground-truth reviewer, evidence
provenance, relevant framework, edge-case classification, and regression
protection classification. `vulnerable` means the fixture meets the stated
vulnerability conditions; `safe` is a negative example; `partial` records
unresolved context or inventory; `unsupported` is outside the detector's
verified scope. Partial and unsupported cases must never be scored as clean
negatives.
