# Luminicent Phase 5.4.3.1 — Cross-File Taint Integrity Audit

**Audit status:** Complete
**Scope:** Phase 5.4.3 implementation and production integration only
**Report schema:** v2.0.0 preserved
**Risk calibration:** K = 30 preserved
**Execution:** Scanned project code was not executed

## Production call path

The production entry point is `analyzeProduction()` in `backend/utils/productionAnalyzer.js`.

1. At line 1046, each analysis creates one `ProjectBudgetManager`.
2. The bounded production source scan collects eligible JavaScript/TypeScript contents and calls `analyzeAstSource()` with `skipTaintAnalysis: true` (line 1640). Per-file recognizers still run; the project-wide taint pass uses the shared manager.
3. After the scan, production constructs `ProjectTaintCoordinator` with the collected module map and that exact manager (lines 2150–2154).
4. The coordinator indexes modules and symbols, builds function registries with the same manager (line 136), wires local imports/exports, and invokes the existing `analyzeAstTaint()` with the same manager for each module (line 275).
5. Production merges cross-module findings into the report, enriches same-location heuristic findings with authoritative taint metadata, and marks relevant checks partial when project-wide analysis is incomplete.

The coordinator only analyzes indexed files under the scan root. Registry resolution and the production scanner exclude `node_modules`; scanned modules are parsed as data, never loaded or executed.

## Shared budget identity evidence

Production constructs the manager once and passes it into the coordinator; the coordinator reuses a supplied manager rather than creating another. The module registry passes the same object to its bounded AST cache. The symbol registry uses and validates the registry's manager. Function registries receive the same manager in their options, and recursive taint contexts spread the parent options, retaining that same reference.

The identity-based coordinator test asserts strict object identity across the coordinator, module registry, symbol registry, bounded cache, each function registry, and function descriptors' owning registries. It analyzes an actual cross-module path while wrapping the manager operations and confirms their receiver is that exact object. It also confirms invocation and taint-operation counters accrue on it. The cache eviction/reparse regression confirms a cache miss after eviction is rejected at a zero shared reparse budget and records `ast_cache_eviction_budget_exceeded`; reparses cannot bypass the project manager.

Production defaults remain 250 files, 1,000 graph edges, 500 import resolutions, 250 active AST cache entries, 50 reparses, call depth 5, 200 invocations, 50 call sites per function, 10,000 taint operations, and 15 seconds. Exhaustion and unresolved/circular relationships use stable limitations and partial coverage.

## Production cross-file regressions

All production-path scenarios below invoke `analyzeProduction()`, not only the coordinator directly:

- A → B → C request-source-to-SQL-sink flow, including source/sink module and line, API/argument role, and intermediate module steps.
- Named, default, namespace, and aliased imports; named and star re-exports through barrels; CommonJS imports/exports.
- A → B → C shell command injection, non-shell argument injection, and executable-path selection.
- Clean and tainted call sites of one function, duplicate sink suppression, alternate paths, and deterministic finding IDs across repeated scans.
- Sanitizer behavior across modules: SQL escaping remains SQL-specific; HTML escaping does not sanitize SQL; boolean validation retains taint; numeric conversions retain taint for non-shell argument and executable-path sinks.
- Circular imports produce explicit partial taint coverage while still reporting findings from analyzed paths.
- Scanned source containing an unconditional throw is not executed.

Existing focused tests additionally cover dynamic imports, unresolved exports/modules, external-package boundaries, scan-root traversal rejection, module/function cycles, and deterministic traces. Path separator normalization and deterministic IDs are covered by the risk-engine regression suite.

## CWE and sanitizer integrity

The audit found a production merge defect: when a taint-confirmed cross-file finding matched a heuristic finding at the same sink location, the merge retained heuristic CWE/severity metadata. This caused non-shell argument injection and untrusted executable paths to be reported with the heuristic's CWE-78 classification.

The merge now treats taint analysis as authoritative for category, severity, confidence, CWE, title, description, rationale, remediation, recommendation, and evidence, while preserving the report's stable finding normalization. New production tests verify:

| Sink context | Production classification |
|---|---|
| Shell command execution | CWE-78 |
| Non-shell process argument | CWE-88 |
| Untrusted executable path | CWE-114 only; no automatic CWE-426 |
| SQL query | CWE-89 |

The same tests verify SQL escaping suppresses SQL taint findings only, HTML escaping does not suppress SQL findings, boolean validators retain taint, and numeric conversions do not cleanse non-shell arguments or executable paths. Existing sanitizer implementations were not changed.

## Finding, trace, and report integrity

- Production traces preserve source and sink files/lines, module transitions, import/re-export metadata, sink API, and argument role. The SQL, shell, argument, executable-path, named/barrel re-export, and CommonJS regressions assert these fields.
- Cross-file trace literals and credential-like values are redacted; existing credential-evidence redaction remains intact.
- Findings at the same rule/location are merged, distinct source paths are retained, and deterministic IDs are verified across repeated runs.
- The production regression asserts schema version `2.0.0`; browser report rendering tests cover report-consumer compatibility.
- Existing finding identity normalization and risk formula were not changed. `CALIBRATION_CONSTANT` remains 30.
- `LUMINICENT_EXECUTION_MODE=disabled` remains configured and is checked by the safe script. No dependency installation, Docker build/run, or deployment was performed.

## Test results

| Verification | Result |
|---|---:|
| Focused coordinator + production suites | **87 passed, 0 failed** |
| Existing tests in those suites | **64 passed** |
| New audit regression cases in those suites | **23 passed** |
| Full backend suite (`npm test`) | **461 passed, 0 failed** |
| Required safe script — backend tests | **461 passed, 0 failed** |
| Browser report tests | **14 passed, 0 failed** |
| Go frontend tests | **3 passed, 0 failed** |
| Go CLI tests | **148 passed, 0 failed** |
| Frontend `go vet ./...` | **Passed** |
| CLI `go vet ./...` | **Passed** |
| CLI help and version checks | **Passed** |
| JavaScript syntax checks | **Passed** |
| Safe-script execution-policy and static checks | **Passed** |
| `git diff --check` | **Passed** |

One initial concurrent full-backend run encountered a transient `fetch failed` / `bad port` error in the pre-existing upload cleanup test. The test passed in isolation, and a subsequent full backend run passed 461/461; the safe script also passed 461/461.

## Remaining limitations

Analysis remains static and limited to supported JavaScript/TypeScript module relationships resolvable within the indexed scan root. External packages are not traversed; ambiguous, missing, dynamic, computed, circular, or over-budget paths can reduce coverage and are reported as limitations. Framework entry-point discovery has not started and is outside this audit; no later roadmap phase was begun.

## Files changed for this audit

| File | Change |
|---|---|
| `backend/utils/productionAnalyzer.js` | Corrected same-location merge to preserve authoritative taint classification and remediation metadata. |
| `backend/utils/productionAnalyzer.test.js` | Added production-entry-point regression coverage for import/export forms, command classifications, sanitizer semantics, cycles, deterministic IDs, and report trace fields. |
| `backend/utils/ast/taint/projectTaintCoordinator.test.js` | Strengthened strict shared-manager identity assertions; added graph/import budget and shared reparse-limit regressions. |
| `docs/phase_5_4_3_1_verification_report.md` | Added this audit report. |
