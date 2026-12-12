# Luminicent Phase 5.4.3 — Project-Wide Cross-File Taint Analysis

**Phase Status:** Complete
**Execution Mode:** Static Analysis Only
**Report Schema:** v2.0.0 preserved
**Risk Formula:** K = 30 preserved

## 1. Architecture and Production Integration

The production scan entry point is `analyzeProduction()` in `backend/utils/productionAnalyzer.js`. Its existing bounded, read-only project scan supplies eligible JavaScript and TypeScript source text to one `ProjectTaintCoordinator`. The coordinator builds the module and symbol indexes, preloads each module's function registry with statically resolved local imports and exports, and invokes the existing `analyzeAstTaint()` engine. It does not create a second taint engine or execute scanned source.

The production per-file AST recognizers remain active. Their per-file taint pass is skipped in this path so the coordinator can use the single project budget; only coordinator findings whose traces cross module boundaries are merged into the production report. Matching existing findings are enriched rather than duplicated. Incomplete project-taint coverage marks affected injection checks partial while preserving more specific syntax-error reasons.

## 2. Cross-File Propagation and Trace Format

Static propagation supports named/default imports and exports, aliases, statically identifiable namespace members, CommonJS relationships, named and renamed re-exports, barrel chains, chained helper calls, and tainted function parameters and return values across modules. Export resolution retains original symbol identity. Ambiguous relationships are not guessed.

Findings retain their existing rule/CWE classification, confidence, remediation, and evidence handling. Cross-file traces include source module/location and expression, ordered propagation steps with module transitions and import/export relationships, and sink module/location, API, and argument role. Findings are deduplicated by rule and sink location; distinct paths are retained in deterministic order. Trace literals and credential-like values are redacted.

Existing sanitizer behavior is preserved, including context-specific SQL escaping, non-cleansing boolean validators, context-sensitive numeric conversion, and taint retention for unknown sanitizers. No risk weights, finding IDs, or report schema fields were changed.

## 3. Shared Project Budget

Production creates one `ProjectBudgetManager` for the static analysis and passes that same instance to the coordinator. The coordinator shares its identity with the `ProjectModuleRegistry`, `ProjectSymbolRegistry`, `BoundedAstCache`, per-module function registries, call graph, and recursive taint contexts. Counters are not reset between modules or calls.

| Resource | Limit |
|---|---:|
| Project files | 250 |
| Module graph edges | 1,000 |
| Import resolutions | 500 |
| Cached AST entries | 250 |
| AST reparses | 50 |
| Call depth | 5 |
| Total invocations | 200 |
| Call sites per function | 50 |
| Taint operations | 10,000 |
| Analysis duration | 15,000 ms |

Exhaustion stops the affected traversal, records a stable limitation code, and degrades coverage to partial. Cache capacity and reparse accounting use the same project manager.

## 4. Coverage Limitations and Phase Boundary

External package modules are boundaries and are not traversed. Missing local modules, ambiguous exports, dynamic imports, computed dispatch, unsupported module relationships, and resource exhaustion are reported as limitations where they affect coverage. Resolution remains bounded by the indexed scan root.

Framework entry-point discovery has **not** started; it remains Phase 5.4.5. No additional languages or module-execution behavior were added.

## 5. Verification Results

All results below are successful completed runs after the final implementation changes.

| Verification | Result |
|---|---:|
| Full backend suite (`npm test`) | **438 passed, 0 failed** |
| Focused AST, registry, cache, call-graph, taint, coordinator, production, and risk suites | **320 passed, 0 failed** |
| Coordinator suite | **31 passed, 0 failed** |
| Production analyzer suite | **33 passed, 0 failed** |
| `scripts/test-safe.ps1` backend checks | **438 passed, 0 failed** |
| Browser static report tests | **14 passed, 0 failed** |
| Go frontend tests | **3 passed, 0 failed** |
| Go CLI tests | **148 passed, 0 failed** |
| `go vet ./...` | **Passed** |
| CLI help and version checks | **Passed** |
| JavaScript syntax and execution-policy checks in safe script | **Passed** |
| `git diff --check` | **Passed** |

The cross-file tests cover imports/exports and re-exports, barrels, cycles, sanitizers, clean and tainted calls, multiple paths, deduplication and deterministic traces, unresolved and dynamic relationships, scan-root enforcement, shared budget behavior, partial coverage, and non-execution of project code. The production integration test verifies a request source in one file reaches a database sink in another through a helper without executing a scanned module.
