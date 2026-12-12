# Phase 5.4.5 Verification Report

## Result

Phase 5.4.5 implements bounded, static discovery of verified Express route and middleware registrations. The discoverer feeds request taint into the existing project-wide taint coordinator and engine; it does not create a separate analysis pipeline or execute scanned source.

## Architecture and production path

The production path is:

1. `analyzeProduction()` collects supported source modules under the selected project root.
2. `productionAnalyzer.js` constructs one `ProjectTaintCoordinator` with those modules and the scan's shared `ProjectBudgetManager`.
3. `ProjectTaintCoordinator.build()` indexes project modules and builds the existing symbol and function registries, wires imports/exports, then invokes `discoverFrameworkEntryPoints()`.
4. The discoverer resolves registration handlers through `ProjectSymbolRegistry` and supplies handler seeds to `analyzeAstTaint()`.
5. The coordinator's existing taint engine propagates sources through local and imported calls. The production analyzer merges findings that cross modules or include a framework-entry-point trace step into the ordinary report, redacts the trace, and updates coverage status and reasons.

Evidence: `productionAnalyzer.js` calls `coordinator.analyze()` and merges findings at lines 2148–2245; `projectTaintCoordinator.js` discovers handlers at lines 149–157 and passes seeds to the existing taint analyzer at lines 292–301.

## Supported discovery and seeding

- Verified Express factories and routers, including supported default, namespace, named `Router`, and CommonJS bindings.
- `get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `all`, and `use`; statically chained `route('/path').method(handler)` registrations are supported for route verbs.
- Inline handlers and statically resolved local or imported controller references, including named/default/namespace/aliased/CommonJS imports and re-export chains.
- Static handler arrays and understood middleware argument lists. The discoverer does not infer a handler from its name or parameter names.
- Registered handlers seed the first request parameter using the existing request source properties (`query`, `params`, `body`, `headers`, `cookies`, and `signedCookies`). Supported nested destructuring is seeded through the existing taint engine.
- Route registration, handler module, and import/re-export relationships are retained in the trace. Existing source/sink definitions, CWE mapping, sanitizer behavior, confidence, remediation, finding identity, and report schema remain in use.

## Shared budget and coverage

Production supplies one project budget manager to the coordinator. The coordinator shares that object with the project module registry, symbol registry, AST cache, call graph/function registries, framework discovery, and child analysis contexts. Identity assertions are covered by the coordinator regression suite; discovery and request-taint seeding consume the same duration and taint-operation budgets.

Existing project limits remain in force: 250 files, 1,000 graph edges, 500 import resolutions, 250 cached ASTs, 50 reparses, call depth 5, 200 invocations, 50 call sites per function, 10,000 taint operations, and a 15-second duration. Traversal limits also apply. Exhaustion stops affected work and degrades coverage rather than producing a complete/clean claim.

Dynamic or ambiguous routes, unresolved or ambiguous handlers, external handlers, unsupported request patterns, and discovery traversal/time exhaustion emit stable limitations. The production analyzer propagates relevant limitations to partial coverage for dynamic execution, command injection, SQL injection, and unsafe deserialization checks. External packages and paths outside the scan root are not traversed.

## Security and classification

Analysis remains static-only. Scanned project files are parsed and traversed; no scanned module is executed, imported, required, or evaluated. The existing execution-disabled mode, upload/ZIP safeguards, report normalization, and report schema v2.0.0 are unchanged.

Regression coverage confirms preservation of CWE-78 (shell execution), CWE-88 (non-shell argument injection), CWE-89 (SQL injection), and CWE-114 (untrusted executable path), as well as existing boolean-validator, SQL-context escaping, HTML-sanitizer, and sink-specific numeric-conversion behavior. Traces and evidence are redacted before report merging.

## Fresh verification results

| Verification | Result |
|---|---:|
| Focused taint analyzer, coordinator, and production analyzer suites | 224 passed, 0 failed |
| `scripts/test-safe.ps1` backend test set | 481 passed across 52 suites, 0 failed, 0 skipped |
| Browser static report-rendering tests | 14 passed, 0 failed |
| Go frontend tests (`go test -json ./...`) | 3 passed, 0 skipped, 0 failed |
| Go CLI tests (`go test -json ./...`) | 148 passed, 2 skipped, 0 failed |
| `go vet ./...` in frontend | Passed |
| `go vet ./...` in CLI | Passed |
| Safe-workflow JavaScript syntax checks, including the discoverer | Passed |
| `git diff --check` | Passed; Git emitted only existing LF-to-CRLF working-tree warnings |

The Phase 5.4.5 regressions comprise 20 new test cases: 18 coordinator cases and 2 production-entry-point cases. They are included in the fresh focused and safe-workflow runs above. All counts in this section are from completed runs for this verification, not historical reports.

## Known limitations

- Discovery is limited to statically verified Express patterns; other frameworks receive no framework-coverage claim.
- Dynamic route paths/methods, computed dispatch, unresolved/dynamic imports, ambiguous symbols, and unsupported handler patterns are not guessed and can reduce coverage.
- External packages are boundaries, not analysis targets. Middleware-to-middleware mutation handoff is not modeled.
- Discovery does not perform runtime route registration or framework entry-point inference through arbitrary wrapper parameters.
- Framework route discovery is complete for this phase; no later roadmap phase was started.

## Files changed for Phase 5.4.5

- `backend/utils/ast/taint/frameworkEntryPointDiscoverer.js` (new)
- `backend/utils/ast/taint/projectTaintCoordinator.js`
- `backend/utils/ast/taint/taintAnalyzer.js`
- `backend/utils/ast/index.js`
- `backend/utils/productionAnalyzer.js`
- `backend/utils/ast/taint/projectTaintCoordinator.test.js`
- `backend/utils/productionAnalyzer.test.js`
- `scripts/test-safe.ps1`
- `docs/cross_file_taint_analysis_architecture.md`
- `docs/phase_5_4_5_verification_report.md`

No dependencies were installed; no scanned project code was run, and no build, deployment, or Docker operation was performed.
