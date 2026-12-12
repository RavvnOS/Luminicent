# Luminicent Phase 5.4.1.1 — Bounded AST Cache Integration & Resource-Budget Verification Report

**Phase Status:** Complete
**Date:** 2026-10-31
**Execution Mode:** `LUMINICENT_EXECUTION_MODE=disabled` (Static Analysis Only)
**Schema Version:** Unified Report Schema v2.0.0
**Risk Scoring Calibration:** K = 30.0 preserved

---

## 1. Executive Summary

Phase 5.4.1.1 performed a focused integration and correctness audit of the Phase 5.4.1 `BoundedAstCache` and `ProjectModuleRegistry` components. The audit identified and corrected two integration defects, added 25 targeted regression tests, and verified all resource limits across the analysis pipeline.

### Key Findings

| Finding | Status |
|---|---|
| `BoundedAstCache` was already integrated into `ProjectModuleRegistry.getAst()` | ✅ Confirmed |
| `BoundedAstCache` was **not** integrated into `analyzer.js` or `productionAnalyzer.js` (per-file single-pass path) | ⚠️ By design — documented (see §2.B) |
| Parse failures incorrectly stored in cache, creating stale invalid entries | 🔧 Fixed |
| Cache keys not normalized — Windows `\` and `./` prefixed paths treated as distinct keys | 🔧 Fixed |
| Phase 5.3 call graph limits (depth 5, invocations 200, sites 50) preserved | ✅ Confirmed |
| Phase 5.4.1 resource limits (250 files, 1000 edges, 500 resolutions, 250 ASTs, 50 reparses) enforced | ✅ Confirmed |
| No scanned project code executed at any point | ✅ Confirmed |

---

## 2. Integration Analysis

### A. Cache IS integrated: `ProjectModuleRegistry.getAst()`

The `BoundedAstCache` is instantiated inside the `ProjectModuleRegistry` constructor (line 115 of `projectRegistry.js`) and used by `getAst()` (line 490), which delegates to `astCache.getOrParse()`. This path:

1. Looks up the module record in the registry.
2. Reads source code from `record.sourceCode` (in-memory) or `fs.readFileSync` (on-disk).
3. Calls `this.astCache.getOrParse(code, record.absolutePath, options)` which:
   - Computes a SHA-256 content fingerprint.
   - Returns a cache hit if the key exists and the fingerprint matches.
   - Invalidates and re-parses if the fingerprint changed (content mutation).
   - Tracks eviction history and enforces the 50-reparse budget.
4. Returns the cached or freshly-parsed AST result.

A shared `BoundedAstCache` can be injected via `options.astCache`, allowing multiple `ProjectModuleRegistry` instances to share a single bounded cache (verified by test).

### B. Cache NOT integrated: `analyzer.js` / `productionAnalyzer.js` (by design)

The per-file analysis path (`analyzeAstSource()` in `analyzer.js` → `parseSource()` in `parser.js`) does NOT use the bounded cache. This is architecturally correct because:

- Each scanned file is processed exactly once per analysis run in `productionAnalyzer.js`.
- No file is re-parsed during a single scan pass — the `for (const entry of entries)` loop reads each file once.
- The `BoundedAstCache` is designed for **cross-file inter-procedural analysis** (Phase 5.4.3), where the same module may be parsed multiple times as different import chains resolve through it.
- Integrating the cache into single-pass per-file analysis would add complexity without benefit.

> [!NOTE]
> Phase 5.4.3 (cross-file taint propagation) will integrate the `BoundedAstCache` into the inter-procedural analysis pipeline, where its LRU eviction and reparse budgeting will prevent unbounded memory growth during project-wide taint tracing.

### C. `callGraph.js` uses `parseSource()` directly

The call graph's `resolveModule()` (line 537) reads files with `fs.readFileSync` and parses with `parseSource()` directly, bypassing the bounded cache. This is acceptable for Phase 5.4.1 because:

- Call graph resolution currently processes a bounded set of files (constrained by `maxCallDepth: 5` and `maxTotalInvocations: 200`).
- Phase 5.4.3 will replace this with `ProjectModuleRegistry.getAst()` calls, routing through the cache.

---

## 3. Defects Found and Fixed

### A. Parse failures cached as stale entries

**File:** `backend/utils/ast/taint/boundedAstCache.js`

**Before (defective):** When `parseSource()` returned `parseStatus: 'failed'` with `ast: null`, the result was stored in the cache via `this.set(key, parseResult, fingerprint)`. This created a cache entry with `ast: null` that would be returned as a "hit" on subsequent requests, preventing re-parsing even if the source file was corrected.

**After (fixed):** Failed parses (`parseStatus === 'failed'` or `!parseResult.ast`) now:
1. Increment `stats.parseErrors`.
2. Call `this.cache.delete(key)` to remove any stale entry.
3. Return the parse result directly without caching it.

This ensures no invalid AST occupies a cache slot and no stale error state persists.

### B. Cache keys not normalized

**File:** `backend/utils/ast/taint/boundedAstCache.js`

**Before (defective):** Cache keys were stored verbatim. The same module accessed as `src\utils\helper.js` (Windows) and `src/utils/helper.js` (POSIX) or `./lib/mod.js` vs `lib/mod.js` would create two separate cache entries, wasting capacity and causing false misses.

**After (fixed):** Added `normalizeCacheKey(key)` that:
1. Replaces all `\` with `/`.
2. Strips leading `./`.
3. Is applied in `get()`, `set()`, `getOrParse()`, `has()`, and `invalidate()`.

This ensures a single canonical key per module identity regardless of path format.

---

## 4. Files Changed

| File | Change Type | Description |
|---|---|---|
| `backend/utils/ast/taint/boundedAstCache.js` | Modified | Added `normalizeCacheKey()`. Applied key normalization in `get`, `set`, `getOrParse`, `has`, `invalidate`. Fixed parse-failure caching (no longer stores failed parses). |
| `backend/utils/ast/taint/boundedAstCache.test.js` | **Created** | 25 new integration tests covering all 10 Phase 5.4.1.1 Section 5 requirements. |
| `backend/utils/ast/taint/projectRegistry.test.js` | Modified | Updated 1 existing test to match corrected parse-failure caching behavior (failed parses no longer produce cache hits). |
| `backend/utils/ast/index.js` | Modified | Added `normalizeCacheKey` to exports. |
| `scripts/test-safe.ps1` | Modified | Added `boundedAstCache.test.js` to explicit test list and added syntax check for the new test file. |

---

## 5. Resource Limit Verification

### Phase 5.4.1 Limits (verified enforced)

| Limit | Value | Scope | Enforcement Location |
|---|---|---|---|
| `maxProjectFiles` | 250 | Per `ProjectModuleRegistry` instance | `projectRegistry.js` line 134/215 |
| `maxModuleGraphEdges` | 1,000 | Per `ProjectModuleRegistry` instance | `projectRegistry.js` line 421 |
| `maxImportResolutions` | 500 | Per `ProjectModuleRegistry` instance | `projectRegistry.js` line 251 |
| `maxCachedAsts` | 250 | Per `BoundedAstCache` instance | `boundedAstCache.js` line 106 (LRU eviction) |
| `maxAstReparses` | 50 | Per `BoundedAstCache` instance | `boundedAstCache.js` line 147 (budget check) |

### Phase 5.3 Limits (verified preserved)

| Limit | Value | Scope | Enforcement Location |
|---|---|---|---|
| `maxCallDepth` | 5 | Per taint analysis invocation | `taintAnalyzer.js` line 36, 892 |
| `maxTotalInvocations` | 200 | Global per analysis run | `taintAnalyzer.js` line 883 |
| `maxCallSitesPerFunction` | 50 | Per function body | `taintAnalyzer.js` line 876 |

All limits are defined in `Object.freeze()`-d constants and verified frozen by tests (mutation attempts throw `TypeError`).

---

## 6. Test Results

### Test Count Evolution

| Test Suite | Phase 5.4.1 | Phase 5.4.1.1 | Change |
|---|---:|---:|---:|
| `routes/upload.test.js` | 29 | 29 | 0 |
| `routes/githubRoutes.test.js` | 13 | 13 | 0 |
| `utils/accessControl.test.js` | 13 | 13 | 0 |
| `utils/productionAnalyzer.test.js` | 32 | 32 | 0 |
| `utils/dependencyAnalyzer.test.js` | 10 | 10 | 0 |
| `utils/dockerOrchestrator.test.js` | 16 | 16 | 0 |
| `utils/scanWorker.test.js` | 6 | 6 | 0 |
| `utils/redisPersistence.test.js` | 5 | 5 | 0 |
| `utils/riskPrioritizationEngine.test.js` | 30 | 30 | 0 |
| `utils/ast/astAnalyzer.test.js` | 27 | 27 | 0 |
| `utils/ast/taint/taintAnalyzer.test.js` | 117 | 117 | 0 |
| `utils/ast/taint/callGraph.test.js` | 10 | 10 | 0 |
| `utils/ast/taint/projectRegistry.test.js` | 25 | 25 | 0 (1 updated) |
| **`utils/ast/taint/boundedAstCache.test.js`** | **0** | **25** | **+25 (new)** |
| **Total Backend** | **359** | **384** | **+25** |

### Execution Results

| Component | Result |
|---|---|
| Backend (`node --test`, 14 files) | **384 pass, 0 fail, 0 skip** (10.6s) |
| Go Frontend (`go test ./...`) | **PASS** (0.187s) |
| Browser Report Tests (`app.test.cjs`) | **14 pass, 0 fail** (0.18s) |
| Go CLI (`go test ./...`) | **PASS** (all 4 packages) |
| Go Vet (`cli/`, `frontend/`) | **Clean** |
| Safe Verification Script | **All safe checks passed** |
| `git diff --check` | **Clean** (CRLF warnings only, no errors) |

### Phase 5.4.1.1 Section 5 Test Requirement Traceability

| # | Requirement | Test(s) | Status |
|---|---|---|---|
| 1 | Cache integration through actual project analysis path | `getAst() routes through astCache.getOrParse`, `getStats() exposes astCacheStats`, `shared cache instance is used when injected` | ✅ |
| 2 | Repeated unchanged-file parsing produces cache hit | `multiple getOrParse calls produce a single parse`, `normalizeCacheKey Windows/POSIX`, `./prefix and bare key` | ✅ |
| 3 | Changed source invalidates cached AST | `fingerprint mismatch causes invalidation`, `after content change subsequent identical request is a hit` | ✅ |
| 4 | LRU eviction followed by permitted reparse | `evicted entry is reparsed once the cache has capacity` | ✅ |
| 5 | Reparse budget exhaustion produces partial coverage | `exceeding reparse budget returns skipped`, `budget exhaustion propagates to call-site limitations` | ✅ |
| 6 | Cache capacity and project-file limits independently enforced | `AST cache capacity is separate from project file limit` | ✅ |
| 7 | Nested module resolution preserves original scan root | `child FunctionRegistry inherits scanRoot`, `import counter does not reset per registry` | ✅ |
| 8 | Parse failures do not create reusable invalid cache entries | `fatally invalid syntax is not stored in cache`, `successful parse following failed parse cached normally` | ✅ |
| 9 | Static module resolution does not execute project code | `resolves and caches modules containing side-effect code without executing them` | ✅ |
| 10 | Resource counters consistent across nested registries | `separate instances have independent counters`, `CALL_GRAPH_LIMITS preserved`, `limits are frozen` | ✅ |

---

## 7. Remaining Limitations

1. **`callGraph.js` resolveModule still uses `parseSource()` directly** — Does not route through the bounded cache. This is intentional for Phase 5.4.1; Phase 5.4.3 will integrate the cache into cross-file taint propagation.

2. **Per-file `analyzeAstSource()` does not use the cache** — By design; each file is parsed exactly once per scan. No benefit from caching in the single-pass path.

3. **`productionAnalyzer.js` does not instantiate a `ProjectModuleRegistry`** — The registry is available via exports but not yet wired into the production analysis entry point. Phase 5.4.2 (Symbol Registry) and 5.4.3 (Cross-File Propagation) will complete this integration.

---

## 8. Safety Invariants

- `LUMINICENT_EXECUTION_MODE=disabled` verified in `docker-compose.yml`.
- No scanned project code executed at any point (verified by test with side-effect flags).
- No dependencies installed, no Docker containers started, no builds performed.
- All pre-existing worktree changes preserved (`git status` shows only expected modifications).
- Report Schema v2.0.0 and K = 30.0 risk formula calibration unchanged.

---

## 9. Phase Boundary

**Phase 5.4.1.1 is complete.**

Phase 5.4.2 (Project Symbol Registry and Re-Export Resolution) has **NOT** been started.
