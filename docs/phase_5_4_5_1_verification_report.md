# Luminicent Phase 5.4.5.1 — Framework Entry-Point Correctness Audit

**Verdict: Pass after hardening**
**Scope:** Correctness audit and focused fixes for Phase 5.4.5 only. Phase 5.5 was not started.

## Executive summary

The audit found that project-wide taint analysis could treat `req.*` and `request.*` expressions as HTTP sources without a verified route registration. It also found that factory-name matching did not account for shadowed or reassigned bindings, and lexical shadowing could leak request-property taint into an unrelated local variable. These paths could create taint-confirmed findings without reliable HTTP entry-point evidence.

The coordinator now requires request taint to be inherited from a verified registered handler or from data already tainted through that handler. Router certification rejects shadowed, reassigned, mutated, or statically escaped identities. Route-shaped calls with uncertain receiver identity record `framework_router_identity_ambiguous` and degrade coverage instead of seeding taint. Lexical property lookup now respects local shadow bindings.

No separate framework taint engine was added. Existing project taint propagation, sink detection, CWE mapping, finding merge, redaction, risk prioritization, and schema v2.0.0 remain in use.

## Files inspected

- `backend/utils/ast/taint/frameworkEntryPointDiscoverer.js`
- `backend/utils/ast/taint/projectTaintCoordinator.js`
- `backend/utils/productionAnalyzer.js`
- `backend/utils/ast/taint/taintSources.js`
- `backend/utils/ast/taint/taintAnalyzer.js`
- `backend/utils/ast/taint/taintState.js`
- `backend/utils/ast/taint/projectSymbolRegistry.js`
- `backend/utils/ast/taint/projectRegistry.js`
- `backend/utils/ast/taint/projectBudgetManager.js` and its tests
- `backend/utils/ast/taint/projectTaintCoordinator.test.js`
- `backend/utils/ast/taint/taintAnalyzer.test.js`
- `backend/utils/productionAnalyzer.test.js`
- `docs/cross_file_taint_analysis_architecture.md`
- `docs/phase_5_4_5_verification_report.md`
- `scripts/test-safe.ps1` and `backend/package.json`

## Files changed for this audit

- `backend/utils/ast/taint/frameworkEntryPointDiscoverer.js`
- `backend/utils/ast/taint/projectTaintCoordinator.js`
- `backend/utils/ast/taint/taintAnalyzer.js`
- `backend/utils/ast/taint/taintState.js`
- `backend/utils/productionAnalyzer.js`
- `backend/utils/ast/taint/projectTaintCoordinator.test.js`
- `backend/utils/productionAnalyzer.test.js`
- `docs/cross_file_taint_analysis_architecture.md`
- `docs/phase_5_4_5_1_verification_report.md` (this report)

## Production-flow trace

1. `analyzeProduction()` reads eligible JavaScript/TypeScript source under the selected build context using the existing bounded static scanner. It creates one `ProjectBudgetManager` and supplies the collected module map and manager to `ProjectTaintCoordinator`.
2. `ProjectTaintCoordinator.build()` indexes modules within the scan root, builds `ProjectSymbolRegistry` and per-module function registries, resolves supported imports/exports, and wires the existing call graph.
3. `discoverFrameworkEntryPoints()` inspects the cached ASTs. It recognizes supported Express package factory bindings and statically resolved aliases, then verifies route/middleware registrations and resolves handlers through local function descriptors or `ProjectSymbolRegistry`.
4. The coordinator passes registered-handler seeds into `analyzeAstTaint()`. In project-wide analysis, request-shaped expressions alone are not sources; source taint must be inherited from the verified handler seed or existing tainted data flow. The existing engine propagates that taint through helpers, imported modules, and sink checks.
5. The coordinator deduplicates findings and redacts traces. `productionAnalyzer.js` merges cross-module or framework-confirmed findings into the established report and propagates discovery limitations to partial coverage.

## Router identity validation

The discoverer accepts statically identified Express factory patterns supported by the implementation: default/namespace Express imports, named `Router` imports, CommonJS `require('express')` bindings, and statically aliased factory/router identifiers. Supported registrations are `get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `all`, and `use`; chained `route('/path').method(handler)` route verbs are also covered.

Factory bindings must be unique and not reassigned. Router variables are rejected after reassignment, direct member mutation/deletion, recognized reflective mutation (`Object.assign`, `Object.defineProperty`, `Reflect.set`), or passing the router identity to a statically visible opaque call. Shadowing—including function, class-private-method, and catch bindings—and TypeScript type-only imports do not establish Express identity. Route-shaped calls on unverified receivers record `framework_router_identity_ambiguous`.

An imported router object is **not** resolved as an Express router merely because the imported module exports a router created with Express. That identity is not currently propagated across module boundaries; the tested case fails closed and reports partial coverage.

## Negative-case results

| Case | Result |
|---|---|
| Ordinary `req` and `request` parameters with request-property access | No project request taint without a registered handler |
| Handler/controller/middleware/route-handler naming or request-like parameter shape alone | No request seed |
| Unregistered local helper invoked by a route callback | Not independently seeded; no finding from an untainted helper argument |
| Custom object's `.get()`/`.post()` route-shaped call | No entry point; ambiguous identity limitation and partial coverage |
| Shadowed Express factory name, type-only Express import, reassigned router, or mutated router | No entry point |
| Imported router whose Express identity is not resolved | No entry point; ambiguous identity limitation and partial coverage |
| Dynamic route method/path or unresolved handler | No optimistic seed; existing limitation and partial-coverage behavior |

## Positive-case results

Verified Express callbacks continue to seed the existing taint engine. Tests cover all supported registration methods, statically aliased routers, named/aliased/default/namespace/CommonJS imported controllers, multiple callbacks, nested request destructuring, bracket notation, request-variable aliases, and helper/cross-file flows. Middleware callback parameter position is the first parameter only; response and `next` parameters are not seeded. No framework-specific propagation engine was added.

## Request-source seeding results

For verified registrations, the first callback parameter is seeded for supported request properties `query`, `params`, `body`, `headers`, `cookies`, and `signedCookies`. Nested member access, supported bracket access, and supported destructuring remain covered. Request taint is cleared on reassignment and does not cross into a shadowed local binding. Unregistered request-shaped identifiers are not seeded in project-wide coordinator analysis.

The standalone AST analyzer retains its existing default behavior; strict verified-entry-point gating is applied to the production project coordinator path.

## Taint and CWE regression results

The focused regressions pass for existing boolean-validator behavior, context-specific SQL escaping, HTML sanitizer incompatibility, sink-specific numeric conversions, cross-file A→B→C propagation, deterministic findings, duplicate suppression, trace redaction, and production report merging. CWE classifications remain CWE-89 (SQL), CWE-78 (shell), CWE-88 (non-shell argument), and CWE-114 (executable path). No sanitizer or risk formula changes were made; K=30 and report schema v2.0.0 are unchanged.

## Coverage and resource-budget results

Framework discovery uses the coordinator's existing project registry, shared budget manager, cached ASTs, and parser traversal bounds. It adds no independent resource budget or unbounded recursive traversal. Duration checks and traversal limits remain active; budget exhaustion and ambiguous/dynamic registration preserve partial-coverage behavior. Deterministic output under repeated scans and partial coverage on taint-operation exhaustion are tested.

Other frameworks, external router objects, unresolved/dynamic imports, dynamic registrations, unsupported callback patterns, and middleware-to-middleware mutation handoff remain unsupported. The implementation does not claim NestJS, Fastify, Koa, or general framework support.

## Defects found and fixes applied

1. **Unverified request-source recognition:** `inspectTaintSource()` recognized request-root names without requiring a registered handler. Project-wide analysis now requires taint inherited from verified request-property seeds or prior taint flow.
2. **False router certification:** imported Express names could be shadowed or router variables reassigned/mutated while remaining in name-based identity sets. Binding uniqueness, writes, aliases, reflective mutations, and statically visible opaque-call escapes are now checked conservatively.
3. **Ambiguous custom receivers claimed as clean:** route-shaped calls on unverified receivers were previously ignored. They now produce a stable identity limitation and partial coverage without seeding handlers.
4. **Shadowed request-property leakage:** `TaintScope.lookup()` could inherit a parent object's tainted property through a local clean shadow, and declaration cleanup could clear the parent property. Local bindings now shadow property lookup without clearing parent properties on declaration.

## Tests and verification

### Focused suites

Command:

```powershell
Push-Location backend
npm test -- utils/ast/taint/projectTaintCoordinator.test.js utils/ast/taint/taintAnalyzer.test.js utils/ast/taint/projectSymbolRegistry.test.js utils/ast/taint/projectBudgetManager.test.js utils/productionAnalyzer.test.js
```

**253 tests passed, 0 failed.** The audit added 7 test cases: 6 coordinator regressions and 1 production integration regression.

### Full safe workflow

`scripts/test-safe.ps1` completed successfully:

| Check | Result |
|---|---:|
| Backend test set | 488 passed across 52 suites; 0 failed |
| Go frontend tests | Passed (`luminicent-frontend`) |
| Browser static report tests | 14 passed; 0 failed |
| Go CLI tests | Passed for `cmd`, `internal/acquisition`, `internal/envconfig`, and `internal/scanner` |
| Go CLI vet, CLI help/version | Passed |
| Safe-workflow JavaScript syntax and Compose static checks | Passed |
| Final workflow result | `All safe checks passed.` |

Additional verification:

- `go vet ./...` passed in both `frontend` and `cli`.
- `node --check` passed for modified JavaScript sources and tests; the safe workflow also checked the discoverer and taint modules.
- `git diff --check` passed. Git emitted existing LF-to-CRLF working-tree warnings for unrelated files.

### Intermediate attempts

- An initial `npm test` command from the repository root failed with `ENOENT` because the repository has no root `package.json`; running from `backend` was successful.
- The first strict-gating run exposed legacy tests that expected unregistered `req.*` sources. Those fixtures were updated to register routes where request taint was intended; the negative tests now assert no seed.
- One subsequent coordinator run exposed a CommonJS fixture without route registration, and a combined run exposed over-broad ambiguity detection on ordinary computed calls. The fixture and route-shape detection were corrected. The final focused and safe runs above passed.

## Static-only and worktree confirmations

- Scanned project fixtures were parsed and analyzed statically; no scanned code was executed, imported, required, evaluated, or dynamically loaded.
- No dependencies were installed and no dependency versions were changed by this audit.
- No Docker build, container run, deployment, or external service was used. `LUMINICENT_EXECUTION_MODE=disabled` remains in place and the safe workflow's static checks passed.
- The report schema remains v2.0.0.
- The initial worktree was already broadly modified and contained untracked files. Those pre-existing changes were preserved; no unrelated files were reverted or cleaned.
- Phase 5.5 and all later phases were not started.
