# Luminicent Complete Feature and Capability Report

**Audit type:** Read-only product and implementation audit
**Project state observed:** 2026-10-31
**Report schema:** 2.0.0
**Execution scope:** Static inspection only; no project code was executed for this audit.

## 1. Executive overview

### What Luminicent is

Luminicent is an in-development repository security scanner with a web interface. Its active browser workflow accepts an authenticated ZIP upload, extracts it within explicit archive limits, performs selected static source/configuration checks and supported dependency-advisory lookups, and returns a structured security report. Its JavaScript/TypeScript analysis includes a bounded AST engine and project-wide taint analysis for supported local module flows and statically verified Express registrations.

It targets a practical pre-deployment question: **what security indicators and selected project-readiness issues can be identified in the repository before anyone builds or runs it?** It does not answer whether the application is exploitable at runtime, does not conduct a complete OWASP assessment, and does not establish that a project is safe.

### Intended users and value

The current capabilities are useful to developers, maintainers, and evaluators who want to:

- Review a JavaScript/TypeScript or Python repository for selected risky patterns.
- Identify likely hard-coded credential material and selected configuration weaknesses.
- Follow supported Express request data into selected SQL and process-execution sinks across local modules.
- Compare pinned npm or Python package versions with OSV advisories.
- Get a structured explanation of findings, report coverage, and analysis limitations.

Compared with a basic grep-style scanner, Luminicent combines pattern rules with a Babel AST pass, bounded inter-procedural and cross-file taint propagation, verified Express route discovery, OSV dependency lookups, deterministic risk scoring, and explicit coverage accounting. These additions are technically meaningful but bounded: they do not amount to complete language semantics, general framework support, or complete vulnerability coverage.

### Maturity assessment

The repository is best characterized as a **working prototype / development-stage static repository scanner**, not a production-ready security assurance platform. There is a functional authenticated ZIP-analysis workflow, structured reports, a Go-served browser UI, backend regression suites, a Go CLI implementation, and meaningful parser/taint/resource-boundary tests. However:

- The normal ZIP workflow is static-only; runtime scans and deployment are unavailable.
- OWASP Top 10 analysis, dynamic vulnerability testing, and exploit verification are explicitly unsupported.
- GitHub login and repository/branch browsing work as metadata features, but repository scanning/deployment is disabled.
- The CLI scan client currently does not match the backend's browser-session authorization contract.
- Overall static-only report coverage is necessarily partial because checks such as runtime metadata are skipped and broader testing checks are unsupported.
- OSV lookups require an external service; there is no offline advisory database.
- Redis and live external integrations have not been independently demonstrated by the latest recorded safe-test run.

Passing unit and regression tests establishes behavior for the tested cases; it does not establish production readiness, false-negative rates, exploitability, or coverage of arbitrary repositories.

## 2. Feature inventory

### 2.1 Security detection rules

Luminicent's findings are **indicators produced by bounded rules**, not proof of vulnerability or exploitability. The recurring rule identifiers, CWEs, and severities below are taken from the implementation. Where a rule does not assign a CWE consistently, the report does not infer one.

| Capability / rule | What it detects and how | Languages / input scope | Severity and CWE | Main limitations |
|---|---|---|---|---|
| Credential-like assignments, `LUM-SEC-001` | Literal values assigned to names resembling passwords, API keys, tokens, private keys, cloud credentials, database URLs, or connection strings. Placeholder values and environment-variable references are filtered; matching comments and credential-exempt documentation/example/test paths are excluded. | Supported UTF-8 source, configuration, and selected text files; includes JS/TS, Python, JSON, YAML, ENV, and many other text extensions. This is text-pattern analysis, not language-semantic analysis. | Usually Medium; High for selected private-key/provider-specific high-entropy assignments. CWE-798; password-shaped settings also CWE-259; private-key settings can include CWE-321. | Does not validate that a value is real, active, privileged, or exploitable. Naming conventions, comments, encodings, generated files, and exclusions affect results. |
| Provider-token formats, `LUM-SEC-002` | Recognizes selected formats for AWS access-key IDs, GitHub tokens, Slack tokens, Stripe live secret keys, and Google API keys. | Supported UTF-8 text files, subject to exclusions. | High; provider patterns map to CWE-798. | Format matching does not contact providers or validate token status. It is not a comprehensive secret-provider catalog. |
| PEM private keys, `LUM-SEC-003` | Detects a complete supported PEM private-key marker with encoded body content. Incomplete structures can make the check partial. | Supported UTF-8 text files. | Critical; CWE-321 and CWE-798. | Does not cryptographically parse the key or establish whether it is usable or exposed. |
| SQL construction, `LUM-INJ-001` | Pattern rules identify concatenated/interpolated SQL passed to common query APIs; the AST pass checks dynamic concatenation/templates and selected assigned SQL variables. Project taint analysis can confirm supported request-to-query flows. | Pattern checks: JavaScript/TypeScript and Python source (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.py`, `.pyi`). AST and taint: JavaScript/TypeScript only. | High, generally Medium confidence for the heuristic finding; CWE-89. | Pattern indicators do not prove attacker control. Query method-name matching and text patterns can miss wrappers, dynamic dispatch, uncommon database clients, or non-obvious SQL construction. |
| OS command/process construction, `LUM-INJ-002` | Detects user-input indicators reaching selected command APIs. Static patterns cover Node `child_process` and Python `os`/`subprocess` calls. AST/taint recognizes Node process calls including `exec`, `execSync`, `spawn`, `spawnSync`, and `execFile` variants. | Pattern checks: JavaScript/TypeScript and Python; AST/taint: JavaScript/TypeScript. | Heuristics commonly use CWE-78. Taint analysis distinguishes shell command execution (CWE-78), non-shell argument injection (CWE-88), and tainted executable path (CWE-114). | It does not model every shell, executable, wrapper, option flow, or target-program argument convention. Pattern-only results are not confirmed data-flow findings. |
| Python pickle, `LUM-DES-001` | Finds selected `pickle`, `_pickle`, and `cPickle` load/unpickler calls. | Python `.py` and `.pyi`, via bounded syntax patterns. | High; CWE-502. | Does not establish that input is attacker-controlled or that a call is reached. |
| Python YAML, `LUM-DES-002` | Finds `yaml.load`, `load_all`, `unsafe_load`, and `unsafe_load_all`; selected explicit safe loaders are recognized. | Python `.py` and `.pyi`, via bounded syntax patterns. | High; CWE-502. | Loader resolution is pattern-based; aliases, wrappers, and loader expressions outside recognized forms may be missed. |
| Python marshal, `LUM-DES-003` | Finds selected `marshal.load` / `loads` calls. | Python `.py` and `.pyi`, via bounded syntax patterns. | High; CWE-502. | A call alone does not establish untrusted input or reachability. |
| Python shelve, `LUM-DES-004` | Finds `shelve.open`, which relies on pickle serialization. | Python `.py` and `.pyi`, via bounded syntax patterns. | Medium; CWE-502. | Does not determine whether the shelf file is untrusted. |
| Node serialization, `LUM-DES-005` | Finds selected `node-serialize`/`serialize` `unserialize` APIs. The AST/taint engine also treats supported `unserialize` calls as sinks. | JavaScript/TypeScript source. | High; CWE-502. | Library aliases and custom deserializers are not comprehensively resolved. |
| Dynamic evaluation, `LUM-DYN-001` | Direct/selected indirect `eval`, including selected global/window forms. | JavaScript/TypeScript. | High; CWE-95. | Reports the API pattern even when attacker control is not established; arbitrary aliases and computed dispatch may be missed. |
| Function constructor, `LUM-DYN-002` | Detects `Function(...)` and `new Function(...)`. | JavaScript/TypeScript. | High; CWE-95. | API use does not prove tainted input. |
| Node `vm`, `LUM-DYN-003` | Detects selected `vm` execution/compilation APIs and `vm.Script`. | JavaScript/TypeScript. | High; CWE-94 in the AST recognizer (the taint sink path uses CWE-95); the module is not treated as a sandbox. | Recognition is based on selected API spelling; aliases and alternative dynamic evaluators are not comprehensively covered. |
| Timer string evaluation, `LUM-DYN-004` | Detects selected timer APIs receiving a string-like code argument. | JavaScript/TypeScript. | Medium in the structural recognizer, High in the taint sink descriptor; CWE-95. | String determination is bounded to recognized AST forms; it does not prove untrusted input. |
| TLS verification disabled, `LUM-TLS-001` | Matches explicit settings such as `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, and selected equivalent flags. | Supported source/configuration text. | High. No consistent rule-level CWE assignment was established in the inspected implementation. | Only explicit patterns are detected; wrapper/configuration indirection is not evaluated. |
| Sensitive remote HTTP endpoint, `LUM-TLS-002` | Finds selected API/auth/OAuth/token/issuer/JWKS/endpoint/webhook/service settings using HTTP to a non-loopback host. | Configuration files. | Medium. | Depends on setting names and same-line pattern shape; it is not a general URL inventory. |
| Wildcard CORS, `LUM-CFG-001` | Finds explicit wildcard CORS settings in selected configuration/source shapes. | Supported source/configuration text and selected JSON/YAML-like configuration patterns. | High. | Does not fully evaluate framework middleware or effective merged configuration. |
| Debug in production, `LUM-CFG-002` | Finds an explicit production declaration and a debug-enabled setting in the same supported configuration file. | Configuration files. | High. | Requires recognizable production and debug settings within one file; runtime overrides and cross-file configuration are not resolved. |
| Docker/project-readiness checks | Checks selected Dockerfile items (presence, non-root `USER`, `HEALTHCHECK`, build stages, image tags, npm install usage), `.dockerignore`, `.env.example`, README, npm lockfile, selected image metadata, and optional container metadata. | Dockerfile and selected project files; image/runtime checks require non-static inputs and are not part of the ZIP static workflow. | Mostly readiness/configuration indicators with selected rule IDs; these are not a full container vulnerability scan. | No full Dockerfile policy engine, image CVE scanner, Docker daemon verification, or active runtime assessment in the normal upload flow. |

The core security implementation is in [productionAnalyzer.js](../backend/utils/productionAnalyzer.js), [recognizers.js](../backend/utils/ast/recognizers.js), [taintSinks.js](../backend/utils/ast/taint/taintSinks.js), and [dependencyAnalyzer.js](../backend/utils/dependencyAnalyzer.js).

### 2.2 AST-based static analysis

The backend uses `@babel/parser` without importing or executing the source being scanned. [parser.js](../backend/utils/ast/parser.js) selects JavaScript, TypeScript, JSX, or TSX grammar based on the file extension and uses Babel's error-recovery mode. [traversal.js](../backend/utils/ast/traversal.js) walks the resulting AST with explicit depth and node bounds. [analyzer.js](../backend/utils/ast/analyzer.js) performs dynamic-SQL variable pre-tracking, calls structural recognizers, runs the intra-file taint pass, and normalizes/deduplicates findings.

AST file extensions are:

` .js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`

The parser can represent modern ECMAScript, TypeScript, JSX/TSX, imports/exports, templates, member access, call arguments, and object options. The recognizers use those structures to distinguish such cases as a static SQL string with separate parameters from a dynamic template and to inspect process API arguments and `shell` options. AST location data provides line/column precision beyond plain text matching.

Limits and error behavior:

- Per-file AST source limit: **2 MiB**.
- AST traversal maximum depth: **120**.
- AST traversal maximum node count: **100,000**.
- Recovered parser errors can produce a partial AST and partial analysis.
- Fatal parse errors return no AST and affect coverage instead of silently appearing clean.
- Traversal-limit and source-size failures also mark checks incomplete.
- The production file walker has separate caps: **10,000 entries/files**, **10 MiB per file**, **100 MiB total text**, and depth **32**.

AST structural detection complements rather than replaces text rules. It improves syntax/context awareness for JavaScript/TypeScript, but still uses recognizable API names and local structures; it is not a full compiler, symbolic executor, type checker, or whole-language semantic model.

### 2.3 Taint-analysis architecture

The taint engine is a bounded static analysis path layered on the AST machinery:

1. **Project indexing:** [projectRegistry.js](../backend/utils/ast/taint/projectRegistry.js) indexes supported JS/TS modules below the scan root and parses them through a bounded AST cache.
2. **Symbol/module relationships:** [projectSymbolRegistry.js](../backend/utils/ast/taint/projectSymbolRegistry.js) indexes declarations, imports, exports, and supported static re-exports. It reports unresolved, ambiguous, circular, external, and unsupported relationships rather than guessing.
3. **Function and call registry:** [callGraph.js](../backend/utils/ast/taint/callGraph.js) indexes function descriptors, parameters, calls, and return statements; statically resolved local and imported calls can be analyzed.
4. **Framework entry points:** [frameworkEntryPointDiscoverer.js](../backend/utils/ast/taint/frameworkEntryPointDiscoverer.js) verifies selected Express factory/router identity and registrations before creating HTTP request seeds.
5. **Existing taint engine:** [taintAnalyzer.js](../backend/utils/ast/taint/taintAnalyzer.js) models selected expression, assignment, property, call, and return flows and checks recognized sinks.
6. **Production report merge:** [productionAnalyzer.js](../backend/utils/productionAnalyzer.js) integrates cross-module or verified-framework findings, records limitations, redacts traces, and passes the findings to the common risk/report pipeline.

#### Sources

The taint source recognizer ([taintSources.js](../backend/utils/ast/taint/taintSources.js)) recognizes request-like roots `req`, `request`, and `ctx`, with selected properties `query`, `params`, `body`, `headers`, `cookies`, and `signedCookies`; it also supports selected `ctx.request.<property>` paths and destructuring/member access forms.

Important distinction: standalone AST taint analysis has its own source behavior, while **production project-wide analysis requires a verified framework handler seed**. Request-shaped variable names or `req.*` expressions alone do not create an HTTP source in that path.

#### Express entry points

The discoverer statically recognizes selected Express module binding patterns, including supported ESM and CommonJS imports/factories. It recognizes registration methods `get`, `post`, `put`, `delete`, `patch`, `options`, `head`, `all`, and `use`, plus selected chained `route('/path').method(handler)` forms. Handlers must be statically identifiable and resolvable; the first callback parameter is seeded as the request parameter. Supported imported handler references can resolve through local modules and re-exports.

It does **not** certify arbitrary objects with a `.get()` method as Express routers, and fails closed for shadowed/reassigned/mutated/uncertain router identities. Ambiguous route-shaped registrations create a limitation and partial coverage rather than optimistic request seeding. Other frameworks are not production entry-point sources. An imported router object whose Express identity is only knowable by examining the exporting module is not propagated as verified router identity.

#### Propagation, inter-procedural and cross-file analysis

Tainted values can be tracked through supported assignments, member properties, destructuring, selected expressions, function arguments, return values, statically resolved local calls, and supported local module imports/exports. ESM/CommonJS relationships, aliases, directory index modules, named/default/namespace imports, and certain barrel re-exports are covered by the registries. The same project budget and AST cache are shared across project analysis rather than independently multiplied per module.

Representative supported path:

```text
verified Express POST handler
  -> req.body.id
  -> imported controller
  -> helper function argument/return
  -> db.query(dynamic SQL)
```

Another supported shape is a verified request property flowing through statically resolved local modules into a recognized `child_process` sink. The taint engine distinguishes shell command text from non-shell process arguments and executable-path roles where the sink signature is statically understood.

#### Sinks and sanitizers

Recognized taint sinks include selected SQL query APIs, Node process execution APIs, dynamic evaluation APIs, and Node serialization `unserialize` APIs. A finding is emitted when a supported taint path reaches a sink in a context that remains tainted.

Sanitizer handling is deliberately context-sensitive ([taintSanitizers.js](../backend/utils/ast/taint/taintSanitizers.js)):

- Selected numeric conversions and coercions can clear taint for SQL and shell-string contexts.
- Numeric values remain tainted for non-shell process arguments and executable paths because they can still affect flags or process selection.
- Selected SQL escaping is accepted for SQL only, not shell/process sinks.
- HTML encoders are not treated as SQL or command sanitizers.
- Boolean validators do not cleanse the original value; the engine does not model path-sensitive control guards sufficiently to infer this.
- Generic functions named `sanitize`, `clean`, `validate`, or `escape` are not presumed safe without implementation-specific evidence.

#### Traces and limits

Taint traces record source, steps/calls/module transitions, sink, and selected argument roles. The production integration redacts literal snippets and credential-shaped values, deduplicates findings, and can retain alternate paths. Trace evidence helps a reviewer understand why a result was raised; it is not an exploit reproduction.

The shared [projectBudgetManager.js](../backend/utils/ast/taint/projectBudgetManager.js) defaults include: 250 project files, 1,000 module-graph edges, 500 import resolutions, 250 active AST cache entries, 50 eviction reparses, call depth 5, 200 invocations, 50 call sites per function, 10,000 taint operations, and 15 seconds of analysis duration. Exhaustion and unresolved relationships produce limitations and partial coverage.

Known analysis boundaries include dynamic imports, computed dispatch, reflection, general dynamic dispatch, external packages, complex alias/heap behavior, framework wrappers, full control-flow/path sensitivity, middleware-to-middleware mutation handoff, and unsupported module patterns. This is bounded taint analysis, not complete whole-program data-flow analysis.

### 2.4 Dependency vulnerability analysis

The dependency analyzer inventories supported project manifests/lockfiles below the project root and sends exact package names, ecosystems, and versions to the OSV API (`https://api.osv.dev`). It does not install dependencies.

| Ecosystem | Supported formats | Direct/transitive behavior |
|---|---|---|
| npm | `package-lock.json` lockfile v1, v2, v3; `npm-shrinkwrap.json` v1, v2, v3; `package.json` is used to validate declared direct dependencies/workspaces. | Lockfiles provide installed versions and dependency graph information; supported lock layouts identify direct and transitive packages. |
| PyPI | `poetry.lock` with `pyproject.toml`; `Pipfile.lock` with optional `Pipfile`; pinned `requirements*.txt` variants. | Lockfiles can mark direct/transitive relationships. Requirements files are treated as direct and do not provide complete transitive coverage. |

The analyzer queries OSV in batches, fetches advisory details, and can report CVE/GHSA aliases, CVSS score/vector when present, affected version ranges, advisory modified time, installed version, direct/transitive relationship, and fixed-version recommendation when the advisory provides one unambiguous fixed version. Multiple lockfiles, invalid manifests, unpinned ranges, unsupported data, incomplete OSV responses, or lookup failure do not become clean results.

Limits include 10 MiB per dependency file, 50 MiB total dependency-file bytes, 10,000 inventory entries, directory depth 32, 1,000 packages, 100 packages per OSV batch, 500 advisories, 5 MiB response limit, 10-second request timeout, and 30-second analysis timeout.

There is **no local advisory cache or offline CVE database**. Offline/no-network behavior is incomplete/failed coverage, not a clean dependency result. Unsupported formats are explicitly detected for Go (`go.mod`/`go.sum`), Rust (Cargo), Maven (`pom.xml`), Gradle, Ruby (Gemfile), PHP (Composer), and unsupported Python setup files. NuGet and other unrecognized ecosystems are not supported either.

### 2.5 Risk scoring and prioritization

The implementation in [riskPrioritizationEngine.js](../backend/utils/riskPrioritizationEngine.js) calculates:

```text
effectiveWeight(i) =
  severityWeight(i)
  * confidenceMultiplier(i)
  * categoryWeight(i)
  * [1 / (1 + 0.5 * (same-rule occurrence index - 1))]

totalImpact = sum(effectiveWeight(i))
R = round(100 * (1 - exp(-totalImpact / 30)))
securityScore = clamp(100 - R, 0, 100)
```

Exact weights:

| Factor | Values |
|---|---|
| Severity | Critical 10; High 6; Medium 3; Low 1; Unknown 0.5 |
| Confidence | High 1.00; Medium 0.75; Low 0.35. Missing confidence defaults to High for dependency/configuration/project-structure findings and Medium otherwise. |
| Category | Credentials, injection, deserialization, dynamic execution, application, and direct dependency: 1.00; transitive dependency: 0.65; network/TLS: 0.85; configuration, project structure, and Docker: 0.50; unknown category: 1.00. |
| Diminishing returns | For unique findings of the same rule, the kth occurrence uses `1 / (1 + 0.5 * (k - 1))`. Exact duplicates are deduplicated and update occurrence/location metadata. |
| CVSS override | A numeric CVSS score replaces the nominal severity weight: >=9 Critical weight; >=7 High; >=4 Medium; >0 Low. Otherwise nominal severity is used. |

Risk levels are Critical at 90+, High at 70+, Medium at 40+, Low at 15+, and Minimal below 15. When coverage is incomplete and risk is below 15, the level is **Indeterminate**. Posture is Excellent at security score 90+, Good at 75+, Needs Improvement at 60+, otherwise Poor, with incomplete coverage overriding high/zero-finding cases to **Needs Review** as implemented.

At report acceptance and persisted-report retrieval, the backend requires the complete risk object and recalculates its score, level, summary, rationale, security score, and report status from the validated findings and coverage. The active browser frontend independently rejects incomplete or internally inconsistent risk metadata before accepting report state; the backend remains authoritative for recalculating finding weights.

Findings are deterministically prioritized by severity, confidence, CVSS, impact contribution, direct/transitive relationship, then stable title/location/rule identifiers. The risk score is an internal prioritization model, not a calibrated probability of compromise.

### 2.6 Coverage and scan reliability

Each check has a status among `completed`, `partial`, `skipped`, `unsupported`, and `failed`, with scope, finding count, explanation, evidence, and a reason code/message for non-completed states. Examples include parser failures, missing supported files, unreadable files, symlinks, unsupported formats, missing lockfiles, OSV failures, unresolved framework handlers, and shared-budget exhaustion.

`productionAnalyzer.js` sets overall scan and coverage status to `completed` only if every check is completed. Otherwise both are `partial`. It includes per-check and per-category coverage counts and explicit limitations. The report's assessment text explicitly says that incomplete coverage is not a clean result, even if no findings were returned.

The ordinary static-only ZIP flow marks image metadata and runtime inspection as skipped, and marks OWASP Top 10, dynamic vulnerability testing, and exploit verification unsupported. Therefore a static ZIP report is **not a complete scan** even when all executed static checks pass. An individual check can be completed with findings; completion describes the stated check scope, not project security.

### 2.7 Reporting and user interface

The active browser UI is the Go server's embedded [index.html](../frontend/templates/index.html) plus [app.js](../frontend/static/js/app.js), not the separate React/Vite source tree. It provides:

- Backend/storage availability status and GitHub sign-in state.
- Static ZIP upload with drag/drop, progress/status stages, and bounded result display.
- GitHub OAuth sign-in, repository listing/search, and branch browsing; repository scan/deployment is explicitly unavailable.
- Executive summary with project metadata, security score, risk level, posture, scan status, coverage counts, total findings, and severity distribution.
- Finding cards with category, severity, confidence, CWE/CVE/GHSA identifiers, CVSS, dependency details, location, occurrences, evidence, rationale, and remediation where present.
- A dedicated dependency summary and vulnerable-package detail view.
- Coverage and limitations presentation so partial analysis is not rendered as clean.
- Expandable technical evidence and remediation details.

Dynamic report content is primarily inserted through `textContent`/text nodes; generated HTML uses an escaping helper for dynamic values. The report-rendering tests exercise report validation and HTML-safe output.

The API response is JSON using report schema **2.0.0**. It contains normalized `issues`/`findings`, project and scan metadata, coverage checks/categories, risk summary, dependency analysis, and limitations. The active browser page has no dedicated JSON download/export control. The CLI has code to pretty-print a returned JSON report to stdout, but its current auth handoff is incompatible with the active backend scan route, so it is not a supported end-to-end export path today.

### 2.8 Backend and system architecture

- **Browser frontend:** A Go HTTP server embeds the HTML template and static assets, adds security headers, and reverse-proxies `/api/` and `/socket.io/` to the backend.
- **Node backend:** Express provides OAuth, browser-session/CSRF checks, upload APIs, static analysis integration, and Socket.IO status events.
- **Redis:** Required at backend startup; stores Express sessions, owner-scoped scan-session capabilities, and persisted owner-scoped report records. Startup aborts if Redis is missing or unavailable; there is no in-memory fallback. The supported upload/retrieval routes provide persisted report retrieval, and browser tests cover report history, deletion, and expiry. This report lifecycle is distinct from a durable background-job queue or persisted in-progress scan history, which are not implemented.
- **GitHub:** OAuth and GitHub API calls support login, identity, repository listing, and branch metadata. OAuth requests `repo read:user`. The repository deploy/scan endpoint validates ownership/session and then returns HTTP 503 because no isolated scan worker is configured; it does not run the selected repository.
- **OSV:** External advisory query/detail service for supported npm/PyPI packages.
- **Docker:** Docker orchestration and image/runtime inspection code exists, but the normal upload route explicitly invokes analysis with `staticOnly: true`. Compose does not mount a Docker socket. No runtime execution or image metadata is part of that workflow.
- **Worker/job layer:** `scanWorker` is an explicit unavailable stub. There is no active queue/isolated worker implementing the submitted job lifecycle.
- **CLI:** Go CLI commands support target acquisition and archive/report handoff code. The current backend route requires an authenticated GitHub browser session, CSRF token, and owner-bound capability, whereas the CLI client sends a bearer token. The code itself documents this incompatibility; the CLI is not an offline scanner and does not currently provide a working end-to-end scan against this route.
- **React/Vite sources:** A separate React/Vite source tree and built assets are present, but the Go frontend Dockerfile/server and safe workflow use the embedded Go UI. The React tree is not evidence of the active product interface or an integrated scan workflow.

#### Real browser ZIP workflow

1. The user signs in with GitHub; the backend establishes a server-side session stored in Redis.
2. The browser obtains a CSRF token and requests an owner-bound, short-lived scan capability.
3. The browser posts a ZIP with the capability, browser session, allowed origin, and CSRF header.
4. Multer enforces the compressed upload limit. The archive is validated and safely extracted to a temporary workspace.
5. `analyzeProduction(..., { staticOnly: true })` walks supported files, runs text/configuration and AST/taint checks, and queries OSV for supported locked dependencies.
6. The analyzer standardizes findings, computes coverage and risk, and returns a schema v2.0.0 JSON report.
7. The Go-served dashboard validates and renders the response. Temporary files and the one-time capability are cleaned up.

The GitHub repository tab is a distinct metadata-only flow; it does not feed source code into this ZIP analysis workflow.

## 3. Supported technologies and compatibility

### 3.1 Classification

“Supported” below means that a specific implemented rule or parser handles the format, not that the whole language or ecosystem receives complete security analysis.

| Area | Fully supported | Partially supported | Unsupported |
|---|---|---|---|
| Languages | No language receives complete SAST coverage. | JavaScript/TypeScript has AST rules and bounded taint; Python has credential, selected injection/deserialization patterns, and PyPI dependency analysis. Other recognized text languages receive only selected credential/configuration checks. | No Java/.NET/Go/Rust/PHP/Ruby/etc. AST or general taint engine. |
| AST extensions | N/A as a broad language claim. | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`. | Other extensions. |
| Security-pattern source extensions | N/A as broad language support. | Injection/deserialization pattern sources: JS/TS and `.py`/`.pyi`; dynamic execution patterns: JS/TS. Credential and selected config rules run over the supported UTF-8 text inventory, including `.c`, `.cc`, `.cpp`, `.cs`, `.dart`, `.go`, `.java`, `.kt`, `.php`, `.py`, `.rb`, `.rs`, `.scala`, `.sh`, `.sql`, `.swift`, `.vue`, `.svelte`, `.html`, `.css`, `.svg`, and others in the analyzer extension list. | Semantic language analysis outside the JS/TS AST path and selected Python patterns. |
| Config/text | N/A as a full configuration audit. | `.cfg`, `.conf`, `.config`, `.env`, `.gradle`, `.hcl`, `.ini`, `.json`, `.properties`, `.tf`, `.toml`, `.xml`, `.yaml`, `.yml`; selected basenames include `Dockerfile`, `.dockerignore`, `.gitignore`, `.npmrc`, `.pypirc`, `.netrc`, and common key filenames. Markdown/text files are in the text inventory, but credential matches have exclusions. | Binary content and unrecognized formats are skipped and reported. |
| Framework entry points | N/A as broad framework support. | Statically verified Express factory/router registrations and selected handlers/imports. | NestJS, Fastify, Koa, other routers, runtime registration, and general middleware handoff. |
| Dependencies | N/A as complete ecosystem coverage. | npm lock v1-v3 and Python Poetry/Pipenv lock or pinned requirements, queried with OSV. | Go, Rust, Maven, Gradle, Ruby, PHP, NuGet, and other unimplemented ecosystems. |
| Inputs | Authenticated ZIP upload through active browser UI. | The backend analyzer can inspect a supplied directory; CLI code accepts local directories/ZIP and `test` can acquire a Git target, but the CLI/backend authorization handoff is incompatible. GitHub UI supports metadata browsing only. | Direct authenticated GitHub repository source scan in the active app; arbitrary archive formats; runtime container inputs in the browser scan. |
| Outputs | Schema v2.0.0 JSON API report and dashboard rendering; persisted ZIP reports with tested owner-scoped retrieval/history. | CLI report formatting to stdout if it can obtain a report; currently blocked by the auth mismatch. | Dedicated active-dashboard JSON download/export control; a complete asynchronous job lifecycle and persisted in-progress scan history. |

### 3.2 Exact text inventory and rule-specific extensions

The production file walker treats these extensions as source/text candidates (eligibility for a particular rule is narrower):

```text
.c .cc .cpp .cs .css .dart .go .h .hpp .html .java .js .jsx .mjs .cjs
.key .kt .map .mts .cts .pem .php .py .pyi .rb .rs .scala .sh .sql
.svg .svelte .swift .ts .tsx .vue
```

Additional configuration extensions are `.cfg`, `.conf`, `.config`, `.env`, `.gradle`, `.hcl`, `.ini`, `.json`, `.properties`, `.tf`, `.toml`, `.xml`, `.yaml`, and `.yml`. Documentation extensions in the text inventory are `.adoc`, `.md`, `.rst`, and `.txt`. Supported text basenames also include `.dockerignore`, `.gitignore`, `.npmrc`, `.pypirc`, `.netrc`, `Dockerfile`, `Gemfile`, common `id_*` private-key names, `LICENSE`, `Makefile`, `NOTICE`, and `Procfile`; `.env` and `.env.*` names are accepted. Credential rules separately exclude documentation/examples and test/fixture paths. Binary extensions such as `.class`, `.dll`, `.exe`, `.jar`, `.pdf`, `.png`, `.pyc`, `.so`, `.wasm`, and archives are skipped and may make coverage incomplete.

Rule-specific source eligibility is narrower: AST and taint analysis use the eight JS/TS extensions listed above; injection/deserialization text patterns use JS/TS and `.py`/`.pyi`; dynamic-execution patterns use JS/TS. Other recognized source extensions do not imply language-aware vulnerability detection.

### 3.3 Runtime technologies and external integrations

The backend is Node.js ECMAScript modules with Express, Babel parser, OAuth/session middleware, Redis client, and Socket.IO. The active web frontend is Go (`net/http`, embedded assets, reverse proxy). The CLI is Go. Redis is required for backend startup. GitHub OAuth/API and OSV are external service integrations. Docker support exists in code but is not required for static ZIP analysis and has no enabled worker path in the normal deployment configuration.

The package manifest does not declare a Node `engines` range. Do not treat README runtime-version statements as a tested compatibility matrix without separate release evidence.

### 3.4 Planned or incomplete, not currently delivered

The implementation explicitly leaves the following incomplete or unavailable: full OWASP Top 10 assessment; dynamic vulnerability testing; exploit verification; isolated worker execution; runtime build/deploy flow; GitHub repository source scanning; a compatible CLI-to-backend authentication/handoff; a durable background-job queue and persisted in-progress scan/job history; offline dependency advisory data; broader languages/frameworks/ecosystems; and a dashboard JSON export control. Persisted ZIP report history, retrieval, deletion, and expiry are supported and browser-tested; they do not establish an asynchronous job lifecycle. Docker, live logs, runtime metrics, and deployment-simulation components should be described as scaffolding or disabled code paths, not active ZIP-scan capabilities.

## 4. Practical supported use cases

| Use case | Input | What Luminicent analyzes | Expected output |
|---|---|---|---|
| 1. Review a JavaScript/TypeScript repository | Authenticated ZIP | Selected source/config files, AST call shapes, selected project module relations, and supported Express route handlers. | JSON report and dashboard with findings, severity/confidence, coverage, and limitations. |
| 2. Find likely hard-coded credentials | ZIP containing source/config/text files | Credential-name assignments, selected provider token shapes, and supported PEM private-key structures; excludes configured fixture/example/docs paths. | Redacted credential-indicator findings with rule, severity, CWE where supplied, file/line, and remediation guidance. |
| 3. Find risky SQL construction | JS/TS or Python source in ZIP | Dynamic SQL concatenation/interpolation to recognized database methods; JS/TS also gets AST taint analysis. | SQL indicator (CWE-89) with source location; a supported verified route flow can include a taint trace. |
| 4. Trace request data across project files | JS/TS ZIP using supported local imports and an Express route | Verified Express registration, request property seed, static controller/helper/import/return flow, and recognized sink. | Taint-confirmed path with modules, locations, sink role, and redacted trace; unresolved routes lower coverage. |
| 5. Review command-execution patterns | JavaScript/TypeScript or Python source | Selected shell/process APIs and visible user-input indicators; JS/TS can additionally use the taint engine. | CWE-78 indicator, or supported taint classifications for shell, argument, and executable-path contexts; not a runtime exploit verdict. |
| 6. Review unsafe deserialization calls | Python or JavaScript/TypeScript source | Selected pickle, YAML, marshal, shelve, and Node serialization APIs. | CWE-502 finding with location and a recommendation to use safer data formats/loaders. |
| 7. Check supported dependency versions | npm/PyPI lockfiles and corresponding supported manifests | Resolved package versions and direct/transitive relationship; sends package/version queries to OSV. | Advisory findings with CVE/GHSA IDs, severity/CVSS when available, affected ranges, installed/fixed versions, and lookup coverage. |
| 8. Review selected configuration risk | Supported configuration/source files | TLS-verification disabling, sensitive remote HTTP endpoints, wildcard CORS, and debug enabled with an explicit production declaration. | Configuration findings with severity, line, and suggested changes; effective runtime configuration is not evaluated. |
| 9. Inspect selected project/container readiness | ZIP with Dockerfile and project metadata | Dockerfile presence and selected heuristics, `.dockerignore`, `.env.example`, README and npm-lockfile presence; runtime/image checks are skipped in static-only upload. | Readiness findings and coverage statuses; no image build or container scan. |
| 10. Browse GitHub repositories and branches | GitHub-authenticated browser session | GitHub user/repository/branch metadata through the GitHub API. | Repository/branch listings in the UI. Selecting a repository does not run a repository scan or deployment. |

## 5. Security and safety mechanisms

### Static-only behavior and execution mode

The active upload handler calls the analyzer with `staticOnly: true`; scanned project files are read and parsed as data, not loaded, imported, or executed. The default backend execution mode is `disabled`, the Compose configuration explicitly sets `LUMINICENT_EXECUTION_MODE=disabled`, and Docker build/run methods call `assertExecutionEnabled()`. In disabled mode they fail with `EXECUTION_DISABLED`.

This is not a compile-time ban on every execution path: code supports an explicitly selected `trusted-local` mode under restrictive local-only topology checks. The browser ZIP route remains static-only, the GitHub deploy route returns worker-unavailable HTTP 503, and Compose does not mount the Docker socket. No isolated hostile-project worker exists.

### Archive, filesystem, and resource boundaries

The upload limits are 100 MiB compressed, 1 GiB expanded, 10,000 entries, 100 MiB per file, and path depth 32. ZIP validation rejects absolute/drive/UNC paths, NULs, dot/dot-dot components, duplicate/colliding paths, unsupported special file types, encrypted entries, and declared/actual size mismatches. Entries are checked before extraction and again while streaming; destination paths must remain strict descendants of the workspace. Symlinked project paths are skipped or cause incomplete coverage rather than being followed.

The analyzer confines finding paths to the scan root, avoids following symlinks, skips generated/dependency/build directories, and uses bounded UTF-8 readers. AST, dependency-inventory, project-graph, call-graph, and taint resource limits are described in the relevant sections. Exceeding a limit stops affected work and degrades coverage.

### Authentication, authorization, and persistence

Browser mutations require an authenticated GitHub identity, allowed origin, and CSRF token. Scan capabilities are bound to owner identity, use high-entropy tokens stored as digests, are time-limited, and are checked before upload/cleanup. Redis persistence uses owner-scoped keys and ownership checks. Public production Redis configuration is required to use authenticated TLS unless explicitly local-only. Redis failure aborts backend startup rather than silently switching to memory storage.

GitHub OAuth and upload/session behavior have tests, but a successful local test does not constitute a production deployment/security review. `scripts/test-safe.ps1` does not run the separate isolated Redis integration suite. That suite has been run through `test:integration:isolated`, which starts a disposable loopback Redis instance and verifies owner-scoped persistence and AOF recovery; this is not production Redis verification.

### Redaction and browser rendering

Credential finding records retain a digest for deduplication rather than the matched secret value; evidence and traces are sanitized/redacted before report output. The browser report renderer uses text nodes/text content for dynamic report fields and escapes dynamic values in HTML templates. These controls reduce disclosure and DOM injection risk but do not replace a broader security assessment.

### External dependency handling

No package installation or target build occurs in the static scan. OSV receives dependency identity/version queries and advisory requests; no repository source is sent as part of the lookup. GitHub OAuth and OSV remain external dependencies. If OSV is unavailable, the dependency check is failed/incomplete rather than clean.

## 6. Limitations and known gaps

1. **Not dynamic testing:** no runtime request probing, fuzzing, exploit verification, symbolic execution, or confirmation of reachability.
2. **Narrow rule set:** the supported detections are a selected set, not complete OWASP Top 10 or CWE coverage.
3. **Language depth varies:** only JavaScript/TypeScript receives the AST/project taint implementation. Python injection/deserialization and other languages' credential/config rules are pattern-based; most other languages have no language-aware vulnerability engine.
4. **Framework scope is narrow:** only selected statically verifiable Express patterns seed production HTTP taint. Other frameworks and dynamic route registration are not covered.
5. **Static analysis blind spots:** reflection, computed dispatch, dynamic imports, arbitrary aliases, framework wrappers, external dependencies, dynamic configuration, complex control flow, and runtime-generated code may be unresolved or missed.
6. **Taint limitations:** bounded depth/invocation/operation counts can truncate analysis. Boolean guards, custom sanitizers, alias/heap semantics, middleware state handoff, and all path-sensitive branch behavior are not modeled.
7. **Pattern uncertainty:** a matching API or token-shaped string may be benign; attacker control, secret validity, and exploitability are not established. Conversely, unsupported forms may be missed.
8. **Dependency limits:** only npm and selected PyPI lock/requirements formats are covered. OSV lookups require network availability; manifests without supported pinned lock data can make coverage incomplete. No offline database, license audit, malware scan, or full dependency/SBOM inventory product is established.
9. **Operational gaps:** the isolated worker is unavailable, GitHub repo source scan is disabled, runtime image/container checks are outside the static ZIP path, and the CLI auth contract is incompatible with the backend browser-scan contract.
10. **Persistence gaps:** Redis is required for sessions/capabilities. Reports are persisted, and browser tests cover owner-scoped report history, retrieval, deletion, and expiry. This does not establish a durable queue or in-progress scan/job history.
11. **UI/export gaps:** the active Go UI provides report rendering but no dedicated JSON download control. The separate React/Vite tree is not the active integration.
12. **Scalability and verification:** explicit limits protect the scanner but cap large-project analysis. Isolated local Redis persistence and AOF restart recovery are covered by the separate integration suite; production Redis recovery, production throughput, live OSV behavior, OAuth deployment behavior, and Docker isolation remain unverified.
13. **Coverage is intentionally partial:** unsupported OWASP, dynamic test, and exploit-verification checks remain in the report. Static-only uploads also skip image/runtime checks. “No findings” must not be presented as “secure.”

## 7. Verification evidence

### 7.1 Source and test mapping

| Feature | Main implementation | Tests and what they verify |
|---|---|---|
| Static rules, coverage, report and risk integration | [productionAnalyzer.js](../backend/utils/productionAnalyzer.js), [riskPrioritizationEngine.js](../backend/utils/riskPrioritizationEngine.js) | [productionAnalyzer.test.js](../backend/utils/productionAnalyzer.test.js) covers partial/unsupported coverage, redacted credential indicators, credential rules across JS/TS/Python/JSON/YAML/ENV, bounded SQL/command patterns, TLS/CORS/debug, dependency advisory outcomes, Python/JS deserialization, dynamic evaluation, cross-file taint/report merging, and route-seeding behavior. [riskPrioritizationEngine.test.js](../backend/utils/riskPrioritizationEngine.test.js) asserts weights, formula scenarios, CVSS overrides, deterministic ordering, and incomplete-coverage posture. |
| AST parser and recognizers | [parser.js](../backend/utils/ast/parser.js), [traversal.js](../backend/utils/ast/traversal.js), [recognizers.js](../backend/utils/ast/recognizers.js), [analyzer.js](../backend/utils/ast/analyzer.js) | [astAnalyzer.test.js](../backend/utils/ast/astAnalyzer.test.js) covers parser/traversal syntax and limits, structural recognizers, safe cases/exclusions, and production integration. |
| Intra-function taint | [taintAnalyzer.js](../backend/utils/ast/taint/taintAnalyzer.js), [taintState.js](../backend/utils/ast/taint/taintState.js), [taintSources.js](../backend/utils/ast/taint/taintSources.js), [taintSinks.js](../backend/utils/ast/taint/taintSinks.js), [taintSanitizers.js](../backend/utils/ast/taint/taintSanitizers.js) | [taintAnalyzer.test.js](../backend/utils/ast/taint/taintAnalyzer.test.js) exercises request property sources, propagation, sinks, context-specific sanitizer handling, and conservative source behavior. |
| Project-wide taint, Express discovery, registries and budgets | [projectTaintCoordinator.js](../backend/utils/ast/taint/projectTaintCoordinator.js), [frameworkEntryPointDiscoverer.js](../backend/utils/ast/taint/frameworkEntryPointDiscoverer.js), [projectRegistry.js](../backend/utils/ast/taint/projectRegistry.js), [projectSymbolRegistry.js](../backend/utils/ast/taint/projectSymbolRegistry.js), [projectBudgetManager.js](../backend/utils/ast/taint/projectBudgetManager.js), [boundedAstCache.js](../backend/utils/ast/taint/boundedAstCache.js), [callGraph.js](../backend/utils/ast/taint/callGraph.js) | Coordinator, registry, cache, call-graph, and budget test files cover static import/export resolution, cross-file propagation, Express route identity/handler resolution, fail-closed cases, deterministic traces/findings, cycles, and resource exhaustion. [productionAnalyzer.test.js](../backend/utils/productionAnalyzer.test.js) includes production-path cross-module and verified-router regressions. |
| Dependency advisory integration | [dependencyAnalyzer.js](../backend/utils/dependencyAnalyzer.js) | [dependencyAnalyzer.test.js](../backend/utils/dependencyAnalyzer.test.js) covers npm lock versions, direct/transitive classification, Python parsers/advisories, OSV response handling, missing/unsupported formats, and failure/partial states. OSV calls are mocked; this does not verify live service availability. |
| Risk/report integrity | [upload.js](../backend/routes/upload.js), [app.js](../frontend/static/js/app.js), [riskPrioritizationEngine.js](../backend/utils/riskPrioritizationEngine.js) | [upload.test.js](../backend/routes/upload.test.js) covers required risk fields, numeric bounds, recomputation against findings and coverage, and rejection of forged posture. [app.test.cjs](../frontend/static/js/app.test.cjs) covers malformed/inconsistent HTTP-success report responses and stale-report clearing. |
| ZIP/GitHub report parity | [parityComparator.js](../backend/utils/parityComparator.js) | [parityComparator.test.js](../backend/utils/parityComparator.test.js) preserves nested provenance and array order while rejecting security-content differences and normalizes only valid dependency query timestamps. [acquisitionParity.integration.js](../backend/test/acquisitionParity.integration.js) runs five synthetic archive fixtures through the analyzer paths. [p0_6_browser.e2e.js](../backend/test/p0_6_browser.e2e.js) additionally submits identical wrapped archive bytes through the real authenticated ZIP and GitHub application routes, verifies both reports, compares their security content, and checks their persisted acquisition sources. GitHub OAuth/API/archive and external advisory behavior remain mocked; this is not live provider verification. |
| Upload/archive safety and browser authorization | [upload.js](../backend/routes/upload.js), [accessControl.js](../backend/utils/accessControl.js), [redisPersistence.js](../backend/utils/redisPersistence.js) | [upload.test.js](../backend/routes/upload.test.js) covers browser identity/CSRF/session capabilities, ZIP validation/extraction limits, cancellation/cleanup, and report responses. [accessControl.test.js](../backend/utils/accessControl.test.js) and [redisPersistence.test.js](../backend/utils/redisPersistence.test.js) cover configuration, ownership, token, and persistence contracts using test doubles. |
| GitHub OAuth/repository metadata and disabled deployment | [githubRoutes.js](../backend/routes/githubRoutes.js), [server.js](../backend/server.js) | [githubRoutes.test.js](../backend/routes/githubRoutes.test.js) covers OAuth/session and repository/branch routes, request validation, and disabled scan/deploy behavior. Tests do not establish live OAuth provider configuration. |
| Worker and Docker boundary | [scanWorker.js](../backend/utils/scanWorker.js), [dockerOrchestrator.js](../backend/utils/dockerOrchestrator.js), [accessControl.js](../backend/utils/accessControl.js) | [scanWorker.test.js](../backend/utils/scanWorker.test.js) verifies worker-unavailable behavior; [dockerOrchestrator.test.js](../backend/utils/dockerOrchestrator.test.js) tests execution guards and orchestration behavior with mocks, not hostile-project isolation against a real daemon. |
| Active UI and Go frontend server | [frontend/main.go](../frontend/main.go), [frontend/templates/index.html](../frontend/templates/index.html), [frontend/static/js/app.js](../frontend/static/js/app.js) | [frontend/main_test.go](../frontend/main_test.go) checks the embedded dashboard, static assets, API/socket proxy, and backend URL validation. [app.test.cjs](../frontend/static/js/app.test.cjs) tests report validation/rendering and safety behavior. |
| CLI | [cli/cmd/scan.go](../cli/cmd/scan.go), [cli/cmd/test.go](../cli/cmd/test.go), [cli/internal/scanner/scanner.go](../cli/internal/scanner/scanner.go) | CLI Go tests cover acquisition, archive creation/limits, input validation, report parsing/formatting, and request behavior. They do not remove the documented incompatibility with the active backend browser-session authorization. |

P0.22 evidence: the browser fixture ZIP is deterministic (fixed entry timestamps) and reproduced across two independent E2E runs. The Playwright buffer, Express multipart `req.file` bytes, and mocked GitHub archive response each measured 2371 bytes with SHA-256 `acb6d92347c15dba2bdb513646980f728eb6ec71efd000014fad0b75ab554ca5`. The route test also verifies 13 deep-cloned route-report mutations are rejected and that sanitizer metadata is not fabricated. Backend malformed-static-report coverage verifies HTTP 200 is never returned for a malformed report. P0.24 route-level rotation coverage verifies old-report rejection and new-report retrieval across application-instance recreation with a changed secret and the same isolated Redis data; the test recreates the application in the same Node process and does not spawn a separate OS process.

### 7.2 Historical test evidence

The following table is a historical snapshot from an earlier capability audit, not the latest verification. Its detailed results are in the Phase 5.4.5.1 report at [phase_5_4_5_1_verification_report.md](./phase_5_4_5_1_verification_report.md):

| Recorded check | Result in that report |
|---|---:|
| Focused taint/production suites | 253 passed, 0 failed |
| `scripts/test-safe.ps1` backend test set | 488 passed across 52 suites, 0 failed |
| Browser static report tests | 14 passed, 0 failed |
| Go frontend tests | Passed |
| Go CLI tests | Passed |
| Go vet, JavaScript syntax, Compose execution/socket static checks | Passed |
| Safe workflow conclusion | “All safe checks passed.” |

These are **historically recorded test results**, not fresh results. A later P0.25 verification reran the requested suites; its isolated Redis wrapper passed the main phase (5 passed, 1 expected AOF-probe skip), AOF seed (2 passed), and AOF restart verification (2 passed). Other Redis tests are intentionally skipped in the seed and verification phases. `scripts/test-safe.ps1` still excludes the separate isolated Redis suite. Neither the safe script nor the isolated integration establishes end-to-end production behavior with live GitHub, OSV, production Redis, or Docker services.

### 7.3 Evidence quality and test gaps

Implementation was cross-checked against the tests and prior verification reports rather than accepted from README claims alone. The tests provide useful deterministic unit/regression evidence, including mocked OSV responses and isolated Redis contracts. Isolated local Redis owner-scoped persistence and AOF restart recovery have been executed successfully in the integration wrapper; this does not establish production Redis behavior. Live OSV queries, production OAuth, a real Docker worker boundary, full multi-language vulnerability coverage, React/Vite integration, and a functioning CLI scan against the current backend authorization contract remain unverified.

## 8. Feature summary table

| Category | Feature | Implementation Status | Supported Languages | Key Capability |
|---|---|---|---|---|
| Security detection | Credential indicators | Implemented, heuristic | Supported UTF-8 text; no semantic language requirement | Finds selected credential-like assignments and provider-token formats with redacted output. |
| Security detection | SQL injection | Implemented, partial | JS/TS AST + taint; JS/TS/Python patterns | Finds selected dynamic SQL construction and supported tainted request-to-query paths. |
| Security detection | OS command injection | Implemented, partial | JS/TS AST + taint; JS/TS/Python patterns | Finds selected process sinks and distinguishes some shell/argument/executable roles. |
| Security detection | Unsafe deserialization | Implemented, heuristic + selected taint sink | Python and JS/TS | Finds selected pickle/YAML/marshal/shelve/node-serialize APIs. |
| Security detection | Dynamic code execution | Implemented, partial | JS/TS | Detects eval, Function, vm, and timer-string APIs; taint supports selected sinks. |
| Configuration analysis | TLS/CORS/debug | Implemented, heuristic | Supported text/config files | Finds explicit TLS weakening, wildcard CORS, and production debug patterns. |
| AST analysis | Babel AST engine | Implemented, bounded | JS/TS extensions listed above | Structural API recognition, source positions, parse/traversal coverage. |
| Taint analysis | Intra-file and cross-file | Implemented, bounded/partial | JS/TS | Propagates selected tainted values across functions and statically resolved local modules. |
| Framework analysis | Express route discovery | Implemented, narrow | JS/TS | Seeds only verified supported Express handlers and selected request properties. |
| Dependency analysis | OSV advisory matching | Implemented, partial/online | npm and PyPI | Matches pinned versions to advisories and emits CVE/GHSA/CVSS/fix data when available. |
| Prioritization | Risk and posture | Implemented | Report-level | Deterministic weighted risk score with confidence, category, CVSS, and diminishing returns. |
| Coverage | Partial-result accounting | Implemented | All checks | Explicit states/reasons; incomplete analysis is not reported as clean. |
| Web UI | ZIP upload and report dashboard | Implemented, static-only | Browser | Uploads ZIP, shows summary/findings/dependency/coverage details. |
| GitHub | OAuth and repo metadata | Implemented, metadata only | GitHub repositories | Login, repository and branch browsing; no repository source scan. |
| Execution/worker | Build, runtime scan, deployment | Unavailable in active workflow | N/A | Worker stub and execution guards keep user project execution disabled. |
| CLI | Scan/test handoff | Partial; not end-to-end compatible | Local directories/ZIP and Git acquisition code | Go CLI/archive/report code exists, but auth handoff conflicts with backend contract. |

## 9. Capability matrix

| Capability | Supported | Partially supported | Unsupported | Evidence |
|---|---|---|---|---|
| Authenticated browser ZIP scan | Yes | Static selected checks only | Runtime scan | `routes/upload.js`, `frontend/static/js/app.js`, `routes/upload.test.js` |
| Hard-coded credential indicators | Yes | Selected key names/token formats; validity not checked | Full secrets catalog/provider verification | `productionAnalyzer.js`, `productionAnalyzer.test.js` |
| JS/TS AST analysis | Yes | Recognizer/rule subset and bounded parser | Complete semantic/static analysis | `ast/parser.js`, `ast/recognizers.js`, `astAnalyzer.test.js` |
| Python analysis | Limited | Credential/injection/deserialization patterns and dependency checks | Python AST/taint engine | `productionAnalyzer.js`, `dependencyAnalyzer.js`, production/dependency tests |
| Cross-file taint | Limited | JS/TS supported imports/exports and route source patterns | Arbitrary whole-program/framework analysis | `projectTaintCoordinator.js`, `projectTaintCoordinator.test.js`, `productionAnalyzer.test.js` |
| Express route source seeding | Limited | Verified static forms and handlers | Other frameworks/dynamic registrations | `frameworkEntryPointDiscoverer.js`, project coordinator tests |
| Dependency advisories | Limited | npm/PyPI plus live OSV | Offline, Go, Rust, JVM, Ruby, PHP, NuGet ecosystems | `dependencyAnalyzer.js`, `dependencyAnalyzer.test.js` |
| Coverage honesty | Yes | Coverage completeness depends on executed scope | Claim of comprehensive security | `productionAnalyzer.js`, tests for partial/no-findings cases |
| Risk score | Yes | Prioritization model only | Calibrated likelihood/impact prediction | `riskPrioritizationEngine.js`, risk tests |
| GitHub repository scan | Route is implemented; mocked-upstream route flow is browser-tested | OAuth/repository/branch/archive services are mocked; ZIP/GitHub parity uses identical archive bytes | Live GitHub provider reliability and deployment | `githubRoutes.js`, `githubRoutes.test.js`, `backend/test/p0_6_browser.e2e.js` |
| CLI end-to-end scan | No | CLI acquisition/archive/report code | Current supported backend handoff | `cli/cmd/scan.go`, `cli/internal/scanner/scanner.go`; incompatibility documented in command help |
| Docker/runtime isolation | No | Orchestration code and disabled-mode checks | Isolated worker for untrusted code | `scanWorker.js`, `dockerOrchestrator.js`, Compose static checks |
| JSON report | Yes | API JSON; CLI stdout only if handoff succeeds | Active browser JSON download | `productionAnalyzer.js`, active dashboard template/app |

## 10. Technical architecture diagram

```mermaid
flowchart LR
    U[Developer browser] --> G[Go frontend server]
    G -->|Embedded HTML, CSS, JS| U
    G -->|Proxy /api and /socket.io| E[Node.js Express backend]
    U -->|GitHub OAuth login| E
    E -->|OAuth and repository metadata| GH[GitHub API]
    E -->|Sessions and owner-bound scan capability| R[(Redis)]
    U -->|Authenticated ZIP + CSRF + capability| E
    E --> M[Multer upload limits]
    M --> Z[ZIP validation and safe extraction]
    Z --> P[Production analyzer: staticOnly]
    P --> T[Bounded text/config rules]
    P --> A[Babel AST parser and recognizers]
    A --> C[Project registry, symbols, call graph]
    C --> F[Verified Express entry-point discovery]
    F --> Q[Project-wide JS/TS taint analysis]
    P --> D[npm/PyPI lockfile analysis]
    D -->|Package/version advisory requests| O[OSV API]
    Q --> N[Redacted findings and traces]
    T --> N
    O --> N
    N --> K[Coverage + deterministic risk + schema v2.0.0]
    K -->|JSON response| E
    E -->|HTTP report| G
    G -->|Dashboard summary, findings, dependencies, coverage| U
    E -. disabled/unavailable .-> W[Isolated worker: not configured]
    W -. no project execution .-> X[Docker build/runtime path disabled]
```

## 11. Product positioning

- **Static application security testing (SAST):** Accurate only when qualified as a **narrow, prototype SAST capability**. It runs static rules and AST/taint checks; it is not full-coverage SAST.
- **Repository security scanner:** The most accurate primary description for the current browser product: authenticated ZIP repository inspection, selected source/config checks, dependency lookups, and explicit coverage.
- **Dependency vulnerability scanner:** Accurate with qualification: online OSV matching for supported npm/PyPI lock formats, not a universal ecosystem scanner and not offline.
- **Taint-analysis-based security analysis platform:** Technically justified as a partial capability: bounded JS/TS intra-/cross-file taint with verified static Express route seeds and selected sinks. Avoid saying “complete taint tracking.”
- **Deployment simulator / dynamic scanner:** Not an accurate description of what users can currently do. The UI and code retain deployment-oriented scaffolding, but build/run/deploy and dynamic vulnerability testing are unavailable in the active workflow.

## 12. Demonstration guide

1. **Show the active product surface.** Start with the Go-served browser dashboard and point out that it states static ZIP analysis is available while runtime scanning/deployment is unavailable.
2. **Authenticate and show metadata integration.** Sign in with a configured GitHub OAuth application. Browse repositories and branches, and explicitly demonstrate that this is metadata browsing, not repository source scanning.
3. **Prepare a safe synthetic ZIP.** Use a small test repository with a few intentionally recognizable source/config patterns and no real credentials. Include a selected JS/TS route/helper/query flow and optionally a Python unsafe-deserialization or dependency fixture. Do not include production secrets or require building/running the fixture.
4. **Upload the ZIP.** Show authentication, CSRF/session capability handling, upload progress, static extraction, and analysis status. Explain that no project dependencies are installed and no target code is executed.
5. **Review a source finding.** Expand the SQL/command/deserialization/credential finding; review rule/CWE/severity/confidence/location and redacted evidence. For an Express cross-file sample, follow the trace from a verified route to the helper and sink.
6. **Review dependency analysis.** Use a pinned npm/PyPI lock fixture and network access to OSV if available. Show installed/fixed versions, advisory IDs, and direct/transitive status. If OSV is unavailable, show the failed/incomplete coverage state rather than treating it as clean.
7. **Review risk and coverage.** Show score/posture, severity distribution, per-check status, unsupported/skipped checks, and limitations. Explain why “no findings” is not a security pass when coverage is partial.
8. **Close on project boundaries.** Show that the GitHub deployment action is disabled/returns worker unavailable, the CLI scan protocol is not currently compatible, and runtime/exploit testing is not being performed. Position these as gaps rather than product features.

## 13. Overall capability assessment and priorities

### What Luminicent can do today

It can accept an authenticated ZIP in its active browser workflow, safely extract it within configured limits, run selected credential/configuration/injection/deserialization/dynamic-code checks, apply bounded JS/TS AST and taint analysis, query OSV for supported npm/PyPI package versions, compute deterministic risk/posture, and return a structured report that displays findings and incomplete coverage.

### Strongest technical capabilities

- Bounded AST parsing and precise structural recognizers for JavaScript/TypeScript.
- Static module/symbol/call indexing and selected cross-file taint propagation.
- Fail-closed Express router identity and verified route-handler seeding.
- Context-aware sink/sanitizer distinctions, including CWE-78/CWE-88/CWE-114 process roles.
- Explicit budgets, redacted traces, deterministic finding/risk output, and coverage states that resist a false “clean” conclusion.
- ZIP extraction, owner-bound scan capabilities, and Redis-backed browser session foundations.

### Biggest limitations

- The supported vulnerability set and language depth are narrow; static heuristics do not prove exploitability.
- No dynamic testing, full OWASP assessment, exploit verification, or isolated execution worker.
- Only limited Express forms seed request taint; other frameworks and dynamic behaviors are outside scope.
- Dependency coverage is limited to npm/PyPI and online OSV; other ecosystems are unsupported.
- The GitHub scan route and authenticated browser flow are exercised with mocked OAuth/API/archive responses; live GitHub OAuth, API, and archive behavior and production reliability have not been independently verified.
- The route-level ZIP/GitHub parity fixture compares identical archive bytes through both acquisition routes and mocks OSV advisories deterministically. External OSV behavior is not verified by that browser test.
- The CLI-to-backend scan workflow is not operationally integrated.
- Static-only scans are inherently partial because runtime and broad assessment checks are skipped/unsupported.

### Technically interesting architecture

The most distinctive engineering is not a claim of broad rule count; it is the attempt to combine conservative verified entry-point discovery, a shared project-wide resource budget, static module/symbol resolution, cross-file taint traces, contextual sink classification, and coverage-aware reporting in one bounded pipeline. That combination is more substantial than simple pattern matching, while remaining intentionally narrower than a mature commercial SAST engine.

### Recommended priorities

1. Complete and threat-model the isolated worker boundary before enabling any target build/run path.
2. Extend the existing owner-scoped persisted report retrieval into a durable asynchronous scan/job lifecycle, including persisted in-progress status and job-result tracking.
3. Align CLI authentication and input handoff with the supported backend contract, or clearly keep CLI scan as unavailable.
4. Strengthen coverage/report semantics and add representative regression fixtures for each rule family and unsupported edge.
5. Expand language/framework and dependency coverage only with explicit support claims and tests; prioritize false-positive/false-negative evaluation.
6. Run live Redis recovery, OSV integration, OAuth deployment, and security-hardening verification in a controlled environment before making production-readiness claims.
7. Add a supported report-download/export path if users need portable reports.

**Bottom line:** Luminicent is a promising static repository-scanning prototype with an unusually thoughtful bounded JS/TS taint-analysis and coverage-reporting design. It is not currently a dynamic security tester, isolated deployment simulator, complete SAST product, or universally compatible CLI scanner.
