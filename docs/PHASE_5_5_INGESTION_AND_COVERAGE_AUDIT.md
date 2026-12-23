# Phase 5.5 — Repository Ingestion and Coverage Audit

## Scope and safety

This audit follows the existing ZIP upload, extraction, static-analysis, dependency-analysis, and report paths. The implementation remains static-only: it does not install or execute uploaded project code or dependencies, build images, or enable deployment. `LUMINICENT_EXECUTION_MODE=disabled` is unchanged. ZIP upload authentication, CSRF, scan capability, path validation, and extraction limits are unchanged.

The report remains schema version `2.0.0`. Unit tests exercise extracted temporary fixtures and generated ZIP bytes; they do not prove a live browser-to-backend ZIP scan.

## Root-cause findings

### Repeated unreadable-file coverage messages

The static walker in `backend/utils/productionAnalyzer.js` previously caught any supported-file read/decode error and called `markStaticChecksIncomplete("project_file_unreadable")`. That helper changed every completed static check, including checks that do not inspect that file type. A read failure for one Markdown or configuration file could therefore mark JavaScript/Python injection, deserialization, and dynamic-execution checks partial even though they never consume that file.

The old reader also treated NUL bytes and fatal UTF-8 decode failures as the same `ANALYZER_BINARY_FILE` error. The catch then translated both—and ordinary I/O errors—to the same generic coverage reason. The aggregate report did not retain the failing relative file or distinguish the failure type. Consequently, the supplied report's `project_file_unreadable` message does not establish which exact archive entry failed or whether it was invalid UTF-8, binary content, a size race, or an I/O failure. The archive itself and contemporaneous diagnostics were not supplied, so naming a specific offending path would be speculation.

### Dependency count of zero with unresolved ranges

`backend/utils/dependencyAnalyzer.js` supports npm lockfile versions 1, 2, and 3, `npm-shrinkwrap.json`, Poetry lockfiles, Pipenv lockfiles, and requirements files. The requirements parser resolves only exact `==`/`===` pins. It records unpinned declarations and non-exact specifiers (for example `>=` and `~=`) as unresolved ranges, excludes them from OSV queries, and marks coverage partial. Therefore, the observed combination `packageCount: 0`, `queriedPackageCount: 0`, and `reason: unresolved_dependency_ranges` means that the supported requirements input contained unresolved declarations but no exact pins. It is not a clean dependency result. The supplied aggregate does not identify which requirements file or declaration produced those ranges.

The npm and Python lockfile parsers already have version-format and malformed-metadata tests. No dependency parser expansion was warranted by this evidence.

## Ingestion architecture and changes

1. `backend/routes/upload.js` enumerates ZIP entries with `yauzl`, normalizes separators, rejects absolute/drive/UNC/traversal paths, duplicate normalized paths, symlinks/special entries, and enforces the configured compressed, expanded, per-file, entry-count, and path-depth limits. Extraction rechecks entries and streamed byte counts. Existing safeguards are unchanged.
2. `backend/utils/productionAnalyzer.js` walks the extracted tree, excludes generated/dependency directories, classifies supported source/document/configuration types, and sends decoded JavaScript/TypeScript source to the AST and project-taint passes. Python and supported source/configuration files feed the bounded static rules. Nested directories are traversed.
3. Before this change, the static analyzer had its own bounded reader; dependency ingestion had a second reader that used `Buffer.toString('utf8')` and silently replaced invalid byte sequences. Configuration inputs used `readFileSync(..., 'utf8')`. AST/taint fallback paths also read source as permissive UTF-8.
4. `backend/utils/projectFileReader.js` now supplies shared file classification and bounded reads for static, configuration, dependency, and AST/taint fallback ingestion. It rejects non-regular/out-of-root files, uses `O_NOFOLLOW`, enforces byte limits while reading, strips a UTF-8 BOM deterministically, accepts valid Unicode and empty files, detects NUL/control-byte binary input, and uses fatal UTF-8 decoding. UTF-16 BOMs, invalid UTF-8, binary content, oversized files, and ordinary read failures receive distinct typed outcomes. Typed errors carry a safe project-relative path where one is available.
5. Per-check evidence now records successfully inspected, skipped, unsupported, binary, and failed-read counts. Read errors include a bounded list of relative paths and reason codes. Project-wide traversal counters remain explicitly labeled as project inventory totals.
6. File-local read/stat failures now make only checks applicable to that file partial. For example, an unreadable Markdown file affects the broad credential scan, not JavaScript/Python injection checks; an unreadable `.js` affects credential, injection, deserialization, dynamic-code, and source TLS checks, but not configuration-only checks. Unsupported extensions affect only the broad credential scan; they do not downgrade TLS/configuration checks that do not consume them. Binary files are counted as intentionally excluded and do not downgrade unrelated text checks. Files excluded as test fixtures do not establish source-availability coverage for injection, deserialization, or dynamic-execution checks. If no supported text files exist, or traversal is stopped before remaining entries can be enumerated, relevant checks remain incomplete. Directory/root enumeration failures remain broad failures because the analyzer cannot determine what files were missed.
7. Dependency reads use the same strict reader. BOM-prefixed JSON parses normally; invalid encoding, binary data, oversized files, and unreadable manifests fail closed with distinct coverage reasons and a relative file path. OSV network, timeout, malformed-response, or rate-limit failures remain incomplete; they are not reported as clean.

## Check coverage matrix

“Implemented” describes current code, not a claim that the check is comprehensive. “Successful evidence” refers to safe unit tests using static fixtures; it is not a live ZIP scan.

| Check ID / name | Implementation status; analyzer | File types / inputs | Successful test evidence | Partial / unsupported conditions and limitations |
|---|---|---|---|---|
| `dockerfile_presence` — Dockerfile presence | Implemented heuristic; `analyzeProduction()` | Build-context path/existence | `reports a missing npm lockfile only for Node projects`; `reports zero findings as completed only for checks that actually completed` | Missing Dockerfile creates a finding; path inspection failures fail the check. Presence is not a Dockerfile security assessment. |
| `dockerfile_configuration` — Dockerfile configuration | Implemented heuristic; `analyzeProduction()` | Selected `Dockerfile` | `reports zero findings as completed only for checks that actually completed`; Docker metadata failure tests | Skipped when no Dockerfile. Heuristics cover only selected settings (user, health check, stages, tags, install patterns); no build is run. |
| `dockerignore_configuration` — `.dockerignore` configuration | Implemented heuristic; `analyzeProduction()` | `.dockerignore`, `Dockerfile` presence | `reports zero findings as completed only for checks that actually completed` | Skipped when there is no Dockerfile. Checks presence and selected exclusions only. |
| `environment_configuration` — Environment configuration | Implemented heuristic; `analyzeProduction()` | `.env.example`, `.env` | `reports zero findings as completed only for checks that actually completed` | Reports whether an example exists without a corresponding `.env`; does not parse every environment convention. |
| `image_metadata` — Docker image metadata | Implemented only in non-static mode; Docker client via `analyzeProduction()` | Docker daemon image metadata | `marks incomplete Docker metadata responses as failed coverage`; `marks inspection errors as partial results rather than vulnerability findings` | Skipped for static-only scans. Requires an available Docker daemon/image; no Docker operation is part of ZIP static upload. |
| `runtime_inspection` — Runtime inspection | Implemented only when a container is supplied; `analyzeProduction()` | Container inspection metadata | `marks incomplete Docker metadata responses as failed coverage` | Skipped without a container. Not performed for uploaded projects; no target code is executed. |
| `secret_pattern_search` — Hard-coded credential indicators | Implemented bounded heuristics; `analyzeProduction()` | Supported UTF-8 source, document, configuration, and text-basename files | Credential regression tests; `invalid UTF-8 reports the relative file and does not degrade unrelated categories`; mixed JS/TS/Python fixture | Partial for unreadable/invalid-encoding/oversized applicable files, unsupported text formats, absent supported text input, or traversal limits. Fixture/example/documentation exemptions apply; patterns do not establish credential validity. |
| `sql_injection_pattern_search` — SQL injection patterns | Implemented pattern and AST/project-taint analysis; `analyzeProduction()` plus AST/taint coordinator | JavaScript/TypeScript and Python source | `detects bounded SQL and shell-command injection patterns without claiming exploitability`; cross-file taint/sanitizer regression tests | Partial for unreadable applicable source, AST/parser/resource limitations, incomplete project-taint/framework analysis, or no eligible source. Heuristic evidence does not establish exploitability. |
| `os_command_injection_pattern_search` — OS command injection patterns | Implemented pattern and AST/project-taint analysis; `analyzeProduction()` plus AST/taint coordinator | JavaScript/TypeScript and Python source | Command-sink, argument-array, executable-path, and cross-module taint regression tests | Partial for unreadable applicable source, AST/parser/resource limitations, incomplete project-taint/framework analysis, or no eligible source. No commands are executed. |
| `unsafe_deserialization_pattern_search` — Unsafe deserialization patterns | Implemented bounded patterns; `analyzeProduction()` | Python and JavaScript/TypeScript source | `detects unsafe deserialization patterns in Python and JavaScript without claiming exploitability` | Partial for unreadable applicable source, AST/resource limitation, or no eligible source. API patterns do not prove attacker control. |
| `dynamic_code_execution_pattern_search` — Dynamic code execution patterns | Implemented bounded patterns and AST/taint analysis; `analyzeProduction()` | JavaScript/TypeScript source | `detects JavaScript and TypeScript dynamic code execution patterns without claiming exploitability`; cross-file taint tests | Partial for unreadable applicable source, AST/parser/resource limitation, incomplete taint analysis, or no eligible source. Does not execute discovered code. |
| `insecure_transport_configuration` — Insecure transport configuration | Implemented bounded patterns; `analyzeProduction()` | Supported source and selected configuration/text files | `detects explicit TLS weakening and sensitive remote HTTP but excludes secure and loopback endpoints`; mixed unreadable-file regression | Partial when an applicable file is unreadable, invalidly encoded, unsupported, or traversal is incomplete. Does not model all runtime TLS behavior. |
| `dangerous_application_configuration` — Dangerous application configuration | Implemented bounded heuristics; `analyzeProduction()` | Supported JSON/YAML/config/source files | `reports wildcard CORS and debug only with explicit production context`; malformed JSON test | Partial for malformed supported JSON or unreadable/unsupported applicable input. Limited to explicit wildcard CORS and production debug settings. |
| `project_structure` — Project structure | Implemented selected presence heuristics; `analyzeProduction()` | `README.md`, npm manifest/lock, `node_modules` presence | `reports a missing npm lockfile only for Node projects`; safe upload report tests | Selected build context determines some evidence; does not validate all ecosystem structure. |
| `owasp_top_10` — OWASP Top 10 assessment | Unsupported/not implemented; report initializer | No file analysis | Report-status contract tests assert unsupported status/reason | Always unsupported (`not_implemented`); this label does not mean a complete OWASP assessment occurred. |
| `dynamic_vulnerability_testing` — Dynamic vulnerability testing | Unsupported/not implemented; report initializer | No runtime input | Report-status contract tests assert unsupported status/reason | Always unsupported. Runtime probing is not allowed in this static-only workflow. |
| `dependency_vulnerability_analysis` — Dependency vulnerability analysis | Implemented for supported npm/Python inputs; `analyzeDependencies()` plus OSV | npm lock v1/v2/v3 and shrinkwrap; Poetry, Pipenv, requirements files | npm v1/v2/v3 and shrinkwrap tests; Poetry/Pipenv/requirements tests; BOM/invalid-UTF-8 tests; OSV outage/timeout/rate-limit tests | Partial/failed for missing or malformed lockfiles, unresolved requirements ranges, incomplete transitive coverage, unsupported ecosystems, limits, strict-read failures, or OSV failure. Exact dependency versions only are queried. |
| `exploit_verification` — Exploit verification | Unsupported/not implemented; report initializer | No file/runtime analysis | Report-status contract tests assert unsupported status/reason | Always unsupported (`not_implemented`); no exploit is run. |

## Test evidence

### Added or strengthened

- `backend/utils/projectFileReader.test.js`: classification, valid Unicode, UTF-8 BOM, empty input, invalid UTF-8, UTF-16 BOM, binary controls, oversized input, and out-of-root rejection.
- `backend/utils/productionAnalyzer.test.js`: mixed nested JavaScript/TypeScript/Python content; BOM and Unicode; per-file invalid UTF-8 attribution; unrelated-category status; unsupported and binary evidence; per-file oversize continuation.
- `backend/utils/dependencyAnalyzer.test.js`: requirements-only range coverage asserts zero packages/advisories without treating it as clean; BOM-prefixed npm lockfile; invalid encoding and safe relative file attribution.
- `backend/utils/dependencyAnalyzer.test.js`: missing npm lockfile counts actual declarations across root and nested manifests as discovered/unresolved/skipped, rather than counting manifest files.
- `backend/routes/upload.test.js`: existing generated-archive tests cover a valid ZIP, malformed/invalid ZIP, compressed and expanded size limits, traversal, duplicate normalized paths, unsupported entries, authenticated scan capability, and temporary workspace cleanup.

### Validation status

- Focused command: `node --test backend/utils/projectFileReader.test.js backend/utils/productionAnalyzer.test.js backend/utils/dependencyAnalyzer.test.js backend/utils/riskPrioritizationEngine.test.js backend/utils/ast/taint/projectTaintCoordinator.test.js backend/utils/ast/taint/projectSymbolRegistry.test.js backend/utils/ast/taint/callGraph.test.js frontend/static/js/app.test.cjs` — **232 passed, 0 failed**. This includes the Phase 5.4.5.1 cross-file taint regressions.
- Full safe suite: `.\scripts\test-safe.ps1` — **504 backend tests passed, 0 failed; Go frontend tests passed; 16 browser rendering tests passed, 0 failed; Go CLI tests passed; `go vet ./...` passed; JavaScript syntax checks passed; execution-disabled/no-Docker-socket Compose assertions passed.**
- `git diff --check` — **passed**; Git emitted line-ending conversion warnings for modified files.
- A real ZIP/browser scan was not run; unit tests do not establish that the currently running deployment can complete an end-to-end scan.

## Coverage changes and remaining limits

- Static checks now retain a check-specific inspected/skipped/unsupported/binary/failed-read count. Project-wide traversal counts are separately named in evidence.
- The generic `project_file_unreadable` reason is now reserved for actual file I/O failures. Invalid UTF-8 is reported as `unsupported_text_encoding`; binary content and per-file size limits are distinct.
- Read-error evidence contains up to 20 project-relative file/reason pairs per check, avoiding absolute paths and source contents.
- Requirements ranges remain unresolved and unqueried; no guessed version is sent to OSV. An all-range requirements file legitimately reports zero queried packages and partial dependency coverage.
- When npm manifests exist without a lockfile, dependency metadata now counts each declared dependency across the discovered manifests; each is reported unresolved/skipped, and none is queried as if its version were known.
- Dependency reports expose discovered, resolved, unresolved, actually OSV-inspected, and skipped counts separately. A successful OSV batch is required before a package increments the inspected count.
- Unsupported dependency ecosystems remain uncovered. OSV is an external service; outage/timeout/invalid responses fail closed.
- The scanner remains limited to its declared file extensions, bounded regex/AST rules, configured file/depth/entry/byte budgets, and current framework coverage. Unsupported OWASP, dynamic-testing, and exploit-verification checks remain unsupported.
- Python lock parsing is intentionally bounded and lightweight; recursive requirements-file includes and full TOML semantics are not claimed as supported.
- The exact file that produced the user's historical unreadable message cannot be recovered from aggregate metrics alone. New reports identify safe relative read-error paths and reason codes.

## Continuation and coverage status

The no-lockfile npm early return previously used the number of `package.json` files as `discoveredCount` and `unresolvedCount`. That was not a package count. It now strictly reads each bounded manifest through `readPackageManifest()`, sums actual dependency declarations, and reports them as unresolved/skipped because no lockfile supplies exact installed versions. Invalid manifests fail through the existing guarded parser path. Regression tests cover one root declaration and multiple declarations across nested manifests.

Dependency metadata now separates manifest declarations, resolved package versions, OSV-submitted packages, successfully inspected packages, unresolved packages, skipped packages, and advisories. For example, the unresolved-requirements fixture reports 3 declarations, 0 resolved, 0 submitted, 0 inspected, 3 unresolved/skipped, and 0 advisories; the status remains partial rather than clean. A successful OSV response is required before packages count as inspected. Network failure can therefore report submitted > 0 and inspected = 0, with advisory count unknown.

The dashboard continues to render the existing schema v2 report and now exposes unique findings, grouped occurrences, project file inventory counts, dependency discovered/resolved/unresolved/inspected/skipped counts, check statuses/reasons, per-check file-specific read diagnostics, and evidence variants. Browser tests verify untrusted report strings remain text, not HTML.

### Remaining coverage statuses

The report's status is input-dependent; no representative real ZIP was provided for a new end-to-end result. The following limits remain in the implementation:

- `image_metadata` and `runtime_inspection` are skipped in static-only ZIP scans because no image/container is supplied; this is intentional and execution remains disabled.
- `dockerfile_configuration` and `dockerignore_configuration` are skipped when the relevant Dockerfile/input is absent. Their implemented heuristics cover selected configuration properties only.
- Source/configuration checks can be partial when applicable files are unreadable, invalidly encoded, oversized, unsupported by the check, or traversal limits are reached. File-specific failures affect only categories that consume that input.
- Dependency analysis can be partial or failed for unresolved version ranges, missing/malformed/inconsistent manifests or lockfiles, inventory limits, unsupported ecosystems, incomplete transitive coverage, and unavailable/invalid OSV responses. Unknown versions are not queried or treated as safe.
- `owasp_top_10`, `dynamic_vulnerability_testing`, and `exploit_verification` remain explicitly unsupported; no runtime or exploit execution is performed.

## Recommended next development phase

After this validation, use a sanitized representative ZIP through the existing upload route to verify a live browser-to-backend v2 report and temporary cleanup, without enabling execution. Then address only observed coverage gaps—especially safe requirements-file include handling and richer manifest parsing—while retaining strict unknown/partial outcomes.
