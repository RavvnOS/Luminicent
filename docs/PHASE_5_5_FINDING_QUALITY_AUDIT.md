# Phase 5.5 — Finding Quality and Deduplication Audit

## Scope and safety

This audit covers credential detection, finding normalization/deduplication, risk contribution, and dashboard presentation for static ZIP scans. It does not add or remove detection rules, change the existing risk formula, or execute uploaded code. ZIP scanning remains available, and `LUMINICENT_EXECUTION_MODE=disabled` is unchanged. The final report remains schema version `2.0.0`.

## Root causes

### Translation labels reported as credentials

Credential rules correctly inspect localization JSON because genuine credentials can be embedded in any supported text resource. However, the assignment detector treated any non-placeholder string assigned to a credential-like property as a possible literal. Thus values that were translations of labels such as “Private key” or “Access token” could be reported even though they were not credential material. Excluding localization files wholesale would also hide genuine secrets.

### Duplicate and grouped findings

Pattern and AST checks can describe the same location/evidence. Treating every rule match as a separate finding can inflate the finding count and risk contribution. Conversely, grouping only by title or redacted evidence can merge distinct credentials, because multiple secrets intentionally render with the same redacted evidence. Grouping also needs to preserve rules, CWE mappings, evidence, confidence, severity, and locations for review.

## Changes implemented

### Credential false-positive reduction

`backend/utils/productionAnalyzer.js` normalizes credential-label values with Unicode NFKC normalization, case folding, and punctuation/whitespace normalization, then suppresses only exact known translated labels. The set covers the observed Polish, Portuguese, Russian, and Swedish examples alongside common English labels. This check is applied to the candidate value, not the file path or localization file as a whole.

Existing placeholder/environment-reference suppression remains in place. Actual provider-format tokens, non-placeholder credential assignments, and complete PEM private-key structures continue through the existing detection rules. JSON-escaped newline sequences in PEM material are normalized before key-body validation. Evidence remains redacted; raw secret values are not copied into reports.

Regression tests in `backend/utils/productionAnalyzer.test.js` cover translated labels in the reported locales, genuine provider-style tokens and PEM content in localization JSON, placeholders, comments, environment references, and credentials across JS/TS, Python, JSON, YAML, and `.env` files.

### Finding fingerprint and aggregation

`backend/utils/riskPrioritizationEngine.js` creates a deterministic SHA-256 fingerprint from normalized finding identity:

- General static findings use category, normalized file, line, and evidence (or title when evidence is absent); rule ID is deliberately not part of this key so matching overlapping rules can be merged.
- Dependency findings use ecosystem, package, installed version, and advisory identity.
- Credential findings supply an internal digest of the actual value. This prevents distinct values from merging merely because the title and redacted evidence match. The digest is removed from the public finding object.

When fingerprints match, the engine aggregates `ruleIds`, `checkIds`, CWE/CVE/GHSA IDs, evidence variants, and unique file/line locations. It retains a single risk contribution for overlapping detections, and computes occurrence counts without adding a second rule's duplicate match. Distinct credential digests remain distinct findings. The normalized fingerprint is retained between the analyzer's initial and final risk-normalization passes; without retaining it, distinct credentials at the same file and line could collapse on the second pass because their public evidence is identically redacted. The established risk formula and calibration constant are unchanged.

Credential occurrences with the same value are grouped across locations in the analyzer; locations are deterministically sorted. The dashboard renders unique finding count separately from grouped occurrence count, shows additional locations, related rule IDs, and additional evidence variants, and uses text nodes for report content.

## Test evidence

- Focused command: `node --test backend/utils/projectFileReader.test.js backend/utils/productionAnalyzer.test.js backend/utils/dependencyAnalyzer.test.js backend/utils/riskPrioritizationEngine.test.js backend/utils/ast/taint/projectTaintCoordinator.test.js backend/utils/ast/taint/projectSymbolRegistry.test.js backend/utils/ast/taint/callGraph.test.js frontend/static/js/app.test.cjs` — **232 passed, 0 failed**. The first run exposed that the normalized fingerprint was lost between risk-engine passes; after retaining it, the distinct-secret regression and all focused tests passed.
- `.\scripts\test-safe.ps1` — **504 backend tests passed, 0 failed; Go frontend tests passed; 16 browser rendering tests passed, 0 failed; Go CLI tests passed; Go vet passed; syntax and static execution-safety checks passed**.
- Tests explicitly cover repeated identical findings, overlapping rule IDs without duplicate risk contribution, distinct credential values sharing redacted evidence, grouped locations, label translations, and genuine localization-file secrets.
- These are test-fixture results. A live browser-to-backend scan of a representative ZIP was not performed, so no deployed end-to-end claim is made.

## Remaining limitations

- Translation suppression is an explicit label set, not general language detection; other translations may still be reported as literals until safely added with regression tests.
- Credential pattern matching cannot verify whether a candidate is active, privileged, or valid. The scan reports pattern evidence and redacts the value; false positives remain possible.
- General finding identity depends on category/location/evidence (or title). Findings with materially different evidence remain separate even if an analyst considers them related.
- Locations are represented by file and line, not character offsets. Repeated same-value credentials on the same line cannot be independently located in the current report schema.
- The internal SHA-256 credential grouping digest is not exposed in report output; it is an identity mechanism, not credential verification.
- Risk scores still reflect the existing model, not exploitability or runtime validation.

## Next steps

Use sanitized, statically analyzed ZIP fixtures to monitor false-positive and duplicate behavior. Add new localization labels only when observed and covered by tests. Preserve redaction, occurrence locations, and the unchanged risk formula while extending the report schema only through a separately reviewed compatibility change.
