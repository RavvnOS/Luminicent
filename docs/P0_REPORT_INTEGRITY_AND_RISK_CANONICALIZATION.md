# Report integrity and risk canonicalization

## Trust boundary and integrity

ZIP and GitHub scan routes accept reports only from the server-side static analyzer and validate the report before persistence. New persisted reports carry a server-generated HMAC-SHA-256 tag. Its canonical JSON payload contains the complete JSON-persisted report plus the authenticated owner ID, scan ID, and acquisition source. Object keys are sorted recursively; array order is preserved. The tag is stored beside the report, not inside report data or API responses.

The HMAC key is derived with the purpose string `luminicent:static-report-integrity:v1` from the existing server-managed `SESSION_SECRET`. The derived key is never returned, logged, or sent to the frontend. Owner-scoped Redis retrieval remains mandatory and precedes integrity verification; the report signature does not grant authorization. Scan capability tokens remain unrelated to report retrieval authorization.

Retrieval verifies the signature before schema validation or returning report content. Missing tags are treated as legacy unsigned reports: `GET /api/reports/:reportId` returns HTTP 409 with a rescan-required message and no report body. Such records remain owner-scoped and can be deleted or expire normally; the application does not retroactively sign them because their original finding contents cannot be authenticated. Malformed or mismatched tags fail closed with the generic stored-report integrity error.

Rotating `SESSION_SECRET` also rotates the derived report-integrity key. Existing signed reports then fail verification and must be rescanned; the current implementation does not retain previous key versions.

## Risk-label contract

At the trusted backend finding-standardization boundary:

- Category identifiers are trimmed and lowercased. A supplied empty or whitespace-only category remains invalid; it is not replaced with a default. Unknown, non-empty canonical identifiers are allowed and receive the existing default category weight of `1.0`.
- Recognized severity labels are normalized to `Critical`, `High`, `Medium`, `Low`, or `Unknown`.
- Recognized confidence labels are normalized to `High`, `Medium`, or `Low`.
- Missing values may use existing analyzer defaults. Empty or unsupported supplied severity/confidence labels are not defaulted and fail report validation.

Persisted reports must already use these canonical forms. The backend validator and active frontend validator reject noncanonical report metadata rather than independently repairing it. The backend and frontend use the shared vectors in `backend/test-utils/riskCanonicalization.vectors.json`; both retain the same risk weights, precision, coverage-dependent posture, and zero-finding behavior. Finding contributions are rounded to two decimal places for display; aggregate impact retains the existing full-precision calculation and report validation rules.
