# Tester setup and verification

This guide describes the current local Compose deployment and what can actually be exercised. It does not describe the unfinished 11-stage roadmap as working functionality.

## What is available

| Area | Current status | Evidence and limits |
|---|---|---|
| Compose startup and health endpoint | Live-verified locally | Compose defines the Go frontend, Express backend, and Redis. The current images were rebuilt from this worktree; Redis and backend health checks passed. |
| Browser GitHub sign-in | Local OAuth attempt reached the callback but did not complete | The app displayed a sanitized login failure; backend logs recorded only a generic OAuth error code. Check the GitHub OAuth app callback and credentials locally; never send their values in logs or chat. |
| Session capabilities, CSRF, owner checks | Unit-tested; isolated Redis readiness and AOF restart verified | Backend route/access-control tests cover ownership and rejection paths. The isolated Redis integration wrapper verifies owner-scoped persistence and AOF restart recovery. |
| Authenticated browser ZIP static scan | Route/analyzer and frontend-renderer tested; live scan blocked by OAuth | The rebuilt UI loads and unauthenticated ZIP upload is rejected without showing a report. A live authenticated finding report was not completed. Automated route tests use bounded extraction and the real analyzer with mocked OSV responses. |
| Execution Logs panel | Available; deployment worker unavailable | The panel reports Socket.IO connection state and explains that deployment logs cannot be generated without a deployment worker. Static ZIP analysis does not execute projects or produce deployment logs. |
| Static/dependency/production analyzers | Library-tested and called by the upload route | Selected configuration and credential checks plus supported npm lockfile analysis. Unsupported checks and incomplete dependency coverage are explicit; no complete security assessment is claimed. |
| GitHub deployment, project builds, runtime scan | Unavailable by design | Execution remains disabled. No project build or target container is started. |
| CLI backend scan handoff | Incomplete/incompatible | The CLI sends a shared bearer token, but the current upload/session APIs require a GitHub browser identity and owner-bound session capability. It is not an offline scanner. |
| React/Vite source under `frontend/src` | Unsupported for this deployment | Compose builds the Go static frontend from `frontend/Dockerfile`. |
| Linux release readiness | Not verified | The validation commands below run on the current host; no Linux build/release result is claimed. |

The browser upload returns a static report only after the backend validates it. A partial report is not a clean result. GitHub deployment and runtime execution remain unavailable.

P0.22 route evidence uses a deterministic 2371-byte ZIP fixture. The browser test hashes the exact bytes at Playwright submission and at the Express multipart `req.file` boundary, and verifies the mocked GitHub archive has the same SHA-256 (`acb6d92347c15dba2bdb513646980f728eb6ec71efd000014fad0b75ab554ca5`). It also verifies route-produced report validation, persisted provenance, 13 negative mutations, and isolated Redis ownership/TTL behavior. Live GitHub and OSV remain mocked.

## Supported local startup (Windows / PowerShell)

### Prerequisites

- Windows 10/11 with Docker Desktop running and Docker Compose v2 available.
- Node.js 18+ to generate independent local secrets; the backend container itself uses Node 18 Alpine.
- Go 1.27.1 or later to run CLI tests and static checks (`cli/go.mod` sets this toolchain floor).
- A GitHub OAuth application. Set its homepage URL to `http://localhost:5173` and callback URL to `http://localhost:5173/api/github/callback`. The callback must go through the frontend proxy to preserve backend session continuity.
- Ports `5173` and `5000` must be free. Redis is internal to the Compose network; it does not publish a host port.

Compose binds the frontend and backend to loopback only. It sets project execution to `disabled`, uses HTTP-only session cookies with `SESSION_SECURE=false` for this explicit local loopback setup, and does not mount the host Docker socket. Do not copy those local cookie settings into a production deployment; production must use HTTPS and secure cookies.

From the repository root, create a local backend environment file if one does not already exist. Do not overwrite an existing personal `.env`:

```powershell
if (-not (Test-Path .\backend\.env)) {
    Copy-Item .\backend\.env.example .\backend\.env
}
```

In `backend\.env`, set `LUMINICENT_API_TOKEN`, `SESSION_SECRET`, `GITHUB_CLIENT_ID`, and `GITHUB_CLIENT_SECRET` to values for your local test environment. Generate two different high-entropy secrets with Node, and paste each output into its corresponding secret variable:

```powershell
node -p "require('node:crypto').randomBytes(32).toString('base64url')"
```

Do not share these values or include them in logs, screenshots, issue reports, or source control. The shared API token is server configuration, not browser-user authentication; browser code must never receive it. Keep the `.env` file private. The Compose file supplies the local origins, callback URL, Redis URL, and disabled execution setting; do not change execution mode.

Validate the Compose file and start the local services:

```powershell
docker compose config --quiet
docker compose up --build -d --wait
```

Open `http://localhost:5173`. The Go static UI is the supported web UI. For GitHub repository metadata and authenticated requests, choose the GitHub tab and use the OAuth login button. GitHub OAuth requires outbound access to GitHub during interactive testing; no OAuth or remote API flow was run as part of this repository validation.

Check backend readiness without treating it as scan readiness:

```powershell
Invoke-RestMethod http://localhost:5000/api/health
```

Expected ready response includes `ok: true`, `status: "persistence-ready"`, `persistenceReady: true`, and `scanExecutionAvailable: false`. A non-ready response or HTTP 503 means backend/Redis persistence is unavailable. `docker compose ps` shows service health. Stop the local stack with `docker compose down`; this keeps the named Redis data volume. Do not use `docker compose down -v` unless you deliberately intend to delete local Redis state.

### Safe manual tester scenarios

1. **Unauthenticated upload:** without completing GitHub sign-in, choose a harmless ZIP. The request should be denied with an authentication-required message; no report should be presented.
2. **Authenticated static upload:** after sign-in and with persistence ready, submit a harmless ZIP. The UI should show findings and check coverage from the returned report. Static analysis must not build or execute the project.
3. **GitHub repository listing:** after sign-in, load repository metadata and select a branch. This uses GitHub API metadata access. Do not use a repository containing sensitive data if you do not want its metadata read by the OAuth app.
4. **GitHub deploy request:** select a repository and branch and submit. The backend responds 503 before GitHub archive retrieval. No target code is downloaded or run.
5. **Session/logout behavior:** log out through the UI, then retry an authenticated action. Logout clears the server browser session; the next protected request should require sign-in.
6. **CLI local/SSH acquisition:** CLI acquisition code has unit coverage, but its backend authentication/handoff is incomplete. Do not expect a successful server scan, upload, or report from the CLI.

Never submit secrets or confidential project files. Do not run any target project's install, build, start, or test scripts. Do not treat successful OAuth or a healthy Redis connection as proof that scanning works.

## Repeatable offline-safe checks

The script below runs only named backend unit-test files, Go unit tests/vet, CLI help/version, deterministic frontend report-rendering tests, JavaScript syntax checks, and static Compose invariants. It does not start Docker/Redis, use a real browser, call GitHub/OSV, run a target project, install packages, or run the real-Redis integration suite. Backend tests mock OSV; no source files are sent to it. Go module downloads are disabled; the required Go modules must already be in the local module cache. Backend Node dependencies must already be installed (for a fresh checkout, install them separately before invoking the offline checks).

Run from the repository root:

```powershell
.\scripts\test-safe.ps1
```

The script exits nonzero on any failed command or if Compose no longer declares execution disabled or gains a Docker socket mount. The selected backend files use local mocks/fixtures; their results do not establish live Redis, GitHub, OSV, browser, Compose startup, Linux, or project-execution behavior.

On a clean developer machine, install the repository's test dependencies once before running the offline checks. These preparation commands may access package/module registries; they are not part of `test-safe.ps1`:

```powershell
npm ci --prefix backend
Push-Location .\cli
go mod download
Pop-Location
Push-Location .\frontend
go mod download
Pop-Location
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Compose reports missing `backend/.env` | Copy `backend/.env.example` only if no personal `.env` exists, then fill the required secrets and GitHub OAuth credentials. |
| `npm start` exits with `REDIS_URL is required` | `dotenv.config()` loads `.env` from the backend process working directory. The current local `backend/.env` must define `REDIS_URL` for direct Node startup, and a Redis server must be reachable at that URL. The supported Compose setup supplies `REDIS_URL=redis://redis:6379` to the backend container; Redis is not published to the host, so use `docker compose up --build -d --wait` from the repository root rather than running host `npm start` against Compose Redis. The backend intentionally has no in-memory fallback. |
| Backend exits during startup | Check Docker service logs with `docker compose logs backend redis`. Confirm the environment variable names, strong independent secrets, callback URL, and that Redis became healthy. Do not paste secret values into a bug report. |
| Port bind error | Close the other service using `5173` or `5000`, then retry. Compose publishes both only on loopback. |
| `/api/health` is unavailable or reports 503 | Inspect `docker compose ps` and `docker compose logs backend redis`; the backend requires Redis. |
| GitHub login returns to the UI with an error | Inspect only the sanitized callback stage/category with `docker compose logs --since 5m backend`. For `token_exchange` / `invalid_client_credentials`, ensure `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` belong to the same active OAuth App and that the secret has not been revoked or rotated. Verify that app's registered callback is exactly `http://localhost:5173/api/github/callback`. Do not print or share either value. |
| Browser requests fail CSRF/origin checks | Use the same `http://localhost:5173` origin, do not mix `localhost` and `127.0.0.1`, and reload before retrying. |
| GitHub deploy returns 503 | Expected: deployment and project execution are disabled. Static ZIP analysis uses the authenticated `/api/upload` route and does not build or run the submitted project. |
| Offline test script reports missing packages/modules | Install dependencies in a separately authorized preparation step. The script itself will not fetch them; Go module downloads remain disabled during test execution. |

## Bug report template

```text
Title:
Environment (OS/version, Docker/Compose version, browser, Node/Go version):
Luminicent branch/commit:
Scenario (startup, sign-in, upload denial, GitHub metadata, CLI, safe tests):
Steps to reproduce:
Expected result:
Actual result (include HTTP status and safe response text if relevant):
Reproducibility (always / intermittent / once):
Relevant logs (remove cookies, tokens, OAuth codes, private repository names, and personal data):
```
