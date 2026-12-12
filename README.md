# Luminicent

Luminicent is a static application-security and project-readiness analysis platform.
It accepts authenticated local ZIP archives or GitHub repository metadata in a
web workflow, runs bounded source, dependency, configuration, and production
checks, and returns a structured report with findings, evidence, coverage, and
limitations.

The normal scanning workflow is static. It does not execute target project
code, install target dependencies, build target applications, or start target
containers. Building and runtime deployment remain disabled until an isolated
execution architecture is implemented and validated.

## Supported capabilities

| Area | Status |
|---|---|
| Authenticated ZIP upload and extraction | Implemented with bounded size, path, archive, and access controls |
| JavaScript/TypeScript AST and taint analysis | Implemented for selected frameworks and bounded interprocedural/cross-file flows |
| Python AST and taint analysis | Implemented for selected sources, sinks, helpers, collections, classes, branches, and framework patterns |
| Dependency analysis | Partial: selected npm and Python lock/requirements formats; unsupported ecosystems remain explicit |
| Infrastructure/configuration analysis | Partial: selected Docker, Compose, Kubernetes, AWS, and Azure findings |
| Vulnerability report rendering | Implemented in the Go-served browser UI |
| Report validation and integrity | Implemented with versioned validation and server-derived report signing |
| GitHub OAuth and repository metadata | Implemented through the backend and Go reverse proxy |
| Redis-backed sessions and report storage | Implemented with owner-scoped access controls; live Redis behavior requires integration verification |
| Go frontend | Implemented as a `net/http`, `html/template`, and embedded static-assets application |
| Go CLI acquisition and local tools | Implemented for selected acquisition and command workflows |
| CLI authenticated backend scan handoff | Not complete; the CLI and browser/session authentication contracts are currently incompatible |
| Project builds and runtime analysis | Not implemented; intentionally fail closed |
| Isolated worker/sandbox | Not implemented or production-validated |

Static findings are evidence-backed to the extent supported by the selected
analysis model. A completed check with zero findings is not proof that a project
is secure. Unsupported, partial, skipped, and failed coverage is preserved in
the report rather than converted to a clean result.

## Architecture

```text
Browser
  -> Go net/http frontend
       -> same-origin /api and /socket.io proxy
            -> Node.js/Express backend
                 -> static AST/source/dependency/analyzer modules
                 -> Redis sessions/report storage
                 -> GitHub OAuth/API integration
```

### Backend

The backend is a Node.js/Express application in `backend/`. It handles:

- GitHub OAuth and browser sessions
- Owner-scoped access control
- Bounded ZIP acquisition and extraction
- Static JavaScript/TypeScript and Python analysis
- Dependency and infrastructure/configuration checks
- Report validation, signing, persistence, and retrieval
- Socket.IO status reporting

Project execution remains disabled and the backend does not have a validated
isolated worker boundary.

### Go frontend

The active browser UI is implemented in `frontend/` using Go, `html/template`,
embedded static assets, and a same-origin reverse proxy. The Go server proxies
HTTP API calls and Socket.IO traffic to the backend. `frontend/src` is retained
source but is not the deployed Compose UI.

### Go CLI

The CLI is in `cli/`. It provides command structure, acquisition-oriented
tests, validation, and version/help behavior. It does not currently complete
the authenticated owner-scoped browser scan workflow.

### Persistence

Redis is required for sessions and report persistence. Reports are validated and
checked for integrity before retrieval. Redis availability is not backup,
high availability, or disaster recovery. Live AOF/restart behavior must be
verified with the isolated integration service.

## Technology

- Backend: Node.js, Express, Socket.IO, Redis, Passport-style GitHub OAuth
- Analysis: `@babel/parser`, Lezer Python parsing, custom AST taint models
- Frontend: Go `net/http`, `html/template`, embedded HTML/CSS/JavaScript
- CLI: Go and Cobra
- Containers: Docker Compose
- Tests: Node.js `node:test`, Go testing, Playwright, Redis integration helpers

Representative dependencies and toolchain floors are defined in
`backend/package.json`, `cli/go.mod`, `frontend/go.mod`, and
`docker-compose.yml`.

## Project structure

```text
backend/
  routes/                 HTTP APIs
  utils/ast/              JavaScript/TypeScript AST and taint analysis
  utils/pythonAstAnalyzer.js
  utils/dependencyAnalyzer.js
  utils/infrastructureAnalyzer.js
  utils/productionAnalyzer.js
  utils/reportIntegrity.js
  utils/redisPersistence.js
  integration-tests/      Redis integration tests
  test-utils/             isolated Redis and test helpers
frontend/                 Go-served browser UI
cli/                      Go CLI
docs/                     architecture and verification documents
scripts/test-safe.ps1     offline-safe local validation script
docker-compose.yml        loopback-bound local Compose stack
TESTING.md                detailed setup and test guidance
```

## Installation and local startup

### Prerequisites

- Docker Desktop with Docker Compose v2
- Node.js 18+ for the backend and local secret generation
- Go 1.27.1+ for the CLI
- Go 1.24+ for the frontend
- A GitHub OAuth application for interactive authentication

Copy the private environment template only if no personal environment file
exists:

```powershell
if (-not (Test-Path .\backend\.env)) {
  Copy-Item .\backend\.env.example .\backend\.env
}
```

Generate independent secrets:

```powershell
node -p "require('node:crypto').randomBytes(32).toString('base64url')"
```

Set `LUMINICENT_API_TOKEN`, `SESSION_SECRET`, `GITHUB_CLIENT_ID`, and
`GITHUB_CLIENT_SECRET` in `backend/.env`. Also confirm the GitHub OAuth callback:

```text
http://localhost:5173/api/github/callback
```

Do not commit `.env`, OAuth secrets, session secrets, API tokens, or private
keys.

Start the local stack:

```powershell
docker compose config --quiet
docker compose up --build -d --wait
```

Open `http://localhost:5173`. The backend health endpoint is available at
`http://127.0.0.1:5000/api/health`; it requires Redis and reports static
execution as unavailable.

Stop the stack:

```powershell
docker compose down
```

Do not use `docker compose down -v` unless local Redis state should be deleted.

### Direct component startup

Backend:

```powershell
Copy-Item backend/.env.example backend/.env
npm ci --prefix backend
npm start --prefix backend
```

The direct backend process must receive `REDIS_URL` and a reachable Redis
service.

Go frontend:

```powershell
cd frontend
go run .
```

The frontend defaults to `HOST=0.0.0.0`, `PORT=5173`, and
`BACKEND_URL=http://localhost:5000`.

CLI:

```powershell
cd cli
go run . --help
go run . version
```

The CLI's backend scan handoff should not be presented as an end-to-end
authenticated scan until the browser-session and bearer-auth contracts align.

## Usage

1. Start the Compose stack.
2. Sign in through GitHub to create an owner-scoped browser session.
3. Upload a ZIP for static analysis.
4. Review findings, coverage states, evidence, and limitations.
5. Retrieve saved reports only through an authorized owner-scoped session.
6. GitHub repository metadata can be listed after OAuth sign-in.

GitHub deploy and runtime execution are intentionally disabled. Static ZIP
scanning does not build or run uploaded project code.

## Testing

Backend unit tests:

```powershell
npm test --prefix backend
```

Targeted P2 taint and benchmark tests:

```powershell
cd backend
node --test utils/ast/taint/taintAnalyzer.test.js utils/ast/taint/projectTaintCoordinator.test.js benchmarks/js-ts/p2-cases.test.js scripts/run-p2-benchmark.test.js
```

P1 and P2 benchmark runners:

```powershell
cd backend
node scripts/run-js-ts-benchmark.js
node scripts/run-p2-benchmark.js
```

Go frontend:

```powershell
cd frontend
go test ./...
```

Go CLI:

```powershell
cd cli
go test ./...
```

Frontend browser static-report tests:

```powershell
node --test frontend/static/js/app.test.cjs
```

Redis integration test without a user Redis instance:

```powershell
cd backend
npm run test:integration:isolated
```

The Redis wrapper uses an isolated disposable service where available. It must
not be run against an existing unowned Redis instance.

Offline-safe local validation:

```powershell
.\scripts\test-safe.ps1
```

The script uses mocks/fixtures and does not start Docker, use a real browser,
call GitHub/OSV, run target code, or verify live Redis. The backend test suite
is broader than this offline script and must be run separately for complete
backend verification.

Browser E2E tests use Playwright only when explicitly selected and configured:

```powershell
cd backend
npm run test:e2e
```

## Security and limitations

- Static analysis does not execute target application code.
- Target project dependencies are not installed during normal scanning.
- Project build, runtime, Docker, and deployment paths remain disabled.
- No isolated worker or sandbox boundary has been production-validated.
- Framework, language, taint, sanitizer, and sink coverage is bounded.
- Partial and unsupported analysis is not evidence of safety.
- Dependency analysis covers selected ecosystems and lockfile formats.
- Finding identity, remediation, severity, and risk scores are not exploit
  probabilities.
- Redis persistence is owner-scoped and validated, but is not a high-availability
  or backup solution.
- GitHub OAuth secrets and session/report integrity secrets must remain private.
- Do not expose Luminicent as an untrusted public multi-tenant service without
  additional isolation and operational controls.

P2 benchmark and implementation evidence remain bounded and independently
reviewed benchmark ground truth is pending. No P2 output is described as
independent real-world accuracy.

## Roadmap

- Complete the isolated acquisition-to-analysis workflow
- Implement and validate a disposable worker/sandbox with resource, network,
  cleanup, cancellation, and egress controls
- Expand AST, taint, framework, sanitizer, and cross-file coverage
- Complete the CLI/backend owner-session authentication contract
- Expand dependency ecosystems and infrastructure coverage
- Add bounded dynamic testing only after isolation is validated
- Improve persisted report history, evidence, and replay
- Add operational hardening, Linux release validation, and recovery testing
- Keep unsupported and partial checks visible in public reports

## License

No license file is currently selected. Add an approved license before
commercial or public redistribution.
