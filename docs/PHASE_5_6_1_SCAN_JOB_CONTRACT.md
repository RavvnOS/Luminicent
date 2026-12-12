# Phase 5.6.1 — Canonical ScanJob Contract

## Scope

This phase defines and persists scan-job metadata. It does not activate a queue
or worker, dispatch an analyzer, or connect ZIP submissions to the job store.
The existing synchronous ZIP Static Scan path and its report schema remain
unchanged. GitHub scanning, CLI integration, and deployment orchestration are
outside this contract.

## Canonical schema

Jobs are strict JSON objects with exactly these fields. Unknown fields are
rejected.

| Field | Type and constraints |
|---|---|
| `id` | Server-generated UUID string. |
| `ownerId` | Authenticated owner ID as a string matching `[1-9][0-9]{0,19}`. |
| `state` | `queued`, `running`, `completed`, `failed`, or `cancelled`. |
| `createdAt`, `updatedAt` | UTC ISO-8601 timestamps with millisecond precision. `updatedAt` cannot precede creation. |
| `startedAt` | Nullable UTC timestamp; null until processing starts. |
| `completedAt` | Nullable UTC timestamp; non-null for terminal jobs. |
| `expiresAt` | UTC timestamp later than `createdAt`; Redis expires the record at the configured retention. |
| `progress` | Integer from 0 through 100. It cannot decrease; 100 is reserved for completion. |
| `stage` | `queued`, `starting`, `extracting`, `analyzing`, `persisting_report`, `completed`, `failed`, or `cancelled`. Active stages advance in that order. |
| `attempt` | Integer from 0 through 10. A queued job starts at 0; a running job has an attempt of at least 1. |
| `idempotencyKey` | Lowercase 64-character SHA-256 hex digest of the caller's idempotency token. The raw token is not stored. |
| `archiveRef` | Opaque UUID reference; it is not archive content, a credential, or a filesystem path. |
| `reportRef` | Null until completion; then an opaque UUID reference. |
| `reportSchemaVersion` | Exactly `2.0.0`. |
| `failure` | Null except for failed jobs; then `{ "code": <enum>, "retryable": <boolean> }`. Failure codes are `archive_invalid`, `invalid_worker_output`, `report_persistence_failed`, `scan_failed`, `worker_crashed`, `worker_timeout`, and `worker_unavailable`. Arbitrary messages and stack traces are not accepted. |

The creation API accepts only `ownerId`, `idempotencyKey`, and `archiveRef`.
Session tokens, credentials, archive bytes, report bodies, commands, and
filesystem paths are not part of the job contract.

## Lifecycle

| Current state | Allowed next state |
|---|---|
| `queued` | `running`, `cancelled` |
| `running` | `completed`, `failed`, `cancelled` |
| `completed` | none |
| `failed` | none |
| `cancelled` | none |

`queued → running` records `startedAt`. Completion requires a valid `reportRef`,
sets progress to 100 and records `completedAt`. Failure requires a structured
failure object. Cancellation has no report or failure payload. Each Redis
transition includes the caller's expected current state; a stale state,
missing job, or owner mismatch returns no job. An illegal transition from the
expected state is rejected.

Progress changes are permitted only while running, are integer-bounded to
0–99, cannot decrease, and cannot move to an earlier active stage. Retry
metadata can be advanced only for a queued job and must match its expected
attempt count. These metadata operations do not implement retries or requeue a
terminal job.

## Redis data model and guarantees

The canonical job methods extend `createRedisScanRecordStore`; the existing
scan-record methods and keys remain compatible and unchanged.

With the default `luminicent` prefix:

- Job: `luminicent:{<ownerId>}:scan-job:<uuid>`
- Idempotency mapping: `luminicent:{<ownerId>}:scan-job-idempotency:<sha256>`
- Existing legacy scan record: `luminicent:scan-record:<uuid>` (unchanged)

The owner hash tag keeps each job and its idempotency mapping in the same Redis
Cluster slot. Job and idempotency keys receive the same TTL, defaulting to 30
days. Configured scan-record retention may shorten job retention; job retention
is capped at 30 days. Redis TTL is enforced on reads and updates preserve the
remaining TTL. Expired records are not returned.

Creation uses one Lua script to atomically create the job and idempotency
mapping. Repeating the same owner/key/archive reference returns the existing
job with `created: false`. Reusing the key for a different archive reference
returns `SCAN_IDEMPOTENCY_CONFLICT`.

Transitions, progress changes, and retry metadata use a Redis Lua
compare-and-set against the exact previously-read JSON value, check the
embedded owner and job IDs, require a live TTL, and preserve the remaining TTL.
Concurrent stale updates cannot overwrite a newer value. Redis errors are
surfaced; no in-memory fallback is used.

`getJob(id, ownerId)` and `getOwnedJob(id, ownerId)` both require an owner and
perform Redis-side owner verification. There is intentionally no unscoped
retrieval method.

## Tests

Focused Node tests cover contract validation, allowed and prohibited
transitions, terminal immutability, progress bounds/monotonicity, retry
metadata, owner isolation, idempotency behavior, concurrent state updates,
TTL expiry, and worker unavailability. Redis integration tests exercise the
same guarantees against a loopback Redis instance when
`REDIS_INTEGRATION_URL` is configured. The existing opt-in Redis restart probe
now seeds and verifies a canonical ScanJob.

Passing mocked Redis tests do not establish Redis persistence or restart
durability. The real-Redis integration and restart tests must be run in an
environment that provides the configured disposable loopback Redis service.

## Explicitly unsupported in this phase

- No queue consumer, worker loop, job claiming, analyzer dispatch, or
  background scan execution.
- No ZIP route or dashboard integration with this job store.
- No report body persistence or report retrieval implementation.
- No cancellation of active analyzer work, retry scheduling, timeout recovery,
  or abandoned-job recovery.
- No changes to the synchronous ZIP Static Scan workflow, GitHub scan path,
  CLI, deployment orchestration, or report schema `2.0.0`.
