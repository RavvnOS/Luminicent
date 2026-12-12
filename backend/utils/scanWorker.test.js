import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  applyScanWorkerMessage,
  createScanJob,
  MAX_SCAN_JOB_ATTEMPTS,
  SCAN_JOB_REPORT_SCHEMA_VERSION,
  scanJobBelongsToOwner,
  scanWorker,
  transitionScanJob,
  updateScanJobAttempt,
  updateScanJobProgress,
  validateScanJob
} from './scanWorker.js';

const ownerId = '12345';
const idempotencyKey = createHash('sha256').update('request-1').digest('hex');
const archiveRef = '123e4567-e89b-42d3-a456-426614174001';
const reportRef = '123e4567-e89b-42d3-a456-426614174002';
const createJob = (overrides = {}) => createScanJob({
  ownerId,
  idempotencyKey,
  archiveRef,
  ...overrides
}, { now: Date.parse('2026-03-01T10:00:00.000Z') });
const failedDetails = { failure: { code: 'worker_timeout', retryable: true } };

test('creates the canonical, metadata-only scan job', () => {
  const job = createJob();
  assert.deepEqual(Object.keys(job).sort(), [
    'archiveRef',
    'attempt',
    'completedAt',
    'createdAt',
    'expiresAt',
    'failure',
    'id',
    'idempotencyKey',
    'ownerId',
    'progress',
    'reportRef',
    'reportSchemaVersion',
    'stage',
    'startedAt',
    'state',
    'updatedAt'
  ]);
  assert.match(job.id, /^[0-9a-f-]{36}$/i);
  assert.equal(job.state, 'queued');
  assert.equal(job.createdAt, job.updatedAt);
  assert.equal(job.startedAt, null);
  assert.equal(job.completedAt, null);
  assert.equal(job.progress, 0);
  assert.equal(job.stage, 'queued');
  assert.equal(job.attempt, 0);
  assert.equal(job.reportSchemaVersion, SCAN_JOB_REPORT_SCHEMA_VERSION);
  assert.equal(job.reportRef, null);
  assert.equal(job.failure, null);
  assert.equal(Object.hasOwn(job, 'archiveContents'), false);
  assert.equal(Object.hasOwn(job, 'sessionToken'), false);
  assert.equal(Object.isFrozen(job), true);
  assert.equal(validateScanJob(job), job);
});

test('rejects invalid input and malformed persisted job data', () => {
  assert.throws(() => createScanJob({
    ownerId,
    idempotencyKey,
    archiveRef: 'C:\\private\\archive.zip'
  }), /Invalid scan job input/);
  assert.throws(() => createScanJob({
    ownerId,
    idempotencyKey: 'raw-secret-token',
    archiveRef
  }), /Invalid scan job input/);
  assert.throws(() => createScanJob({
    ownerId,
    idempotencyKey,
    archiveRef,
    command: 'execute uploaded project'
  }), /Invalid scan job input/);
  assert.throws(() => createScanJob({
    ownerId,
    idempotencyKey,
    archiveRef
  }, { now: Number.MAX_SAFE_INTEGER }), /Invalid scan job input/);

  const job = createJob();
  for (const invalid of [
    { ...job, progress: 101 },
    { ...job, state: 'succeeded' },
    { ...job, ownerId: '0' },
    { ...job, attempt: MAX_SCAN_JOB_ATTEMPTS + 1 },
    { ...job, reportSchemaVersion: '1.0.0' },
    { ...job, archiveContents: 'never persist archive bytes' }
  ]) {
    assert.throws(() => validateScanJob(invalid), /Invalid scan job/);
  }
});

test('allows every canonical lifecycle transition with required terminal metadata', () => {
  const queued = createJob();
  const running = transitionScanJob(queued, 'running');
  assert.equal(running.state, 'running');
  assert.equal(running.stage, 'starting');
  assert.equal(running.attempt, 1);
  assert.ok(running.startedAt);
  assert.equal(running.completedAt, null);

  const completed = transitionScanJob(running, 'completed', {
    reportRef
  });
  assert.equal(completed.state, 'completed');
  assert.equal(completed.progress, 100);
  assert.equal(completed.stage, 'completed');
  assert.equal(completed.reportRef, reportRef);
  assert.ok(completed.completedAt);

  const failed = transitionScanJob(running, 'failed', failedDetails);
  assert.equal(failed.state, 'failed');
  assert.deepEqual(failed.failure, failedDetails.failure);
  assert.ok(failed.completedAt);

  const cancelledBeforeStart = transitionScanJob(queued, 'cancelled');
  assert.equal(cancelledBeforeStart.state, 'cancelled');
  assert.equal(cancelledBeforeStart.startedAt, null);
  assert.ok(cancelledBeforeStart.completedAt);

  const cancelledWhileRunning = transitionScanJob(running, 'cancelled');
  assert.equal(cancelledWhileRunning.state, 'cancelled');
  assert.ok(cancelledWhileRunning.startedAt);
  assert.ok(cancelledWhileRunning.completedAt);
});

test('rejects every prohibited transition and keeps terminal jobs immutable', () => {
  const queued = createJob();
  const running = transitionScanJob(queued, 'running');
  const terminalJobs = [
    transitionScanJob(running, 'completed', { reportRef }),
    transitionScanJob(running, 'failed', failedDetails),
    transitionScanJob(running, 'cancelled')
  ];

  assert.throws(() => transitionScanJob(queued, 'completed', {
    reportRef
  }), /Invalid scan job state transition/);
  assert.throws(() => transitionScanJob(queued, 'failed', failedDetails),
    /Invalid scan job state transition/);
  assert.throws(() => transitionScanJob(queued, 'queued'), /Invalid scan job state transition/);
  assert.throws(() => transitionScanJob(running, 'queued'), /Invalid scan job state transition/);
  assert.throws(() => transitionScanJob(running, 'completed'), /report reference/);
  assert.throws(() => transitionScanJob(running, 'failed'), /failure information/);
  for (const job of terminalJobs) {
    for (const nextState of ['queued', 'running', 'completed', 'failed', 'cancelled']) {
      assert.throws(() => transitionScanJob(job, nextState), /Invalid scan job state transition/);
    }
  }
});

test('progress is bounded, monotonic, stage ordered, and unavailable after terminal state', () => {
  const running = transitionScanJob(createJob(), 'running');
  const extracting = updateScanJobProgress(running, 20, 'extracting');
  const analyzing = updateScanJobProgress(extracting, 20, 'analyzing');
  assert.equal(analyzing.progress, 20);
  assert.throws(() => updateScanJobProgress(analyzing, 19, 'analyzing'),
    /Invalid scan job progress update/);
  assert.throws(() => updateScanJobProgress(analyzing, 100, 'analyzing'),
    /Invalid scan job progress update/);
  assert.throws(() => updateScanJobProgress(analyzing, 25, 'extracting'),
    /Invalid scan job progress update/);
  assert.throws(() => updateScanJobProgress(createJob(), 1, 'starting'),
    /Invalid scan job progress update/);
  const completed = transitionScanJob(analyzing, 'completed', {
    reportRef
  });
  assert.throws(() => updateScanJobProgress(completed, 100, 'persisting_report'),
    /Invalid scan job progress update/);
});

test('retry metadata is bounded and only changes queued jobs', () => {
  let queued = createJob();
  for (let attempt = 0; attempt < MAX_SCAN_JOB_ATTEMPTS; attempt += 1) {
    queued = updateScanJobAttempt(queued, queued.attempt);
  }
  assert.equal(queued.attempt, MAX_SCAN_JOB_ATTEMPTS);
  assert.throws(() => updateScanJobAttempt(queued, queued.attempt),
    /Invalid scan job retry metadata update/);
  assert.throws(() => updateScanJobAttempt(queued, queued.attempt - 1),
    /Invalid scan job retry metadata update/);
  assert.equal(transitionScanJob(queued, 'running').attempt, MAX_SCAN_JOB_ATTEMPTS);
  assert.throws(() => updateScanJobAttempt(
    transitionScanJob(createJob(), 'running'),
    1
  ), /Invalid scan job retry metadata update/);
});

test('validates canonical worker messages and owner verification', () => {
  const job = createJob();
  const message = {
    schemaVersion: 1,
    jobId: job.id,
    state: 'running',
    sentAt: new Date().toISOString(),
    reportRef: null,
    failure: null
  };
  assert.equal(applyScanWorkerMessage(job, message).state, 'running');
  assert.equal(scanJobBelongsToOwner(job, ownerId), true);
  assert.equal(scanJobBelongsToOwner(job, '67890'), false);
  assert.throws(() => applyScanWorkerMessage(job, {
    ...message,
    state: 'succeeded'
  }), /Invalid worker message/);
  assert.throws(() => applyScanWorkerMessage(job, {
    ...message,
    sessionToken: 'must not be accepted'
  }), /Invalid worker message/);
});

test('worker stays unavailable and never dispatches jobs', async () => {
  const job = createJob();
  assert.deepEqual(scanWorker.getStatus(), {
    state: 'unavailable',
    reason: 'isolated_worker_not_configured'
  });
  assert.equal(scanWorker.isAvailable(), false);
  await assert.rejects(scanWorker.submit(job), { code: 'SCAN_WORKER_UNAVAILABLE' });
  await assert.rejects(scanWorker.cancel(job), { code: 'SCAN_WORKER_UNAVAILABLE' });
});
