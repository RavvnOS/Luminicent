import { randomUUID } from 'node:crypto';

export const SCAN_JOB_SCHEMA_VERSION = 1;
export const SCAN_WORKER_MESSAGE_SCHEMA_VERSION = 1;
export const SCAN_JOB_REPORT_SCHEMA_VERSION = '2.0.0';
export const SCAN_JOB_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_SCAN_JOB_ATTEMPTS = 10;

export const SCAN_JOB_STATES = Object.freeze([
  'queued',
  'running',
  'completed',
  'failed',
  'cancelled'
]);
export const SCAN_JOB_STAGES = Object.freeze([
  'queued',
  'starting',
  'extracting',
  'analyzing',
  'persisting_report',
  'completed',
  'failed',
  'cancelled'
]);

const SCAN_JOB_STATE_SET = new Set(SCAN_JOB_STATES);
const SCAN_JOB_STAGE_SET = new Set(SCAN_JOB_STAGES);
const FAILURE_CODES = new Set([
  'archive_invalid',
  'invalid_worker_output',
  'report_persistence_failed',
  'scan_failed',
  'worker_crashed',
  'worker_timeout',
  'worker_unavailable'
]);
const RUNNING_STAGE_RANK = new Map([
  ['starting', 0],
  ['extracting', 1],
  ['analyzing', 2],
  ['persisting_report', 3]
]);
const OWNER_ID_PATTERN = /^[1-9]\d{0,19}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REFERENCE_PATTERN = UUID_PATTERN;
const IDEMPOTENCY_KEY_PATTERN = /^[0-9a-f]{64}$/;
const JOB_KEYS = new Set([
  'id',
  'ownerId',
  'state',
  'createdAt',
  'updatedAt',
  'startedAt',
  'completedAt',
  'expiresAt',
  'progress',
  'stage',
  'attempt',
  'idempotencyKey',
  'archiveRef',
  'reportRef',
  'reportSchemaVersion',
  'failure'
]);
const WORKER_MESSAGE_KEYS = new Set([
  'schemaVersion',
  'jobId',
  'state',
  'sentAt',
  'reportRef',
  'failure'
]);
const ALLOWED_TRANSITIONS = Object.freeze({
  queued: new Set(['running', 'cancelled']),
  running: new Set(['completed', 'failed', 'cancelled']),
  completed: new Set(),
  failed: new Set(),
  cancelled: new Set()
});

const isPlainObject = (value) => value !== null
  && typeof value === 'object'
  && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype
    || Object.getPrototypeOf(value) === null);

const hasOnlyKeys = (value, allowedKeys) => Object.keys(value)
  .every((key) => allowedKeys.has(key));

const isTimestamp = (value) => typeof value === 'string'
  && Number.isFinite(Date.parse(value))
  && new Date(value).toISOString() === value;

const timestampAfter = (timestamp) => new Date(Math.max(
  Date.now(),
  Date.parse(timestamp) + 1
)).toISOString();

const validateFailure = (failure) => {
  if (!isPlainObject(failure) ||
      !hasOnlyKeys(failure, new Set(['code', 'retryable'])) ||
      !FAILURE_CODES.has(failure.code) ||
      typeof failure.retryable !== 'boolean') {
    throw new TypeError('Invalid scan job failure');
  }
  return failure;
};

export const validateScanJob = (job) => {
  if (!isPlainObject(job) || !hasOnlyKeys(job, JOB_KEYS) ||
      Object.keys(job).length !== JOB_KEYS.size) {
    throw new TypeError('Invalid scan job schema');
  }
  if (typeof job.id !== 'string' || !UUID_PATTERN.test(job.id) ||
      typeof job.ownerId !== 'string' || !OWNER_ID_PATTERN.test(job.ownerId) ||
      !SCAN_JOB_STATE_SET.has(job.state) ||
      !isTimestamp(job.createdAt) || !isTimestamp(job.updatedAt) ||
      (job.startedAt !== null && !isTimestamp(job.startedAt)) ||
      (job.completedAt !== null && !isTimestamp(job.completedAt)) ||
      !isTimestamp(job.expiresAt) ||
      !Number.isSafeInteger(job.progress) || job.progress < 0 || job.progress > 100 ||
      !SCAN_JOB_STAGE_SET.has(job.stage) ||
      !Number.isSafeInteger(job.attempt) || job.attempt < 0 ||
      job.attempt > MAX_SCAN_JOB_ATTEMPTS ||
      typeof job.idempotencyKey !== 'string' ||
      !IDEMPOTENCY_KEY_PATTERN.test(job.idempotencyKey) ||
      typeof job.archiveRef !== 'string' || !REFERENCE_PATTERN.test(job.archiveRef) ||
      (job.reportRef !== null &&
        (typeof job.reportRef !== 'string' || !REFERENCE_PATTERN.test(job.reportRef))) ||
      job.reportSchemaVersion !== SCAN_JOB_REPORT_SCHEMA_VERSION ||
      (job.failure !== null && !isPlainObject(job.failure))) {
    throw new TypeError('Invalid scan job fields');
  }

  if (Date.parse(job.updatedAt) < Date.parse(job.createdAt) ||
      Date.parse(job.expiresAt) <= Date.parse(job.createdAt) ||
      (job.startedAt !== null &&
        (Date.parse(job.startedAt) < Date.parse(job.createdAt) ||
          Date.parse(job.startedAt) > Date.parse(job.updatedAt))) ||
      (job.completedAt !== null &&
        (Date.parse(job.completedAt) < Date.parse(job.createdAt) ||
          Date.parse(job.completedAt) > Date.parse(job.updatedAt)))) {
    throw new TypeError('Invalid scan job timestamps');
  }

  if (job.state === 'queued') {
    if (job.startedAt !== null || job.completedAt !== null || job.progress !== 0 ||
        job.stage !== 'queued' || job.reportRef !== null || job.failure !== null) {
      throw new TypeError('Invalid queued scan job');
    }
  } else if (job.state === 'running') {
    if (job.startedAt === null || job.completedAt !== null || job.progress >= 100 ||
        !RUNNING_STAGE_RANK.has(job.stage) || job.reportRef !== null || job.failure !== null ||
        job.attempt < 1) {
      throw new TypeError('Invalid running scan job');
    }
  } else if (job.state === 'completed') {
    if (job.startedAt === null || job.completedAt === null || job.progress !== 100 ||
        job.stage !== 'completed' || job.reportRef === null || job.failure !== null ||
        job.attempt < 1) {
      throw new TypeError('Invalid completed scan job');
    }
  } else if (job.state === 'failed') {
    if (job.startedAt === null || job.completedAt === null || job.stage !== 'failed' ||
        job.reportRef !== null || job.failure === null || job.attempt < 1) {
      throw new TypeError('Invalid failed scan job');
    }
    validateFailure(job.failure);
  } else if (job.completedAt === null || job.stage !== 'cancelled' ||
      job.reportRef !== null || job.failure !== null) {
    throw new TypeError('Invalid cancelled scan job');
  }

  return job;
};

const freezeJob = (job) => Object.freeze({
  ...job,
  failure: job.failure === null ? null : Object.freeze({ ...job.failure })
});

export const createScanJob = (input, {
  now = Date.now(),
  retentionMs = SCAN_JOB_TTL_MS
} = {}) => {
  if (!isPlainObject(input) ||
      !hasOnlyKeys(input, new Set(['ownerId', 'idempotencyKey', 'archiveRef'])) ||
      typeof input.ownerId !== 'string' || !OWNER_ID_PATTERN.test(input.ownerId) ||
      typeof input.idempotencyKey !== 'string' ||
      !IDEMPOTENCY_KEY_PATTERN.test(input.idempotencyKey) ||
      typeof input.archiveRef !== 'string' || !REFERENCE_PATTERN.test(input.archiveRef) ||
      !Number.isSafeInteger(now) ||
      !Number.isSafeInteger(retentionMs) || retentionMs < 1 ||
      retentionMs > SCAN_JOB_TTL_MS ||
      !Number.isFinite(new Date(now).getTime()) ||
      !Number.isFinite(new Date(now + retentionMs).getTime())) {
    throw new TypeError('Invalid scan job input');
  }

  const timestamp = new Date(now).toISOString();
  const job = {
    id: randomUUID(),
    ownerId: input.ownerId,
    state: 'queued',
    createdAt: timestamp,
    updatedAt: timestamp,
    startedAt: null,
    completedAt: null,
    expiresAt: new Date(now + retentionMs).toISOString(),
    progress: 0,
    stage: 'queued',
    attempt: 0,
    idempotencyKey: input.idempotencyKey,
    archiveRef: input.archiveRef,
    reportRef: null,
    reportSchemaVersion: SCAN_JOB_REPORT_SCHEMA_VERSION,
    failure: null
  };
  validateScanJob(job);
  return freezeJob(job);
};

export const transitionScanJob = (job, state, details = {}) => {
  validateScanJob(job);
  if (!SCAN_JOB_STATE_SET.has(state) || !ALLOWED_TRANSITIONS[job.state].has(state) ||
      !isPlainObject(details) ||
      !hasOnlyKeys(details, new Set(['reportRef', 'failure']))) {
    throw new TypeError('Invalid scan job state transition');
  }

  const updatedAt = timestampAfter(job.updatedAt);
  const updated = {
    ...job,
    state,
    updatedAt,
    startedAt: job.startedAt,
    completedAt: null,
    stage: job.stage,
    progress: job.progress,
    attempt: job.attempt,
    reportRef: null,
    failure: null
  };

  if (state === 'running') {
    updated.startedAt = updatedAt;
    updated.stage = 'starting';
    updated.attempt = Math.max(1, job.attempt);
  } else {
    updated.completedAt = updatedAt;
    updated.stage = state;
    if (state === 'completed') {
      if (typeof details.reportRef !== 'string' ||
          !REFERENCE_PATTERN.test(details.reportRef) ||
          details.failure !== undefined) {
        throw new TypeError('Completed scan jobs require a valid report reference');
      }
      updated.progress = 100;
      updated.reportRef = details.reportRef;
    } else if (state === 'failed') {
      if (details.reportRef !== undefined || details.failure === undefined) {
        throw new TypeError('Failed scan jobs require structured failure information');
      }
      validateFailure(details.failure);
      updated.failure = { ...details.failure };
    } else if (details.reportRef !== undefined || details.failure !== undefined) {
      throw new TypeError('Cancelled scan jobs cannot contain report or failure data');
    }
  }

  validateScanJob(updated);
  return freezeJob(updated);
};

export const updateScanJobProgress = (job, progress, stage) => {
  validateScanJob(job);
  if (job.state !== 'running' ||
      !Number.isSafeInteger(progress) || progress < job.progress || progress > 99 ||
      !RUNNING_STAGE_RANK.has(stage) ||
      RUNNING_STAGE_RANK.get(stage) < RUNNING_STAGE_RANK.get(job.stage)) {
    throw new TypeError('Invalid scan job progress update');
  }
  const updated = {
    ...job,
    updatedAt: timestampAfter(job.updatedAt),
    progress,
    stage
  };
  validateScanJob(updated);
  return freezeJob(updated);
};

export const updateScanJobAttempt = (job, expectedAttempt) => {
  validateScanJob(job);
  if (job.state !== 'queued' ||
      !Number.isSafeInteger(expectedAttempt) || expectedAttempt !== job.attempt ||
      job.attempt >= MAX_SCAN_JOB_ATTEMPTS) {
    throw new TypeError('Invalid scan job retry metadata update');
  }
  const updated = {
    ...job,
    updatedAt: timestampAfter(job.updatedAt),
    attempt: job.attempt + 1
  };
  validateScanJob(updated);
  return freezeJob(updated);
};

const validateWorkerMessage = (message) => {
  if (!isPlainObject(message) || !hasOnlyKeys(message, WORKER_MESSAGE_KEYS) ||
      Object.keys(message).length !== WORKER_MESSAGE_KEYS.size ||
      message.schemaVersion !== SCAN_WORKER_MESSAGE_SCHEMA_VERSION ||
      typeof message.jobId !== 'string' || !UUID_PATTERN.test(message.jobId) ||
      !['running', 'completed', 'failed', 'cancelled'].includes(message.state) ||
      !isTimestamp(message.sentAt) ||
      (message.reportRef !== null &&
        (typeof message.reportRef !== 'string' || !REFERENCE_PATTERN.test(message.reportRef))) ||
      (message.failure !== null && !isPlainObject(message.failure))) {
    throw new TypeError('Invalid worker message');
  }
  if (message.failure !== null) validateFailure(message.failure);
  return message;
};

export const applyScanWorkerMessage = (job, rawMessage) => {
  validateScanJob(job);
  const message = validateWorkerMessage(rawMessage);
  if (message.jobId !== job.id) {
    throw new TypeError('Worker message job mismatch');
  }
  return transitionScanJob(job, message.state, {
    ...(message.reportRef === null ? {} : { reportRef: message.reportRef }),
    ...(message.failure === null ? {} : { failure: message.failure })
  });
};

export const scanJobBelongsToOwner = (job, ownerId) => {
  validateScanJob(job);
  return typeof ownerId === 'string' && job.ownerId === ownerId;
};

export const scanWorker = Object.freeze({
  getStatus() {
    return Object.freeze({
      state: 'unavailable',
      reason: 'isolated_worker_not_configured'
    });
  },
  isAvailable() {
    return false;
  },
  async submit(rawJob) {
    validateScanJob(rawJob);
    throw Object.assign(new Error('Isolated scan worker is unavailable'), {
      code: 'SCAN_WORKER_UNAVAILABLE'
    });
  },
  async cancel(rawJob) {
    validateScanJob(rawJob);
    throw Object.assign(new Error('Isolated scan worker is unavailable'), {
      code: 'SCAN_WORKER_UNAVAILABLE'
    });
  }
});
