import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  createRedisReportStore,
  createRedisScanRecordStore,
  createRedisSessionRegistry,
  MAX_PERSISTED_REPORT_BYTES,
  MAX_REPORTS_PER_OWNER,
  validateRedisConfiguration
} from './redisPersistence.js';

class RedisContractMock {
  values = new Map();
  sortedSets = new Map();

  async time() {
    const now = Date.now();
    return [String(Math.floor(now / 1000)), String((now % 1000) * 1000)];
  }

  async eval(script, { keys, arguments: args }) {
    if (script.includes('luminicent:create-scan-job')) {
      const currentIdempotency = this.values.get(keys[1]);
      if (currentIdempotency && currentIdempotency.expiresAt <= Date.now()) {
        this.values.delete(keys[1]);
      }
      const idempotencyEntry = this.values.get(keys[1]);
      if (idempotencyEntry) {
        const idempotency = JSON.parse(idempotencyEntry.value);
        if (idempotency.archiveRef !== args[2]) return [-2, ''];
        return [0, idempotency.id];
      }
      if (this.values.has(keys[0])) return [-1, ''];
      const ttl = Number(args[3]);
      const expiresAt = Date.now() + ttl;
      const job = JSON.parse(args[0]);
      this.values.set(keys[0], { value: args[0], expiresAt });
      this.values.set(keys[1], {
        value: JSON.stringify({ id: job.id, archiveRef: args[2] }),
        expiresAt
      });
      return [1, job.id];
    }
    if (script.includes('luminicent:update-scan-job')) {
      const entry = this.values.get(keys[0]);
      if (!entry || entry.expiresAt <= Date.now() || entry.value !== args[0]) return null;
      const current = JSON.parse(entry.value);
      if (current.ownerId !== args[1] || current.id !== args[2]) return null;
      entry.value = args[3];
      return entry.value;
    }
    if (script.includes('luminicent:create-capability')) {
      assert.match(script, /local ttl = tonumber\(ARGV\[1\]\)/);
      assert.match(script, /local max = tonumber\(ARGV\[2\]\)/);
      assert.match(script, /cjson\.decode\(ARGV\[3\]\)/);
      assert.match(script, /record\.expiresAt, ARGV\[4\]/);
      assert.match(script, /local now = tonumber\(ARGV\[5\]\)/);
      assert.doesNotMatch(script, /redis\.call\('TIME'\)/);
      const [ttl, max, value, sessionId, nowValue] = args;
      const now = Number(nowValue);
      const index = this.sortedSets.get(keys[1]) || new Map();
      for (const [id, expiresAt] of index) {
        if (expiresAt <= Number(now)) index.delete(id);
      }
      this.sortedSets.set(keys[1], index);
      if (index.size >= Number(max)) return 0;
      if (this.values.has(keys[0])) return -1;
      const record = JSON.parse(value);
      record.expiresAt = now + Number(ttl);
      this.values.set(keys[0], {
        value: JSON.stringify(record),
        expiresAt: now + Number(ttl)
      });
      index.set(sessionId, Number(now) + Number(ttl));
      return 1;
    }
    if (script.includes('luminicent:get-owned')) {
      const entry = this.values.get(keys[0]);
      if (!entry || entry.expiresAt <= Date.now()) return null;
      const record = JSON.parse(entry.value);
      return record.ownerId === args[0] ? entry.value : null;
    }
    if (script.includes('luminicent:delete-capability')) {
      const entry = this.values.get(keys[0]);
      if (!entry) return 0;
      const record = JSON.parse(entry.value);
      if (record.ownerId !== args[0] || record.tokenDigest !== args[1]) return 0;
      this.values.delete(keys[0]);
      this.sortedSets.get(keys[1])?.delete(args[2]);
      return 1;
    }
    if (script.includes('luminicent:create-scan-record')) {
      if (this.values.has(keys[0])) return 0;
      this.values.set(keys[0], { value: args[0], expiresAt: Infinity });
      return 1;
    }
    if (script.includes('luminicent:create-report')) {
      const existingMapping = this.values.get(keys[2]);
      if (existingMapping && existingMapping.expiresAt <= Date.now()) {
        this.values.delete(keys[2]);
      }
      if (this.values.has(keys[2])) return 2;
      if (this.values.has(keys[0]) || this.values.has(keys[1])) return -1;
      const index = this.sortedSets.get(keys[3]) || new Map();
      for (const id of [...index.keys()]) {
        const ownerId = args[4];
        const prefix = args[8];
        const data = this.values.get(`${prefix}:{${ownerId}}:report:${id}`);
        const metadata = this.values.get(`${prefix}:{${ownerId}}:report-metadata:${id}`);
        if (!data || !metadata || data.expiresAt <= Date.now() ||
            metadata.expiresAt <= Date.now()) {
          this.values.delete(`${prefix}:{${ownerId}}:report:${id}`);
          this.values.delete(`${prefix}:{${ownerId}}:report-metadata:${id}`);
          index.delete(id);
        }
      }
      this.sortedSets.set(keys[3], index);
      if (index.size >= Number(args[3])) return 0;
      const ttl = Number(args[2]);
      const expiresAt = Date.now() + ttl;
      this.values.set(keys[0], { value: args[0], expiresAt });
      this.values.set(keys[1], { value: args[1], expiresAt });
      this.values.set(keys[2], { value: args[5], expiresAt });
      index.set(args[5], Number(args[6]));
      return 1;
    }
    if (script.includes('luminicent:get-report')) {
      const report = this.values.get(keys[0]);
      const metadata = this.values.get(keys[1]);
      if (!report || !metadata || report.expiresAt <= Date.now() ||
          metadata.expiresAt <= Date.now()) return null;
      const parsed = JSON.parse(metadata.value);
      if (parsed.ownerId !== args[0] || parsed.id !== args[1]) return null;
      return [report.value, metadata.value];
    }
    if (script.includes('luminicent:list-report-ids')) {
      const index = this.sortedSets.get(keys[0]);
      if (!index) return [];
      const ownerId = args[0];
      const prefix = args[1];
      for (const id of [...index.keys()]) {
        const report = this.values.get(`${prefix}:{${ownerId}}:report:${id}`);
        const metadata = this.values.get(`${prefix}:{${ownerId}}:report-metadata:${id}`);
        if (!report || !metadata || report.expiresAt <= Date.now() ||
            metadata.expiresAt <= Date.now()) {
          this.values.delete(`${prefix}:{${ownerId}}:report:${id}`);
          this.values.delete(`${prefix}:{${ownerId}}:report-metadata:${id}`);
          index.delete(id);
        }
      }
      return [...index.entries()]
        .sort(([idA, scoreA], [idB, scoreB]) => scoreB - scoreA || idB.localeCompare(idA))
        .map(([id]) => id);
    }
    if (script.includes('luminicent:delete-report')) {
      const metadataEntry = this.values.get(keys[1]);
      if (!metadataEntry || metadataEntry.expiresAt <= Date.now()) {
        this.values.delete(keys[0]);
        this.sortedSets.get(keys[2])?.delete(args[1]);
        if (keys[3]) this.values.delete(keys[3]);
        return 0;
      }
      const metadata = JSON.parse(metadataEntry.value);
      if (metadata.ownerId !== args[0] || metadata.id !== args[1]) return 0;
      this.values.delete(keys[0]);
      this.values.delete(keys[1]);
      if (keys[3] && this.values.get(keys[3])?.value === args[1]) {
        this.values.delete(keys[3]);
      }
      this.sortedSets.get(keys[2])?.delete(args[1]);
      return 1;
    }
    if (script.includes('luminicent:transition-scan-record')) {
      const entry = this.values.get(keys[0]);
      if (!entry) return null;
      const record = JSON.parse(entry.value);
      if (record.ownerId !== args[0] || record.id !== args[1] ||
          record.status !== args[2]) return null;
      const updated = JSON.parse(args[3]);
      entry.value = JSON.stringify(updated);
      return entry.value;
    }
    throw new Error('Unknown Redis script');
  }

  async pTTL(key) {
    const entry = this.values.get(key);
    if (!entry || entry.expiresAt === Infinity) return entry ? -1 : -2;
    return Math.max(0, entry.expiresAt - Date.now());
  }
}

const OWNER_A = '12345';
const OWNER_B = '67890';
const SCAN_ID = '123e4567-e89b-42d3-a456-426614174000';
const ARCHIVE_REF = '123e4567-e89b-42d3-a456-426614174001';
const REPORT_INTEGRITY = {
  version: 1,
  algorithm: 'hmac-sha256',
  digest: Buffer.alloc(32).toString('base64url')
};
const OTHER_ARCHIVE_REF = '123e4567-e89b-42d3-a456-426614174002';
const REPORT_REF = '123e4567-e89b-42d3-a456-426614174003';

test('Redis URL is mandatory and public production requires TLS', () => {
  assert.throws(() => validateRedisConfiguration({}), /REDIS_URL is required/);
  assert.throws(() => validateRedisConfiguration({ REDIS_URL: 'http://localhost:6379' }), /redis:\/\/ or rediss:\/\//);
  assert.throws(() => validateRedisConfiguration({
    REDIS_URL: 'redis://cache.example.test:6379',
    NODE_ENV: 'production'
  }), /TLS-protected, authenticated REDIS_URL/);
  assert.throws(() => validateRedisConfiguration({
    REDIS_URL: 'redis://user:password@cache.example.test:6379',
    NODE_ENV: 'production'
  }), /TLS-protected, authenticated REDIS_URL/);
  assert.throws(() => validateRedisConfiguration({
    REDIS_URL: 'rediss://cache.example.test:6380',
    NODE_ENV: 'production'
  }), /TLS-protected, authenticated REDIS_URL/);
  assert.equal(validateRedisConfiguration({
    REDIS_URL: 'redis://redis:6379',
    NODE_ENV: 'production',
    LUMINICENT_LOCAL_ONLY: 'true',
    LUMINICENT_COMPOSE_LOCAL_ONLY: 'true'
  }), 'redis://redis:6379');
  assert.throws(() => validateRedisConfiguration({
    REDIS_URL: 'redis://redis:6379',
    NODE_ENV: 'production',
    LUMINICENT_COMPOSE_LOCAL_ONLY: 'true'
  }), /TLS-protected, authenticated REDIS_URL/);
  assert.equal(validateRedisConfiguration({
    REDIS_URL: 'rediss://default:secret@cache.example.test:6380',
    NODE_ENV: 'production'
  }), 'rediss://default:secret@cache.example.test:6380');
});

test('Redis persistence limits and namespaces are bounded', () => {
  const redis = new RedisContractMock();
  assert.throws(() => createRedisSessionRegistry({
    client: redis,
    ttlMs: 24 * 60 * 60 * 1000 + 1
  }), /limits must be positive safe integers/);
  assert.throws(() => createRedisSessionRegistry({
    client: redis,
    maxSessions: 100_001
  }), /limits must be positive safe integers/);
  assert.throws(() => createRedisSessionRegistry({
    client: redis,
    keyPrefix: 'unsafe:namespace'
  }), /key prefix is invalid/);
  assert.throws(() => createRedisScanRecordStore({
    client: redis,
    retentionSeconds: 366 * 24 * 60 * 60
  }), /retention must be a positive safe integer/);
});

test('owner-scoped capabilities survive registry recreation and fail closed', async () => {
  const redis = new RedisContractMock();
  const firstRegistry = createRedisSessionRegistry({
    client: redis,
    maxSessions: 1
  });
  const credentials = await firstRegistry.create(OWNER_A);
  await assert.rejects(firstRegistry.create(OWNER_A), { code: 'SESSION_CAPACITY' });
  firstRegistry.close();

  const restartedRegistry = createRedisSessionRegistry({
    client: redis,
    maxSessions: 1
  });
  assert.equal(await restartedRegistry.verify(
    credentials.sessionId,
    credentials.sessionToken,
    OWNER_A
  ), true);
  assert.equal(await restartedRegistry.verify(
    credentials.sessionId,
    credentials.sessionToken,
    OWNER_B
  ), false);
  assert.equal(await restartedRegistry.has(credentials.sessionId, OWNER_B), false);
  assert.equal(await restartedRegistry.delete(
    credentials.sessionId,
    credentials.sessionToken,
    OWNER_B
  ), false);
  assert.equal(await restartedRegistry.delete(
    credentials.sessionId,
    credentials.sessionToken,
    OWNER_A
  ), true);
  assert.equal(await restartedRegistry.verify(
    credentials.sessionId,
    credentials.sessionToken,
    OWNER_A
  ), false);
});

test('Redis capability operations surface storage outages instead of allowing access', async () => {
  const registry = createRedisSessionRegistry({
    client: { async eval() { throw new Error('connection unavailable'); } }
  });
  await assert.rejects(registry.verify(SCAN_ID, 'token', OWNER_A), {
    code: 'PERSISTENCE_UNAVAILABLE'
  });
  await assert.rejects(registry.create(OWNER_A), {
    code: 'PERSISTENCE_UNAVAILABLE'
  });
});

test('scan records reject untrusted fields and enforce owner-scoped lifecycle transitions', async () => {
  const now = '2026-03-01T10:00:00.000Z';
  const store = createRedisScanRecordStore({
    client: new RedisContractMock(),
    now: () => Date.parse(now)
  });

  test('canonical scan jobs persist owner-scoped lifecycle and idempotency atomically', async () => {
    const redis = new RedisContractMock();
    const store = createRedisScanRecordStore({
      client: redis,
      keyPrefix: 'scan-job-test',
      retentionSeconds: 30,
      now: () => Date.parse('2026-03-01T10:00:00.000Z')
    });
    const idempotencyKey = createHash('sha256').update('same-submission').digest('hex');
    const input = {
      ownerId: OWNER_A,
      idempotencyKey,
      archiveRef: ARCHIVE_REF
    };
    const first = await store.createJob(input);
    assert.equal(first.created, true);
    assert.equal(first.job.state, 'queued');
    assert.equal(await store.getJob(first.job.id, OWNER_A) !== null, true);
    assert.deepEqual(await store.getOwnedJob(first.job.id, OWNER_A), first.job);
    assert.equal(await store.getOwnedJob(first.job.id, OWNER_B), null);
    assert.deepEqual(await store.createJob(input), {
      job: first.job,
      created: false
    });
    await assert.rejects(store.createJob({
      ...input,
      archiveRef: OTHER_ARCHIVE_REF
    }), { code: 'SCAN_IDEMPOTENCY_CONFLICT' });

    const transition = await store.transitionJob({
      id: first.job.id,
      ownerId: OWNER_A,
      expectedState: 'queued',
      state: 'running'
    });
    assert.equal(transition.state, 'running');
    assert.equal(await store.transitionJob({
      id: first.job.id,
      ownerId: OWNER_A,
      expectedState: 'running',
      state: 'completed',
      reportRef: REPORT_REF
    }).then((job) => job.state), 'completed');
    await assert.rejects(store.transitionJob({
      id: first.job.id,
      ownerId: OWNER_A,
      expectedState: 'completed',
      state: 'cancelled'
    }), /Invalid scan job state transition/);

    const other = await store.createJob({
      ownerId: OWNER_A,
      idempotencyKey: createHash('sha256').update('another-submission').digest('hex'),
      archiveRef: OTHER_ARCHIVE_REF
    });
    const contenders = await Promise.all([
      store.transitionJob({
        id: other.job.id,
        ownerId: OWNER_A,
        expectedState: 'queued',
        state: 'running'
      }),
      store.transitionJob({
        id: other.job.id,
        ownerId: OWNER_A,
        expectedState: 'queued',
        state: 'cancelled'
      })
    ]);
    assert.equal(contenders.filter(Boolean).length, 1);
    const persisted = await store.getOwnedJob(other.job.id, OWNER_A);
    assert.ok(['running', 'cancelled'].includes(persisted.state));
  });

  test('canonical scan job progress, retry metadata, expiry, and failure behavior are bounded', async () => {
    const redis = new RedisContractMock();
    const store = createRedisScanRecordStore({
      client: redis,
      keyPrefix: 'scan-job-limits',
      retentionSeconds: 2,
      now: () => Date.now()
    });
    const create = (name) => store.createJob({
      ownerId: OWNER_A,
      idempotencyKey: createHash('sha256').update(name).digest('hex'),
      archiveRef: ARCHIVE_REF
    });
    const { job } = await create('progress');
    const running = await store.transitionJob({
      id: job.id,
      ownerId: OWNER_A,
      expectedState: 'queued',
      state: 'running'
    });
    const progress = await store.updateProgress({
      id: job.id,
      ownerId: OWNER_A,
      progress: 35,
      stage: 'analyzing'
    });
    assert.equal(progress.progress, 35);
    await assert.rejects(store.updateProgress({
      id: job.id,
      ownerId: OWNER_A,
      progress: 34,
      stage: 'analyzing'
    }), /Invalid scan job progress update/);
    assert.equal(await store.updateProgress({
      id: job.id,
      ownerId: OWNER_B,
      progress: 36,
      stage: 'analyzing'
    }), null);
    assert.ok(await redis.pTTL(`scan-job-limits:{${OWNER_A}}:scan-job:${job.id}`) > 0);

    const retryJob = await create('retry');
    const retryOne = await store.updateRetryMetadata({
      id: retryJob.job.id,
      ownerId: OWNER_A,
      expectedAttempt: 0
    });
    assert.equal(retryOne.attempt, 1);
    assert.equal(await store.updateRetryMetadata({
      id: retryJob.job.id,
      ownerId: OWNER_A,
      expectedAttempt: 0
    }), null);
    assert.equal((await store.transitionJob({
      id: retryJob.job.id,
      ownerId: OWNER_A,
      expectedState: 'queued',
      state: 'running'
    })).attempt, 1);

    const expiring = await create('expires');
    await new Promise((resolve) => setTimeout(resolve, 2100));
    assert.equal(await store.getOwnedJob(expiring.job.id, OWNER_A), null);
    assert.equal(await store.getOwnedJob(job.id, OWNER_A), null);
    assert.equal(await store.getOwnedJob(running.id, OWNER_A), null);
  });
  await assert.rejects(store.create({
    ownerId: OWNER_A,
    source: 'upload',
    createdAt: now,
    command: 'arbitrary command'
  }), /Invalid scan record creation request/);
  const record = await store.create({ ownerId: OWNER_A, source: 'upload' });
  assert.notEqual(record.id, SCAN_ID);
  assert.equal(record.status, 'queued');
  assert.equal(await store.get(record.id, OWNER_B), null);
  assert.deepEqual(await store.get(record.id, OWNER_A), record);
  assert.equal(await store.transition({
    id: record.id,
    ownerId: OWNER_B,
    expectedStatus: 'queued',
    status: 'running'
  }), null);
  const running = await store.transition({
    id: record.id,
    ownerId: OWNER_A,
    expectedStatus: 'queued',
    status: 'running'
  });
  assert.equal(running.status, 'running');
  assert.equal(running.versionNumber, 2);
  assert.equal(await store.transition({
    id: record.id,
    ownerId: OWNER_A,
    expectedStatus: 'queued',
    status: 'running'
  }), null);
  const completed = await store.transition({
    id: record.id,
    ownerId: OWNER_A,
    expectedStatus: 'running',
    status: 'completed'
  });
  assert.equal(completed.status, 'completed');
  await assert.rejects(store.transition({
    id: record.id,
    ownerId: OWNER_A,
    expectedStatus: 'completed',
    status: 'running'
  }), /Invalid scan record transition/);
});

const makeReportPayload = (value = 'report') => ({
  schemaVersion: '2.0.0',
  score: 100,
  issues: [],
  scan: { status: 'partial' },
  value
});

test('report store enforces owner-scoped retrieval, metadata-only listing, and deletion', async () => {
  const redis = new RedisContractMock();
  const storeA = createRedisReportStore({
    client: redis,
    keyPrefix: 'report-test',
    retentionSeconds: 60
  });
  const storeB = createRedisReportStore({
    client: redis,
    keyPrefix: 'report-test',
    retentionSeconds: 60
  });
  const record = await storeA.create({
    ownerId: OWNER_A,
    scanId: SCAN_ID,
    source: 'upload',
    displayName: 'project.zip',
    report: makeReportPayload(),
    integrity: REPORT_INTEGRITY
  });

  assert.match(record.id, /^[0-9a-f-]{36}$/i);
  assert.equal(record.ownerId, OWNER_A);
  assert.equal((await redis.pTTL(`report-test:{${OWNER_A}}:report:${record.id}`)) > 0, true);
  assert.deepEqual(await storeA.get(record.id, OWNER_A), record);
  assert.equal(await storeB.get(record.id, OWNER_B), null);
  assert.deepEqual(await storeB.list(OWNER_B), {
    reports: [],
    total: 0,
    limit: 20,
    offset: 0
  });

  const listing = await storeA.list(OWNER_A);
  assert.equal(listing.total, 1);
  assert.deepEqual(listing.reports[0], {
    reportId: record.id,
    source: 'upload',
    status: 'completed',
    schemaVersion: '2.0.0',
    displayName: 'project.zip',
    createdAt: record.createdAt,
    expiresAt: record.expiresAt
  });
  assert.equal(Object.hasOwn(listing.reports[0], 'report'), false);
  assert.equal(Object.hasOwn(listing.reports[0], 'ownerId'), false);
  assert.equal(await storeB.delete(record.id, OWNER_B), false);
  assert.equal(await storeA.get(record.id, OWNER_A) !== null, true);

  const reportKey = `report-test:{${OWNER_A}}:report:${record.id}`;
  const storedReport = redis.values.get(reportKey);
  const legacyRecord = JSON.parse(storedReport.value);
  delete legacyRecord.integrity;
  storedReport.value = JSON.stringify(legacyRecord);
  const legacy = await storeA.get(record.id, OWNER_A);
  assert.equal(Object.hasOwn(legacy, 'integrity'), false);

  assert.equal(await storeA.delete(record.id, OWNER_A), true);
  assert.equal(await storeA.get(record.id, OWNER_A), null);
  assert.equal((await storeA.list(OWNER_A)).total, 0);
});

test('report store atomically rejects duplicate scan IDs and enforces per-owner capacity', async () => {
  const redis = new RedisContractMock();
  const store = createRedisReportStore({
    client: redis,
    keyPrefix: 'report-capacity',
    retentionSeconds: 60,
    maxReportsPerOwner: 1
  });
  const create = (scanId) => store.create({
    ownerId: OWNER_A,
    scanId,
    source: 'github',
    report: makeReportPayload(),
    integrity: REPORT_INTEGRITY
  });
  const first = await create(SCAN_ID);
  await assert.rejects(create(SCAN_ID), { code: 'REPORT_SCAN_CONFLICT' });
  await assert.rejects(create('123e4567-e89b-42d3-a456-426614174001'), {
    code: 'REPORT_CAPACITY'
  });

  const reportKey = `report-capacity:{${OWNER_A}}:report:${first.id}`;
  const metadataKey = `report-capacity:{${OWNER_A}}:report-metadata:${first.id}`;
  const scanKey = `report-capacity:{${OWNER_A}}:scan-report:${SCAN_ID}`;
  redis.values.get(reportKey).expiresAt = Date.now() - 1;
  redis.values.get(metadataKey).expiresAt = Date.now() - 1;
  redis.values.get(scanKey).expiresAt = Date.now() - 1;
  assert.equal(await store.get(first.id, OWNER_A), null);
  assert.equal((await store.list(OWNER_A)).total, 0);
  const replacement = await create('123e4567-e89b-42d3-a456-426614174001');
  assert.notEqual(replacement.id, first.id);
});

test('report store bounds serialization, size, persistence failures, and corrupt reads', async () => {
  const redis = new RedisContractMock();
  const tinyStore = createRedisReportStore({
    client: redis,
    keyPrefix: 'report-limits',
    maxReportBytes: 10
  });
  await assert.rejects(tinyStore.create({
    ownerId: OWNER_A,
    scanId: SCAN_ID,
    source: 'upload',
    report: makeReportPayload(),
    integrity: REPORT_INTEGRITY
  }), { code: 'REPORT_TOO_LARGE' });

  const cyclic = {};
  cyclic.self = cyclic;
  await assert.rejects(tinyStore.create({
    ownerId: OWNER_A,
    scanId: SCAN_ID,
    source: 'upload',
    report: cyclic,
    integrity: REPORT_INTEGRITY
  }), { code: 'REPORT_SERIALIZATION_FAILED' });

  const unavailable = createRedisReportStore({
    client: { async eval() { throw new Error('private redis failure'); } }
  });
  await assert.rejects(unavailable.create({
    ownerId: OWNER_A,
    scanId: SCAN_ID,
    source: 'upload',
    report: makeReportPayload(),
    integrity: REPORT_INTEGRITY
  }), { code: 'PERSISTENCE_UNAVAILABLE' });
  await assert.rejects(unavailable.delete(SCAN_ID, OWNER_A), {
    code: 'PERSISTENCE_UNAVAILABLE'
  });

  const store = createRedisReportStore({
    client: redis,
    keyPrefix: 'report-corrupt'
  });
  const record = await store.create({
    ownerId: OWNER_A,
    scanId: SCAN_ID,
    source: 'upload',
    report: makeReportPayload(),
    integrity: REPORT_INTEGRITY
  });
  redis.values.get(`report-corrupt:{${OWNER_A}}:report:${record.id}`).value = '{';
  await assert.rejects(store.get(record.id, OWNER_A), {
    code: 'PERSISTENCE_CORRUPT'
  });
});

test('report store validates pagination and persistence limits', async () => {
  const redis = new RedisContractMock();
  assert.throws(() => createRedisReportStore({
    client: redis,
    maxReportBytes: MAX_PERSISTED_REPORT_BYTES + 1
  }), /limits must be positive safe integers/);
  assert.throws(() => createRedisReportStore({
    client: redis,
    maxReportsPerOwner: MAX_REPORTS_PER_OWNER + 1
  }), /limits must be positive safe integers/);
  const store = createRedisReportStore({ client: redis, keyPrefix: 'report-page' });
  await assert.rejects(store.list(OWNER_A, { limit: 51 }), /Invalid report pagination/);
  await assert.rejects(store.list(OWNER_A, { offset: -1 }), /Invalid report pagination/);
  await assert.rejects(store.list(null), /authenticated owner/);
});
