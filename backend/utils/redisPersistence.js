import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  createScanJob,
  SCAN_JOB_TTL_MS,
  transitionScanJob,
  updateScanJobAttempt,
  updateScanJobProgress,
  validateScanJob
} from './scanWorker.js';
import { isReportIntegrityMetadata } from './reportIntegrity.js';

const SESSION_TTL_MS = 15 * 60 * 1000;
const MAX_ACTIVE_SESSIONS = 1000;
const MAX_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_SESSION_LIMIT = 100_000;
const MAX_SCAN_RETENTION_SECONDS = 365 * 24 * 60 * 60;
export const DEFAULT_REPORT_RETENTION_SECONDS = 30 * 24 * 60 * 60;
export const MAX_PERSISTED_REPORT_BYTES = 5 * 1024 * 1024;
export const MAX_REPORTS_PER_OWNER = 50;
const OWNER_ID_PATTERN = /^[1-9]\d{0,19}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const KEY_PREFIX_PATTERN = /^[A-Za-z0-9_-]{1,80}$/;
const digest = (value) => createHash('sha256').update(value).digest('hex');
const validOwnerId = (value) =>
  (typeof value === 'string' && OWNER_ID_PATTERN.test(value)) ||
  (Number.isSafeInteger(value) && value > 0);

const runPersistentOperation = async (operation) => {
  try {
    return await operation();
  } catch {
    const error = new Error('Persistent Redis operation failed');
    error.code = 'PERSISTENCE_UNAVAILABLE';
    throw error;
  }
};

const getRedisTimeMs = async (client) => {
  const time = await runPersistentOperation(() => client.time());
  if (!Array.isArray(time) || time.length !== 2 ||
      !/^\d+$/.test(time[0]) || !/^\d+$/.test(time[1])) {
    throw new Error('Persistent Redis time response is malformed');
  }
  const milliseconds = Number(time[0]) * 1000 + Math.floor(Number(time[1]) / 1000);
  if (!Number.isSafeInteger(milliseconds) || milliseconds < 1) {
    throw new Error('Persistent Redis time response is out of range');
  }
  return milliseconds;
};

const CREATE_CAPABILITY = `
-- luminicent:create-capability
local indexType = redis.call('TYPE', KEYS[2]).ok
if indexType ~= 'none' and indexType ~= 'zset' then
  return redis.error_reply('invalid capability index key type')
end
local ttl = tonumber(ARGV[1])
local max = tonumber(ARGV[2])
local now = tonumber(ARGV[5])
if not ttl or ttl < 1 or ttl ~= math.floor(ttl) or
   not max or max < 1 or max ~= math.floor(max) or
   not now or now < 1 or now ~= math.floor(now) then
  return redis.error_reply('invalid capability limits')
end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
if redis.call('ZCARD', KEYS[2]) >= max then
  return 0
end
local record = cjson.decode(ARGV[3])
if type(record.ownerId) ~= 'string' or type(record.tokenDigest) ~= 'string' then
  return redis.error_reply('invalid capability record')
end
record.expiresAt = now + ttl
if redis.call('SET', KEYS[1], cjson.encode(record), 'PX', ttl, 'NX') then
  redis.call('ZADD', KEYS[2], record.expiresAt, ARGV[4])
  redis.call('PEXPIRE', KEYS[2], ttl * 2)
  return 1
end
return -1
`;

const GET_OWNED = `
-- luminicent:get-owned
if redis.call('PTTL', KEYS[1]) <= 0 then return nil end
local value = redis.call('GET', KEYS[1])
if not value then return nil end
local record = cjson.decode(value)
if record.ownerId ~= ARGV[1] then return nil end
return value
`;

const DELETE_CAPABILITY = `
-- luminicent:delete-capability
local indexType = redis.call('TYPE', KEYS[2]).ok
if indexType ~= 'none' and indexType ~= 'zset' then
  return redis.error_reply('invalid capability index key type')
end
local value = redis.call('GET', KEYS[1])
if not value then return 0 end
local record = cjson.decode(value)
if record.ownerId ~= ARGV[1] or record.tokenDigest ~= ARGV[2] then return 0 end
redis.call('ZREM', KEYS[2], ARGV[3])
redis.call('DEL', KEYS[1])
return 1
`;

const CREATE_SCAN_RECORD = `
-- luminicent:create-scan-record
if redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2], 'NX') then return 1 end
return 0
`;

const TRANSITION_SCAN_RECORD = `
-- luminicent:transition-scan-record
local value = redis.call('GET', KEYS[1])
if not value then return nil end
local record = cjson.decode(value)
if record.ownerId ~= ARGV[1] or record.id ~= ARGV[2] or record.status ~= ARGV[3] then return nil end
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then return nil end
local updated = cjson.decode(ARGV[4])
redis.call('SET', KEYS[1], cjson.encode(updated), 'PX', ttl)
return cjson.encode(updated)
`;

const CREATE_SCAN_JOB = `
-- luminicent:create-scan-job
local existing = redis.call('GET', KEYS[2])
if existing then
  local idempotency = cjson.decode(existing)
  if idempotency.archiveRef ~= ARGV[3] then return {-2, ''} end
  return {0, idempotency.id}
end
if redis.call('EXISTS', KEYS[1]) == 1 then return {-1, ''} end
local ttl = tonumber(ARGV[4])
if not ttl or ttl < 1 or ttl ~= math.floor(ttl) then
  return redis.error_reply('invalid scan job retention')
end
local job = cjson.decode(ARGV[1])
local idempotency = cjson.encode({id = job.id, archiveRef = job.archiveRef})
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl)
redis.call('SET', KEYS[2], idempotency, 'PX', ttl)
return {1, job.id}
`;

const UPDATE_SCAN_JOB = `
-- luminicent:update-scan-job
local current = redis.call('GET', KEYS[1])
if not current or current ~= ARGV[1] then return nil end
local record = cjson.decode(current)
if record.ownerId ~= ARGV[2] or record.id ~= ARGV[3] then return nil end
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then return nil end
redis.call('SET', KEYS[1], ARGV[4], 'PX', ttl)
return ARGV[4]
`;

const CREATE_REPORT = `
-- luminicent:create-report
local indexType = redis.call('TYPE', KEYS[4]).ok
if indexType ~= 'none' and indexType ~= 'zset' then
  return redis.error_reply('invalid report index key type')
end
if redis.call('EXISTS', KEYS[3]) == 1 then return 2 end
if redis.call('EXISTS', KEYS[1]) == 1 or redis.call('EXISTS', KEYS[2]) == 1 then
  return -1
end
local ttl = tonumber(ARGV[3])
local max = tonumber(ARGV[4])
local createdAt = tonumber(ARGV[7])
if not ttl or ttl < 1 or ttl ~= math.floor(ttl) or
   not max or max < 1 or max ~= math.floor(max) or
   not createdAt or createdAt < 1 or createdAt ~= math.floor(createdAt) then
  return redis.error_reply('invalid report persistence limits')
end
local record = cjson.decode(ARGV[1])
local metadata = cjson.decode(ARGV[2])
local ownerId = ARGV[5]
local reportId = ARGV[6]
local scanId = ARGV[8]
if type(record) ~= 'table' or type(metadata) ~= 'table' or
   record.id ~= reportId or metadata.id ~= reportId or
   record.ownerId ~= ownerId or metadata.ownerId ~= ownerId or
   record.scanId ~= scanId or metadata.scanId ~= scanId or
   type(record.report) ~= 'table' then
  return redis.error_reply('invalid persisted report record')
end
local prefix = ARGV[9]
local ids = redis.call('ZRANGE', KEYS[4], 0, -1)
for _, id in ipairs(ids) do
  local dataKey = prefix .. ':{' .. ownerId .. '}:report:' .. id
  local metadataKey = prefix .. ':{' .. ownerId .. '}:report-metadata:' .. id
  if redis.call('EXISTS', dataKey) == 0 or redis.call('EXISTS', metadataKey) == 0 then
    redis.call('DEL', dataKey, metadataKey)
    redis.call('ZREM', KEYS[4], id)
  end
end
if redis.call('ZCARD', KEYS[4]) >= max then return 0 end
if redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl, 'NX') == false then return -1 end
if redis.call('SET', KEYS[2], ARGV[2], 'PX', ttl, 'NX') == false then
  redis.call('DEL', KEYS[1])
  return -1
end
if redis.call('SET', KEYS[3], reportId, 'PX', ttl, 'NX') == false then
  redis.call('DEL', KEYS[1], KEYS[2])
  return 2
end
redis.call('ZADD', KEYS[4], createdAt, reportId)
redis.call('PEXPIRE', KEYS[4], ttl)
return 1
`;

const GET_REPORT = `
-- luminicent:get-report
if redis.call('PTTL', KEYS[1]) <= 0 then return nil end
local metadataValue = redis.call('GET', KEYS[2])
if not metadataValue then return nil end
local metadata = cjson.decode(metadataValue)
if metadata.ownerId ~= ARGV[1] or metadata.id ~= ARGV[2] then return nil end
local reportValue = redis.call('GET', KEYS[1])
if not reportValue then return nil end
return {reportValue, metadataValue}
`;

const LIST_REPORT_IDS = `
-- luminicent:list-report-ids
local indexType = redis.call('TYPE', KEYS[1]).ok
if indexType == 'none' then return {} end
if indexType ~= 'zset' then
  return redis.error_reply('invalid report index key type')
end
local ownerId = ARGV[1]
local prefix = ARGV[2]
local ids = redis.call('ZREVRANGE', KEYS[1], 0, -1)
for _, id in ipairs(ids) do
  local dataKey = prefix .. ':{' .. ownerId .. '}:report:' .. id
  local metadataKey = prefix .. ':{' .. ownerId .. '}:report-metadata:' .. id
  if redis.call('EXISTS', dataKey) == 0 or redis.call('EXISTS', metadataKey) == 0 then
    redis.call('DEL', dataKey, metadataKey)
    redis.call('ZREM', KEYS[1], id)
  end
end
return redis.call('ZREVRANGE', KEYS[1], 0, -1)
`;

const DELETE_REPORT = `
-- luminicent:delete-report
local indexType = redis.call('TYPE', KEYS[3]).ok
if indexType ~= 'none' and indexType ~= 'zset' then
  return redis.error_reply('invalid report index key type')
end
local metadataValue = redis.call('GET', KEYS[2])
if not metadataValue then
  redis.call('DEL', KEYS[1])
  redis.call('ZREM', KEYS[3], ARGV[2])
  if KEYS[4] and redis.call('GET', KEYS[4]) == ARGV[2] then
    redis.call('DEL', KEYS[4])
  end
  return 0
end
local metadata = cjson.decode(metadataValue)
if metadata.ownerId ~= ARGV[1] or metadata.id ~= ARGV[2] then return 0 end
redis.call('DEL', KEYS[1], KEYS[2])
if KEYS[4] and redis.call('GET', KEYS[4]) == ARGV[2] then
  redis.call('DEL', KEYS[4])
end
redis.call('ZREM', KEYS[3], ARGV[2])
return 1
`;

const readOwned = async (client, key, ownerId) => {
  const value = await runPersistentOperation(() => client.eval(GET_OWNED, {
    keys: [key],
    arguments: [String(ownerId)]
  }));
  if (typeof value !== 'string') return null;
  try {
    return JSON.parse(value);
  } catch {
    throw new Error('Persistent record is malformed');
  }
};

const readScanJob = async (client, key, id, ownerId) => {
  const raw = await runPersistentOperation(() => client.eval(GET_OWNED, {
    keys: [key],
    arguments: [String(ownerId)]
  }));
  if (typeof raw !== 'string') return null;
  let job;
  try {
    job = JSON.parse(raw);
  } catch {
    throw new Error('Persistent scan job is malformed');
  }
  validateScanJob(job);
  if (job.id !== id) throw new Error('Persistent scan job ID does not match its key');
  return { raw, job };
};

const validateCapabilityRecord = (record, ownerId) => {
  const keys = ['version', 'ownerId', 'tokenDigest', 'expiresAt'];
  if (!record || typeof record !== 'object' || Array.isArray(record) ||
      Object.keys(record).some((key) => !keys.includes(key)) ||
      record.version !== 1 || record.ownerId !== ownerId ||
      typeof record.tokenDigest !== 'string' || !/^[0-9a-f]{64}$/.test(record.tokenDigest) ||
      !Number.isSafeInteger(record.expiresAt)) {
    throw new Error('Persistent capability record is malformed');
  }
  return record;
};

export const validateRedisConfiguration = (env = process.env) => {
  const value = env.REDIS_URL;
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error('REDIS_URL is required for persistent session and scan storage');
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error('REDIS_URL must be a valid Redis URL');
  }
  if (!['redis:', 'rediss:'].includes(url.protocol) || !url.hostname ||
      url.search || url.hash) {
    throw new Error('REDIS_URL must use redis:// or rediss:// without query or fragment');
  }
  const composeLocalOnly = env.LUMINICENT_LOCAL_ONLY === 'true' &&
    env.LUMINICENT_COMPOSE_LOCAL_ONLY === 'true';
  if (env.NODE_ENV === 'production' && !composeLocalOnly &&
      (url.protocol !== 'rediss:' || !url.password)) {
    throw new Error('Public production deployments require a TLS-protected, authenticated REDIS_URL');
  }
  return value;
};

export const createRedisSessionRegistry = ({
  client,
  keyPrefix = 'luminicent',
  ttlMs = SESSION_TTL_MS,
  maxSessions = MAX_ACTIVE_SESSIONS,
  onDelete = () => {}
} = {}) => {
  if (!client || typeof client.eval !== 'function') {
    throw new TypeError('A connected Redis client is required for session persistence');
  }
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_SESSION_TTL_MS ||
      !Number.isSafeInteger(maxSessions) || maxSessions <= 0 ||
      maxSessions > MAX_ACTIVE_SESSION_LIMIT) {
    throw new TypeError('Session persistence limits must be positive safe integers');
  }
  if (!KEY_PREFIX_PATTERN.test(keyPrefix)) {
    throw new TypeError('Session persistence key prefix is invalid');
  }
  const sessionKey = (id, ownerId) => `${keyPrefix}:{${ownerId}}:capability:${id}`;
  const ownerIndexKey = (ownerId) => `${keyPrefix}:{${ownerId}}:capabilities`;
  let closed = false;

  const verify = async (sessionId, token, ownerId) => {
    const normalizedOwnerId = validOwnerId(ownerId) ? String(ownerId) : null;
    if (closed || typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId) ||
        typeof token !== 'string' || !normalizedOwnerId) return false;
    const stored = await readOwned(client, sessionKey(sessionId, normalizedOwnerId), normalizedOwnerId);
    if (!stored) return false;
    const record = validateCapabilityRecord(stored, normalizedOwnerId);
    const suppliedDigest = Buffer.from(digest(token), 'hex');
    const storedDigest = Buffer.from(record.tokenDigest, 'hex');
    return suppliedDigest.length === storedDigest.length &&
      timingSafeEqual(suppliedDigest, storedDigest);
  };

  return {
    async create(ownerId) {
      if (closed) throw new Error('Session registry is closed');
      if (!validOwnerId(ownerId)) {
        throw new TypeError('An authenticated owner is required to create a session');
      }
      const normalizedOwnerId = String(ownerId);
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const now = await getRedisTimeMs(client);
        const sessionId = randomUUID();
        const sessionToken = randomBytes(32).toString('base64url');
        const record = JSON.stringify({
          version: 1,
          ownerId: normalizedOwnerId,
          tokenDigest: digest(sessionToken)
        });
        const result = await runPersistentOperation(() => client.eval(CREATE_CAPABILITY, {
          keys: [sessionKey(sessionId, normalizedOwnerId), ownerIndexKey(normalizedOwnerId)],
          arguments: [
            String(ttlMs),
            String(maxSessions),
            record,
            sessionId,
            String(now)
          ]
        }));
        if (result === 1) return { sessionId, sessionToken };
        if (result === 0) {
          const error = new Error('Session capacity reached; retry after an active session expires or is cleaned up');
          error.code = 'SESSION_CAPACITY';
          throw error;
        }
      }
      throw new Error('Unable to allocate a unique session capability');
    },
    verify,
    async has(sessionId, ownerId) {
      if (closed || typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId) ||
          !validOwnerId(ownerId)) return false;
      const normalizedOwnerId = String(ownerId);
      const record = await readOwned(client, sessionKey(sessionId, normalizedOwnerId), normalizedOwnerId);
      if (!record) return false;
      validateCapabilityRecord(record, normalizedOwnerId);
      return true;
    },
    async getRemainingTtlMs(sessionId, ownerId) {
      if (closed || typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId) ||
          !validOwnerId(ownerId)) return null;
      const normalizedOwnerId = String(ownerId);
      const stored = await readOwned(client, sessionKey(sessionId, normalizedOwnerId), normalizedOwnerId);
      if (!stored) return null;
      validateCapabilityRecord(stored, normalizedOwnerId);
      const remaining = await runPersistentOperation(() =>
        client.pTTL(sessionKey(sessionId, normalizedOwnerId)));
      return Number.isSafeInteger(remaining) && remaining > 0 ? remaining : null;
    },
    async delete(sessionId, token, ownerId) {
      if (closed || typeof sessionId !== 'string' || !UUID_PATTERN.test(sessionId) ||
          typeof token !== 'string' || !validOwnerId(ownerId)) return false;
      const normalizedOwnerId = String(ownerId);
      const deleted = await runPersistentOperation(() => client.eval(DELETE_CAPABILITY, {
        keys: [sessionKey(sessionId, normalizedOwnerId), ownerIndexKey(normalizedOwnerId)],
        arguments: [normalizedOwnerId, digest(token), sessionId]
      }));
      if (deleted === 1) onDelete(sessionId);
      return deleted === 1;
    },
    close() {
      closed = true;
    }
  };
};

const SCAN_STATES = new Set(['queued', 'running', 'completed', 'failed', 'cancelled', 'unavailable']);
const ALLOWED_TRANSITIONS = {
  queued: new Set(['running', 'failed', 'cancelled', 'unavailable']),
  running: new Set(['completed', 'failed', 'cancelled']),
  completed: new Set(),
  failed: new Set(),
  cancelled: new Set(),
  unavailable: new Set()
};

const validateScanRecord = (record) => {
  const allowedFields = new Set([
    'id', 'version', 'ownerId', 'source', 'status', 'versionNumber',
    'createdAt', 'updatedAt', 'failureCode'
  ]);
  if (!record || typeof record !== 'object' || Array.isArray(record) ||
      Object.keys(record).some((key) => !allowedFields.has(key)) ||
      record.version !== 1 || typeof record.id !== 'string' || !UUID_PATTERN.test(record.id) ||
      typeof record.ownerId !== 'string' || !validOwnerId(record.ownerId) ||
      !['upload', 'github'].includes(record.source) ||
      !SCAN_STATES.has(record.status) ||
      !Number.isSafeInteger(record.versionNumber) || record.versionNumber < 1 ||
      typeof record.createdAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(record.createdAt) ||
      !Number.isFinite(Date.parse(record.createdAt)) ||
      typeof record.updatedAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(record.updatedAt) ||
      !Number.isFinite(Date.parse(record.updatedAt))) {
    throw new TypeError('Invalid scan record');
  }
  if (record.failureCode !== undefined &&
      !['worker_unavailable', 'worker_failed', 'timeout', 'cancelled', 'invalid_output'].includes(record.failureCode)) {
    throw new TypeError('Invalid scan failure code');
  }
  const failureCodesByStatus = {
    failed: new Set(['worker_failed', 'timeout', 'invalid_output']),
    cancelled: new Set(['cancelled']),
    unavailable: new Set(['worker_unavailable'])
  };
  const allowedFailureCodes = failureCodesByStatus[record.status];
  if ((allowedFailureCodes && !allowedFailureCodes.has(record.failureCode)) ||
      (!allowedFailureCodes && record.failureCode !== undefined)) {
    throw new TypeError('Failure code is inconsistent with scan status');
  }
};

export const createRedisScanRecordStore = ({
  client,
  keyPrefix = 'luminicent',
  retentionSeconds = 30 * 24 * 60 * 60,
  now = Date.now
} = {}) => {
  if (!client || typeof client.eval !== 'function') {
    throw new TypeError('A connected Redis client is required for scan-record persistence');
  }
  if (!Number.isSafeInteger(retentionSeconds) || retentionSeconds <= 0 ||
      retentionSeconds > MAX_SCAN_RETENTION_SECONDS) {
    throw new TypeError('Scan-record retention must be a positive safe integer');
  }
  if (!KEY_PREFIX_PATTERN.test(keyPrefix)) {
    throw new TypeError('Scan-record persistence key prefix is invalid');
  }
  const keyFor = (id) => `${keyPrefix}:scan-record:${id}`;
  const jobKeyFor = (ownerId, id) =>
    `${keyPrefix}:{${ownerId}}:scan-job:${id}`;
  const idempotencyKeyFor = (ownerId, idempotencyKey) =>
    `${keyPrefix}:{${ownerId}}:scan-job-idempotency:${idempotencyKey}`;

  const readJob = async (id, ownerId) => {
    if (typeof id !== 'string' || !UUID_PATTERN.test(id) ||
        !validOwnerId(ownerId)) return null;
    const normalizedOwnerId = String(ownerId);
    const result = await readScanJob(
      client,
      jobKeyFor(normalizedOwnerId, id),
      id,
      normalizedOwnerId
    );
    return result?.job || null;
  };

  const persistJobUpdate = async (id, ownerId, current, updated) => {
    const result = await runPersistentOperation(() => client.eval(UPDATE_SCAN_JOB, {
      keys: [jobKeyFor(String(ownerId), id)],
      arguments: [
        current,
        String(ownerId),
        id,
        JSON.stringify(updated)
      ]
    }));
    if (typeof result !== 'string') return null;
    const persisted = JSON.parse(result);
    validateScanJob(persisted);
    return persisted;
  };

  return {
    async create(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) => !['ownerId', 'source'].includes(key)) ||
          !validOwnerId(input.ownerId) ||
          !['upload', 'github'].includes(input.source)) {
        throw new TypeError('Invalid scan record creation request');
      }
      const createdAt = new Date(now()).toISOString();
      const normalizedRecord = {
        id: randomUUID(),
        version: 1,
        ownerId: String(input.ownerId),
        source: input.source,
        status: 'queued',
        versionNumber: 1,
        createdAt,
        updatedAt: createdAt
      };
      validateScanRecord(normalizedRecord);
      const value = JSON.stringify(normalizedRecord);
      const result = await runPersistentOperation(() => client.eval(CREATE_SCAN_RECORD, {
        keys: [keyFor(normalizedRecord.id)],
        arguments: [value, String(retentionSeconds)]
      }));
      if (result !== 1) throw new Error('Scan record already exists');
      return normalizedRecord;
    },
    async createJob(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) =>
            !['ownerId', 'idempotencyKey', 'archiveRef'].includes(key)) ||
          !validOwnerId(input.ownerId)) {
        throw new TypeError('Invalid scan job creation request');
      }
      const ownerId = String(input.ownerId);
      const job = createScanJob({
        ...input,
        ownerId
      }, {
        now: now(),
        retentionMs: Math.min(retentionSeconds * 1000, SCAN_JOB_TTL_MS)
      });
      const ttlMs = Date.parse(job.expiresAt) - Date.parse(job.createdAt);
      const result = await runPersistentOperation(() => client.eval(CREATE_SCAN_JOB, {
        keys: [
          jobKeyFor(ownerId, job.id),
          idempotencyKeyFor(ownerId, job.idempotencyKey)
        ],
        arguments: [
          JSON.stringify(job),
          job.idempotencyKey,
          job.archiveRef,
          String(ttlMs)
        ]
      }));
      if (!Array.isArray(result) || result.length !== 2) {
        throw new Error('Persistent scan job creation returned an invalid result');
      }
      const [created, id] = result;
      if (created === -2) {
        throw Object.assign(new Error('Idempotency key was already used for a different archive'), {
          code: 'SCAN_IDEMPOTENCY_CONFLICT'
        });
      }
      if (created === -1) {
        throw new Error('Persistent scan job identifier collision');
      }
      if (created === 1) return { job, created: true };
      if (created !== 0 || typeof id !== 'string' || !UUID_PATTERN.test(id)) {
        throw new Error('Persistent scan job creation returned an invalid result');
      }
      const existing = await readJob(id, ownerId);
      if (!existing) {
        throw Object.assign(new Error('Idempotent scan job record is unavailable'), {
          code: 'PERSISTENCE_INCONSISTENT'
        });
      }
      return { job: existing, created: false };
    },
    async getJob(id, ownerId) {
      return readJob(id, ownerId);
    },
    async getOwnedJob(id, ownerId) {
      return readJob(id, ownerId);
    },
    async transitionJob(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) =>
            !['id', 'ownerId', 'expectedState', 'state', 'reportRef', 'failure'].includes(key)) ||
          typeof input.id !== 'string' || !UUID_PATTERN.test(input.id) ||
          !validOwnerId(input.ownerId) ||
          !['queued', 'running', 'completed', 'failed', 'cancelled'].includes(input.expectedState)) {
        throw new TypeError('Invalid scan job transition request');
      }
      const ownerId = String(input.ownerId);
      const currentEntry = await readScanJob(
        client,
        jobKeyFor(ownerId, input.id),
        input.id,
        ownerId
      );
      if (!currentEntry) return null;
      if (currentEntry.job.state !== input.expectedState) return null;
      const details = {};
      if (input.reportRef !== undefined) details.reportRef = input.reportRef;
      if (input.failure !== undefined) details.failure = input.failure;
      const updated = transitionScanJob(currentEntry.job, input.state, details);
      return persistJobUpdate(input.id, ownerId, currentEntry.raw, updated);
    },
    async updateProgress(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) =>
            !['id', 'ownerId', 'progress', 'stage'].includes(key)) ||
          typeof input.id !== 'string' || !UUID_PATTERN.test(input.id) ||
          !validOwnerId(input.ownerId)) {
        throw new TypeError('Invalid scan job progress request');
      }
      const ownerId = String(input.ownerId);
      const currentEntry = await readScanJob(
        client,
        jobKeyFor(ownerId, input.id),
        input.id,
        ownerId
      );
      if (!currentEntry) return null;
      const updated = updateScanJobProgress(
        currentEntry.job,
        input.progress,
        input.stage
      );
      return persistJobUpdate(input.id, ownerId, currentEntry.raw, updated);
    },
    async updateRetryMetadata(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) =>
            !['id', 'ownerId', 'expectedAttempt'].includes(key)) ||
          typeof input.id !== 'string' || !UUID_PATTERN.test(input.id) ||
          !validOwnerId(input.ownerId)) {
        throw new TypeError('Invalid scan job retry metadata request');
      }
      const ownerId = String(input.ownerId);
      const currentEntry = await readScanJob(
        client,
        jobKeyFor(ownerId, input.id),
        input.id,
        ownerId
      );
      if (!currentEntry) return null;
      if (currentEntry.job.attempt !== input.expectedAttempt) return null;
      const updated = updateScanJobAttempt(
        currentEntry.job,
        input.expectedAttempt
      );
      return persistJobUpdate(input.id, ownerId, currentEntry.raw, updated);
    },
    async get(id, ownerId) {
      if (typeof id !== 'string' || !UUID_PATTERN.test(id) || !validOwnerId(ownerId)) {
        return null;
      }
      const record = await readOwned(client, keyFor(id), String(ownerId));
      if (!record) return null;
      validateScanRecord(record);
      if (record.id !== id) throw new Error('Persistent scan record ID does not match its key');
      return record;
    },
    async transition({ id, ownerId, expectedStatus, status, failureCode }) {
      if (typeof id !== 'string' || !UUID_PATTERN.test(id) || !validOwnerId(ownerId) ||
          !SCAN_STATES.has(expectedStatus) || !SCAN_STATES.has(status) ||
          !ALLOWED_TRANSITIONS[expectedStatus].has(status)) {
        throw new TypeError('Invalid scan record transition');
      }
      if (failureCode !== undefined &&
          !['worker_unavailable', 'worker_failed', 'timeout', 'cancelled', 'invalid_output'].includes(failureCode)) {
        throw new TypeError('Invalid scan failure code');
      }
      const key = keyFor(id);
      const current = await readOwned(client, key, String(ownerId));
      if (!current || current.id !== id || current.status !== expectedStatus) return null;
      const updated = {
        ...current,
        status,
        updatedAt: new Date(now()).toISOString(),
        versionNumber: current.versionNumber + 1
      };
      delete updated.failureCode;
      if (failureCode !== undefined) updated.failureCode = failureCode;
      validateScanRecord(updated);
      const result = await runPersistentOperation(() => client.eval(TRANSITION_SCAN_RECORD, {
        keys: [key],
        arguments: [String(ownerId), id, expectedStatus, JSON.stringify(updated)]
      }));
      if (typeof result !== 'string') return null;
      const persisted = JSON.parse(result);
      validateScanRecord(persisted);
      return persisted;
    }
  };
};

const REPORT_METADATA_FIELDS = [
  'version',
  'id',
  'ownerId',
  'scanId',
  'source',
  'status',
  'schemaVersion',
  'displayName',
  'createdAt',
  'expiresAt'
];

const validateReportMetadata = (metadata, id, ownerId) => {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata) ||
      Object.keys(metadata).some((key) => !REPORT_METADATA_FIELDS.includes(key)) ||
      REPORT_METADATA_FIELDS.some((key) => !Object.hasOwn(metadata, key)) ||
      metadata.version !== 1 || metadata.id !== id || metadata.ownerId !== ownerId ||
      typeof metadata.scanId !== 'string' || !UUID_PATTERN.test(metadata.scanId) ||
      !['upload', 'github'].includes(metadata.source) ||
      metadata.status !== 'completed' ||
      (metadata.schemaVersion !== null && typeof metadata.schemaVersion !== 'string') ||
      (metadata.displayName !== null &&
        (typeof metadata.displayName !== 'string' || metadata.displayName.length > 200 ||
          /[\u0000-\u001f\u007f]/.test(metadata.displayName))) ||
      typeof metadata.createdAt !== 'string' ||
      !Number.isFinite(Date.parse(metadata.createdAt)) ||
      typeof metadata.expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(metadata.expiresAt)) ||
      Date.parse(metadata.expiresAt) <= Date.parse(metadata.createdAt)) {
    throw Object.assign(new Error('Persistent report metadata is malformed'), {
      code: 'PERSISTENCE_CORRUPT'
    });
  }
  return metadata;
};

const parsePersistentReport = (rawData, rawMetadata, id, ownerId) => {
  let record;
  let metadata;
  try {
    record = JSON.parse(rawData);
    metadata = JSON.parse(rawMetadata);
  } catch {
    throw Object.assign(new Error('Persistent report is malformed'), {
      code: 'PERSISTENCE_CORRUPT'
    });
  }
  validateReportMetadata(metadata, id, ownerId);
  if (!record || typeof record !== 'object' || Array.isArray(record) ||
      Object.keys(record).some((key) =>
        ![...REPORT_METADATA_FIELDS, 'report', 'integrity'].includes(key)) ||
      !Object.hasOwn(record, 'report') ||
      !record.report || typeof record.report !== 'object' || Array.isArray(record.report) ||
      Object.hasOwn(record, 'integrity') &&
        !isReportIntegrityMetadata(record.integrity) ||
      REPORT_METADATA_FIELDS.some((key) => record[key] !== metadata[key])) {
    throw Object.assign(new Error('Persistent report record is malformed'), {
      code: 'PERSISTENCE_CORRUPT'
    });
  }
  return {
    ...metadata,
    ...(Object.hasOwn(record, 'integrity') ? { integrity: record.integrity } : {}),
    report: record.report
  };
};

export const createRedisReportStore = ({
  client,
  keyPrefix = 'luminicent',
  retentionSeconds = DEFAULT_REPORT_RETENTION_SECONDS,
  maxReportBytes = MAX_PERSISTED_REPORT_BYTES,
  maxReportsPerOwner = MAX_REPORTS_PER_OWNER,
  now = Date.now
} = {}) => {
  if (!client || typeof client.eval !== 'function') {
    throw new TypeError('A connected Redis client is required for report persistence');
  }
  if (!Number.isSafeInteger(retentionSeconds) || retentionSeconds <= 0 ||
      retentionSeconds > MAX_SCAN_RETENTION_SECONDS ||
      !Number.isSafeInteger(maxReportBytes) || maxReportBytes <= 0 ||
      maxReportBytes > MAX_PERSISTED_REPORT_BYTES ||
      !Number.isSafeInteger(maxReportsPerOwner) || maxReportsPerOwner <= 0 ||
      maxReportsPerOwner > MAX_REPORTS_PER_OWNER) {
    throw new TypeError('Report persistence limits must be positive safe integers');
  }
  if (!KEY_PREFIX_PATTERN.test(keyPrefix)) {
    throw new TypeError('Report persistence key prefix is invalid');
  }
  const reportKey = (id, ownerId) =>
    `${keyPrefix}:{${ownerId}}:report:${id}`;
  const metadataKey = (id, ownerId) =>
    `${keyPrefix}:{${ownerId}}:report-metadata:${id}`;
  const scanReportKey = (scanId, ownerId) =>
    `${keyPrefix}:{${ownerId}}:scan-report:${scanId}`;
  const ownerIndexKey = (ownerId) =>
    `${keyPrefix}:{${ownerId}}:reports`;

  const get = async (id, ownerId) => {
    if (typeof id !== 'string' || !UUID_PATTERN.test(id) || !validOwnerId(ownerId)) {
      return null;
    }
    const normalizedOwnerId = String(ownerId);
    const value = await runPersistentOperation(() => client.eval(GET_REPORT, {
      keys: [reportKey(id, normalizedOwnerId), metadataKey(id, normalizedOwnerId)],
      arguments: [normalizedOwnerId, id]
    }));
    if (value === null || value === undefined) return null;
    if (!Array.isArray(value) || value.length !== 2 ||
        typeof value[0] !== 'string' || typeof value[1] !== 'string') {
      throw Object.assign(new Error('Persistent report read returned an invalid value'), {
        code: 'PERSISTENCE_CORRUPT'
      });
    }
    return parsePersistentReport(value[0], value[1], id, normalizedOwnerId);
  };

  return {
    async create(input) {
      const allowedFields = new Set([
        'ownerId', 'scanId', 'source', 'displayName', 'report', 'integrity'
      ]);
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some((key) => !allowedFields.has(key)) ||
          !validOwnerId(input.ownerId) ||
          typeof input.scanId !== 'string' || !UUID_PATTERN.test(input.scanId) ||
          !['upload', 'github'].includes(input.source) ||
          (input.displayName !== undefined && input.displayName !== null &&
            (typeof input.displayName !== 'string' || input.displayName.length > 200 ||
              /[\u0000-\u001f\u007f]/.test(input.displayName))) ||
          !input.report || typeof input.report !== 'object' || Array.isArray(input.report) ||
          !isReportIntegrityMetadata(input.integrity)) {
        throw new TypeError('Invalid report creation request');
      }
      let serializedReport;
      try {
        serializedReport = JSON.stringify(input.report);
      } catch {
        throw Object.assign(new Error('Report could not be serialized'), {
          code: 'REPORT_SERIALIZATION_FAILED'
        });
      }
      if (typeof serializedReport !== 'string') {
        throw Object.assign(new Error('Report could not be serialized'), {
          code: 'REPORT_SERIALIZATION_FAILED'
        });
      }
      if (Buffer.byteLength(serializedReport, 'utf8') > maxReportBytes) {
        throw Object.assign(new Error('Report exceeds the configured persistence limit'), {
          code: 'REPORT_TOO_LARGE'
        });
      }

      const ownerId = String(input.ownerId);
      const createdTime = now();
      if (!Number.isSafeInteger(createdTime) || createdTime <= 0) {
        throw new TypeError('Report creation time is invalid');
      }
      const createdAt = new Date(createdTime).toISOString();
      const expiresAt = new Date(createdTime + retentionSeconds * 1000).toISOString();
      const ttlMs = retentionSeconds * 1000;
      const schemaVersion = typeof input.report.schemaVersion === 'string'
        ? input.report.schemaVersion
        : null;
      const displayName = input.displayName ?? null;

      for (let attempt = 0; attempt < 3; attempt += 1) {
        const id = randomUUID();
        const metadata = {
          version: 1,
          id,
          ownerId,
          scanId: input.scanId,
          source: input.source,
          status: 'completed',
          schemaVersion,
          displayName,
          createdAt,
          expiresAt
        };
        const record = {
          ...metadata,
          integrity: input.integrity,
          report: JSON.parse(serializedReport)
        };
        const result = await runPersistentOperation(() => client.eval(CREATE_REPORT, {
          keys: [
            reportKey(id, ownerId),
            metadataKey(id, ownerId),
            scanReportKey(input.scanId, ownerId),
            ownerIndexKey(ownerId)
          ],
          arguments: [
            JSON.stringify(record),
            JSON.stringify(metadata),
            String(ttlMs),
            String(maxReportsPerOwner),
            ownerId,
            id,
            String(createdTime),
            input.scanId,
            keyPrefix
          ]
        }));
        if (result === 1) return record;
        if (result === 0) {
          throw Object.assign(new Error('Report retention capacity reached'), {
            code: 'REPORT_CAPACITY'
          });
        }
        if (result === 2) {
          throw Object.assign(new Error('A report already exists for this scan'), {
            code: 'REPORT_SCAN_CONFLICT'
          });
        }
        if (result !== -1) {
          throw Object.assign(new Error('Persistent report creation returned an invalid result'), {
            code: 'PERSISTENCE_CORRUPT'
          });
        }
      }
      throw new Error('Unable to allocate a unique report identifier');
    },
    get,
    async list(ownerId, { limit = 20, offset = 0 } = {}) {
      if (!validOwnerId(ownerId)) throw new TypeError('An authenticated owner is required to list reports');
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50 ||
          !Number.isSafeInteger(offset) || offset < 0 || offset > 10_000) {
        throw new TypeError('Invalid report pagination');
      }
      const normalizedOwnerId = String(ownerId);
      const ids = await runPersistentOperation(() => client.eval(LIST_REPORT_IDS, {
        keys: [ownerIndexKey(normalizedOwnerId)],
        arguments: [normalizedOwnerId, keyPrefix]
      }));
      if (!Array.isArray(ids) || ids.some((id) => typeof id !== 'string' || !UUID_PATTERN.test(id))) {
        throw Object.assign(new Error('Persistent report index is malformed'), {
          code: 'PERSISTENCE_CORRUPT'
        });
      }
      const records = [];
      for (const id of ids) {
        const metadata = await readOwned(
          client,
          metadataKey(id, normalizedOwnerId),
          normalizedOwnerId
        );
        if (!metadata) continue;
        records.push(validateReportMetadata(metadata, id, normalizedOwnerId));
      }
      records.sort((left, right) =>
        Date.parse(right.createdAt) - Date.parse(left.createdAt) ||
        right.id.localeCompare(left.id)
      );
      return {
        reports: records.slice(offset, offset + limit).map((metadata) => ({
          reportId: metadata.id,
          source: metadata.source,
          status: metadata.status,
          schemaVersion: metadata.schemaVersion,
          displayName: metadata.displayName,
          createdAt: metadata.createdAt,
          expiresAt: metadata.expiresAt
        })),
        total: records.length,
        limit,
        offset
      };
    },
    async delete(id, ownerId) {
      if (typeof id !== 'string' || !UUID_PATTERN.test(id) || !validOwnerId(ownerId)) {
        return false;
      }
      const normalizedOwnerId = String(ownerId);
      const currentMetadata = await readOwned(
        client,
        metadataKey(id, normalizedOwnerId),
        normalizedOwnerId
      );
      if (currentMetadata) validateReportMetadata(currentMetadata, id, normalizedOwnerId);
      const result = await runPersistentOperation(() => client.eval(DELETE_REPORT, {
        keys: [
          reportKey(id, normalizedOwnerId),
          metadataKey(id, normalizedOwnerId),
          ownerIndexKey(normalizedOwnerId),
          ...(currentMetadata
            ? [scanReportKey(currentMetadata.scanId, normalizedOwnerId)]
            : [])
        ],
        arguments: [normalizedOwnerId, id]
      }));
      return result === 1;
    }
  };
};
