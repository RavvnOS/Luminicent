import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { isIP } from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createClient } from 'redis';
import AdmZip from 'adm-zip';
import { createApplication } from '../server.js';
import {
  deriveReportIntegrityKey,
  verifyReportIntegrity
} from '../utils/reportIntegrity.js';
import {
  createRedisReportStore,
  createRedisScanRecordStore,
  createRedisSessionRegistry,
  validateRedisConfiguration
} from '../utils/redisPersistence.js';

const OWNER_A = '12345';
const OWNER_B = '67890';
const REPORT_INTEGRITY = {
  version: 1,
  algorithm: 'hmac-sha256',
  digest: Buffer.alloc(32).toString('base64url')
};
const ARCHIVE_REF = '123e4567-e89b-42d3-a456-426614174001';
const OTHER_ARCHIVE_REF = '123e4567-e89b-42d3-a456-426614174002';
const integrationUrl = process.env.REDIS_INTEGRATION_URL;
const restartProbe = process.env.REDIS_RESTART_PROBE;
const restartPrefix = process.env.REDIS_RESTART_PREFIX;
const restartId = process.env.REDIS_RESTART_SCAN_ID;
const backendDirectory = fileURLToPath(new URL('..', import.meta.url));

const runBackendWithRedisUrl = async (redisUrl) => {
  const generatedSecret = () => randomBytes(32).toString('base64url');
  const child = spawn(process.execPath, ['server.js'], {
    cwd: backendDirectory,
    env: {
      ...process.env,
      HOST: '127.0.0.1',
      PORT: '0',
      NODE_ENV: 'development',
      LUMINICENT_API_TOKEN: generatedSecret(),
      SESSION_SECRET: generatedSecret(),
      LUMINICENT_EXECUTION_MODE: 'disabled',
      LUMINICENT_BUILD_NETWORK: 'none',
      LUMINICENT_LOCAL_ONLY: 'false',
      LUMINICENT_COMPOSE_LOCAL_ONLY: 'false',
      LUMINICENT_TRUSTED_TLS_PROXY: 'false',
      FRONTEND_URL: 'http://localhost:5173',
      CORS_ORIGIN: 'http://localhost:5173',
      REDIS_URL: redisUrl
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let output = '';
  child.stdout.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
  child.stderr.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
  const exitPromise = once(child, 'exit').then(([code]) => code);
  const timeout = setTimeout(() => child.kill(), 12_000);
  let exitCode;
  try {
    exitCode = await exitPromise;
  } finally {
    clearTimeout(timeout);
  }
  return { exitCode, output };
};

test('backend startup aborts on missing or unreachable Redis without fallback', async () => {
  const missing = await runBackendWithRedisUrl('');
  assert.equal(missing.exitCode, 1);
  assert.match(missing.output, /REDIS_URL is required for persistent session and scan storage/);
  assert.doesNotMatch(missing.output, /in-memory session|memory store|fallback/i);

  const unavailable = await runBackendWithRedisUrl('redis://127.0.0.1:1');
  assert.equal(unavailable.exitCode, 1);
  assert.match(unavailable.output, /Persistent Redis storage is unavailable; startup aborted/);
  assert.doesNotMatch(unavailable.output, /in-memory session|memory store|fallback/i);
});

const validateIntegrationUrl = (value) => {
  const validated = validateRedisConfiguration({
    REDIS_URL: value,
    NODE_ENV: 'test'
  });
  const url = new URL(validated);
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const ipVersion = isIP(host);
  if (host !== 'localhost' &&
      !(ipVersion === 4 && Number(host.split('.')[0]) === 127) &&
      !(ipVersion === 6 && host === '::1')) {
    throw new Error('Redis integration tests require a loopback-only Redis URL');
  }
  return validated;
};

const createConnectedClient = async (url) => {
  const client = createClient({ url });
  client.on('error', () => {});
  await client.connect();
  return client;
};

const cleanPrefix = async (client, prefix) => {
  const keys = [];
  for await (const keyBatch of client.scanIterator({ MATCH: `${prefix}:*`, COUNT: 100 })) {
    keys.push(...keyBatch);
    if (keys.length >= 100) {
      await client.del(...keys);
      keys.length = 0;
    }
  }
  if (keys.length > 0) await client.del(...keys);
};

const closeClient = async (client) => {
  if (!client?.isOpen) return;
  await client.close();
};

test('real Redis AOF restart recovery probe', {
  skip: !['seed', 'verify'].includes(restartProbe)
}, async (t) => {
  assert.ok(integrationUrl, 'REDIS_INTEGRATION_URL is required for restart verification');
  assert.match(restartPrefix || '', /^luminicent-restart-it-[A-Za-z0-9_-]{1,58}$/);
  const client = await createConnectedClient(validateIntegrationUrl(integrationUrl));
  t.after(async () => {
    if (restartProbe === 'verify') await cleanPrefix(client, restartPrefix);
    await closeClient(client);
  });
  const store = createRedisScanRecordStore({
    client,
    keyPrefix: restartPrefix,
    retentionSeconds: 300
  });
  const reportStore = createRedisReportStore({
    client,
    keyPrefix: restartPrefix,
    retentionSeconds: 300
  });

  if (restartProbe === 'seed') {
    const { job } = await store.createJob({
      ownerId: OWNER_A,
      idempotencyKey: createHash('sha256').update(restartPrefix).digest('hex'),
      archiveRef: ARCHIVE_REF
    });
    await reportStore.create({
      ownerId: OWNER_A,
      scanId: job.id,
      source: 'github',
      displayName: 'safe-owner/safe-repo @ main',
      integrity: REPORT_INTEGRITY,
      report: {
        schemaVersion: '2.0.0',
        checks: [],
        findings: [],
        risk: { level: 'low' },
        limitations: []
      }
    });
    t.diagnostic(`Restart recovery probe scan ID: ${job.id}`);
    return;
  }

  assert.match(restartId || '', /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  const recovered = await store.getOwnedJob(restartId, OWNER_A);
  assert.ok(recovered, 'canonical scan job must survive the Redis process restart');
  assert.equal(recovered.state, 'queued');
  assert.equal(recovered.archiveRef, ARCHIVE_REF);
  const listedReports = await reportStore.list(OWNER_A);
  assert.equal(listedReports.total, 1, 'saved report metadata must survive the Redis process restart');
  const recoveredReport = await reportStore.get(listedReports.reports[0].reportId, OWNER_A);
  assert.equal(recoveredReport.scanId, restartId);
  assert.deepEqual(recoveredReport.report.findings, []);
});

test('application report routes enforce HMAC secret rotation across application restart', {
  skip: !integrationUrl || ['seed', 'verify'].includes(restartProbe)
    ? 'Requires the isolated loopback Redis integration phase'
    : false
}, async (t) => {
  const url = validateIntegrationUrl(integrationUrl);
  const prefix = `luminicent-rotation-it-${randomUUID().replace(/-/g, '')}`;
  const client = await createConnectedClient(url);
  const sha256 = (value) => createHash('sha256').update(value).digest('hex');
  const secretA = randomBytes(32).toString('base64url');
  const secretB = randomBytes(32).toString('base64url');
  const previousEnvironment = new Map();
  const environment = {
    NODE_ENV: 'development',
    HOST: '127.0.0.1',
    PORT: '0',
    LUMINICENT_API_TOKEN: randomBytes(32).toString('base64url'),
    SESSION_SECRET: secretA,
    SESSION_COOKIE_NAME: `p024_${randomUUID().replace(/-/g, '')}`,
    SESSION_SECURE: 'false',
    SESSION_SAME_SITE: 'lax',
    FRONTEND_URL: 'http://localhost:5173',
    CORS_ORIGIN: 'http://localhost:5173',
    GITHUB_CALLBACK_URL: 'http://localhost:5173/api/github/callback',
    GITHUB_REDIRECT_URI: 'http://localhost:5173/api/github/callback',
    GITHUB_CLIENT_ID: 'p024-isolated-test-client',
    GITHUB_CLIENT_SECRET: randomBytes(32).toString('base64url'),
    LUMINICENT_EXECUTION_MODE: 'disabled',
    LUMINICENT_BUILD_NETWORK: 'none',
    LUMINICENT_LOCAL_ONLY: 'false',
    LUMINICENT_COMPOSE_LOCAL_ONLY: 'false',
    LUMINICENT_TRUSTED_TLS_PROXY: 'false'
  };
  for (const [name, value] of Object.entries(environment)) {
    previousEnvironment.set(name, process.env[name]);
    process.env[name] = value;
  }

  let application;
  const sessionIds = new Set();
  const closeApplication = async () => {
    if (!application) return;
    const current = application;
    application = null;
    await current.close();
    if (current.server.listening) {
      await new Promise((resolve, reject) => {
        current.server.close((error) => error ? reject(error) : resolve());
      });
    }
  };
  t.after(async () => {
    try {
      await closeApplication();
    } finally {
      try {
        await cleanPrefix(client, prefix);
      } finally {
        try {
          if (sessionIds.size > 0) {
            await client.del(...[...sessionIds].map((id) => `luminicent:web-session:${id}`));
          }
        } finally {
          for (const [name, value] of previousEnvironment) {
            if (value === undefined) delete process.env[name];
            else process.env[name] = value;
          }
          await closeClient(client);
        }
      }
    }
  });

  const createTestApplication = async (sessionSecret) => {
    process.env.SESSION_SECRET = sessionSecret;
    const current = createApplication({
      redisClient: client,
      env: process.env,
      logger: { warn() {}, error() {} },
      reportStoreOptions: { keyPrefix: prefix },
      githubRouterOptions: {
        httpClient: {
          async post(providerUrl, body) {
            assert.equal(providerUrl, 'https://github.com/login/oauth/access_token');
            return {
              data: {
                access_token: `p024-token-${body.code}`,
                scope: 'repo read:user'
              }
            };
          },
          async get(providerUrl, options = {}) {
            if (providerUrl !== 'https://api.github.com/user') {
              throw new Error('Unexpected mocked GitHub request');
            }
            const token = options.headers?.Authorization?.replace(/^Bearer /, '');
            const id = token === 'p024-token-owner-a' ? OWNER_A : OWNER_B;
            return {
              data: {
                id: Number(id),
                login: id === OWNER_A ? 'p024-owner-a' : 'p024-owner-b',
                name: 'P0.24 isolated test owner',
                avatar_url: '',
                html_url: `https://github.com/${id}`,
                type: 'User'
              }
            };
          }
        }
      }
    });
    application = current;
    await new Promise((resolve, reject) => {
      current.server.once('error', reject);
      current.server.listen(0, '127.0.0.1', resolve);
    });
    return current;
  };

  const createAuthenticatedClient = async (current, code) => {
    let cookie = '';
    const baseUrl = `http://127.0.0.1:${current.server.address().port}`;
    const request = async (endpoint, options = {}) => {
      const headers = new Headers(options.headers);
      if (cookie) headers.set('Cookie', cookie);
      const response = await fetch(`${baseUrl}${endpoint}`, {
        ...options,
        headers,
        redirect: 'manual'
      });
      for (const setCookie of response.headers.getSetCookie?.() || []) {
        cookie = setCookie.split(';', 1)[0];
        const encoded = decodeURIComponent(cookie.slice(cookie.indexOf('=') + 1));
        if (encoded.startsWith('s:')) {
          sessionIds.add(encoded.slice(2).split('.', 1)[0]);
        }
      }
      return response;
    };

    const login = await request('/api/github/login');
    assert.equal(login.status, 302);
    const authorizeUrl = new URL(login.headers.get('location'));
    const state = authorizeUrl.searchParams.get('state');
    assert.ok(state);
    const callback = await request(
      `/api/github/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`
    );
    assert.equal(callback.status, 302);
    assert.match(callback.headers.get('location'), /github_status=success/);

    const csrfResponse = await request('/api/csrf');
    assert.equal(csrfResponse.status, 200);
    const { csrfToken } = await csrfResponse.json();
    assert.ok(csrfToken);

    const sessionResponse = await request('/api/sessions', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': csrfToken,
        'Content-Type': 'application/json'
      },
      body: '{}'
    });
    assert.equal(sessionResponse.status, 201);
    const capability = await sessionResponse.json();
    return { request, csrfToken, capability };
  };

  const archive = new AdmZip();
  archive.addFile('README.md', Buffer.from('# HMAC rotation fixture\n'));
  archive.addFile(
    'src/app.js',
    Buffer.from('export function safe(value) { return value; }\n')
  );
  const archiveBytes = archive.toBuffer();
  const submitReport = async (authenticated, displayName) => {
    const form = new FormData();
    form.append('file', new Blob([archiveBytes], { type: 'application/zip' }), displayName);
    return authenticated.request('/api/upload', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': authenticated.csrfToken,
        'X-Luminicent-Session-Id': authenticated.capability.sessionId,
        'X-Luminicent-Session-Token': authenticated.capability.sessionToken
      },
      body: form
    });
  };
  const recordKey = (reportId, ownerId) => `${prefix}:{${ownerId}}:report:${reportId}`;

  const appA = await createTestApplication(secretA);
  const ownerA = await createAuthenticatedClient(appA, 'owner-a');
  const uploadA = await submitReport(ownerA, 'secret-a-report.zip');
  assert.equal(uploadA.status, 200);
  const bodyA = await uploadA.json();
  assert.equal(bodyA.success, true);
  assert.ok(bodyA.reportId);
  assert.equal(Object.hasOwn(bodyA, 'integrity'), false);
  assert.equal(Object.hasOwn(bodyA.report, 'integrity'), false);

  const rawA = await client.get(recordKey(bodyA.reportId, OWNER_A));
  assert.ok(rawA, 'Secret-A report record must be persisted in isolated Redis');
  const recordA = JSON.parse(rawA);
  assert.equal(recordA.ownerId, OWNER_A);
  assert.equal(recordA.source, 'upload');
  assert.ok(recordA.integrity);
  assert.equal(verifyReportIntegrity(recordA.report, {
    ownerId: OWNER_A,
    scanId: recordA.scanId,
    source: recordA.source,
    displayName: recordA.displayName
  }, recordA.integrity, deriveReportIntegrityKey(secretA)), true);
  const retrievedA = await ownerA.request(`/api/reports/${bodyA.reportId}`);
  assert.equal(retrievedA.status, 200);
  const retrievedBodyA = await retrievedA.json();
  assert.deepEqual(retrievedBodyA.report, bodyA.report);
  assert.equal(Object.hasOwn(retrievedBodyA, 'integrity'), false);
  assert.equal(Object.hasOwn(retrievedBodyA.report, 'integrity'), false);
  for (const responseBody of [bodyA, retrievedBodyA]) {
    const serialized = JSON.stringify(responseBody);
    assert.doesNotMatch(serialized, new RegExp(secretA));
    assert.doesNotMatch(serialized, new RegExp(recordA.integrity.digest));
  }

  await closeApplication();
  assert.equal(sha256(await client.get(recordKey(bodyA.reportId, OWNER_A))), sha256(rawA),
    'Secret-A report bytes must remain in Redis after application shutdown');

  const appB = await createTestApplication(secretB);
  assert.equal(sha256(await client.get(recordKey(bodyA.reportId, OWNER_A))), sha256(rawA),
    'the same report record must remain unchanged after application restart');
  const ownerAAfterRestart = await createAuthenticatedClient(appB, 'owner-a');
  const rejectedA = await ownerAAfterRestart.request(`/api/reports/${bodyA.reportId}`);
  assert.equal(rejectedA.status, 500);
  const rejectionBody = await rejectedA.json();
  assert.deepEqual(rejectionBody, {
    error: 'Stored report failed integrity validation'
  });
  assert.doesNotMatch(JSON.stringify(rejectionBody), new RegExp(secretA));
  assert.doesNotMatch(JSON.stringify(rejectionBody), new RegExp(secretB));
  assert.doesNotMatch(JSON.stringify(rejectionBody), new RegExp(recordA.integrity.digest));
  assert.doesNotMatch(JSON.stringify(rejectionBody), /secret-a-report|safe\(value\)/);
  assert.equal(sha256(await client.get(recordKey(bodyA.reportId, OWNER_A))), sha256(rawA),
    'failed Secret-B retrieval must not modify or delete the Secret-A Redis record');
  assert.equal(verifyReportIntegrity(recordA.report, {
    ownerId: OWNER_A,
    scanId: recordA.scanId,
    source: recordA.source,
    displayName: recordA.displayName
  }, recordA.integrity, deriveReportIntegrityKey(secretB)), false);

  const uploadB = await submitReport(ownerAAfterRestart, 'secret-b-report.zip');
  assert.equal(uploadB.status, 200);
  const bodyB = await uploadB.json();
  assert.equal(bodyB.success, true);
  assert.ok(bodyB.reportId);
  assert.notEqual(bodyB.reportId, bodyA.reportId);
  assert.equal(Object.hasOwn(bodyB, 'integrity'), false);
  assert.equal(Object.hasOwn(bodyB.report, 'integrity'), false);

  const rawB = await client.get(recordKey(bodyB.reportId, OWNER_A));
  assert.ok(rawB, 'Secret-B report record must be persisted in isolated Redis');
  const recordB = JSON.parse(rawB);
  assert.ok(recordB.integrity);
  assert.equal(recordB.ownerId, OWNER_A);
  assert.equal(verifyReportIntegrity(recordB.report, {
    ownerId: OWNER_A,
    scanId: recordB.scanId,
    source: recordB.source,
    displayName: recordB.displayName
  }, recordB.integrity, deriveReportIntegrityKey(secretB)), true);
  assert.equal(verifyReportIntegrity(recordB.report, {
    ownerId: OWNER_A,
    scanId: recordB.scanId,
    source: recordB.source,
    displayName: recordB.displayName
  }, recordB.integrity, deriveReportIntegrityKey(secretA)), false);

  const retrievedB = await ownerAAfterRestart.request(`/api/reports/${bodyB.reportId}`);
  assert.equal(retrievedB.status, 200);
  const retrievedBodyB = await retrievedB.json();
  assert.deepEqual(retrievedBodyB.report, bodyB.report);
  assert.equal(Object.hasOwn(retrievedBodyB, 'integrity'), false);
  assert.equal(Object.hasOwn(retrievedBodyB.report, 'integrity'), false);
  for (const responseBody of [bodyB, retrievedBodyB]) {
    const serialized = JSON.stringify(responseBody);
    assert.doesNotMatch(serialized, new RegExp(secretB));
    assert.doesNotMatch(serialized, new RegExp(recordB.integrity.digest));
  }

  const ownerB = await createAuthenticatedClient(appB, 'owner-b');
  for (const reportId of [bodyA.reportId, bodyB.reportId]) {
    const unauthorizedRead = await ownerB.request(`/api/reports/${reportId}`);
    assert.equal(unauthorizedRead.status, 404);
    assert.deepEqual(await unauthorizedRead.json(), { error: 'Report not found' });
  }
  assert.equal(sha256(await client.get(recordKey(bodyA.reportId, OWNER_A))), sha256(rawA),
    'unauthorized reads must not modify the Secret-A report');
  assert.equal(sha256(await client.get(recordKey(bodyB.reportId, OWNER_A))), sha256(rawB),
    'unauthorized reads must not modify the Secret-B report');
});

test('real Redis canonical ScanJob ownership, idempotency, transitions, progress, and expiry', {
  skip: !integrationUrl || ['seed', 'verify'].includes(restartProbe)
    ? 'Set REDIS_INTEGRATION_URL to a disposable loopback Redis service'
    : false
}, async (t) => {
  const url = validateIntegrationUrl(integrationUrl);
  const prefix = `luminicent-scan-job-it-${randomUUID().replace(/-/g, '')}`;
  const clientA = await createConnectedClient(url);
  const clientB = await createConnectedClient(url);
  t.after(async () => {
    await cleanPrefix(clientA, prefix);
    await Promise.all([closeClient(clientA), closeClient(clientB)]);
  });
  const storeA = createRedisScanRecordStore({ client: clientA, keyPrefix: prefix });
  const storeB = createRedisScanRecordStore({ client: clientB, keyPrefix: prefix });
  const idempotencyKey = createHash('sha256').update(prefix).digest('hex');
  const input = {
    ownerId: OWNER_A,
    idempotencyKey,
    archiveRef: ARCHIVE_REF
  };
  const duplicateSubmissions = await Promise.all([
    storeA.createJob(input),
    storeB.createJob(input)
  ]);
  assert.equal(duplicateSubmissions.filter((result) => result.created).length, 1);
  assert.equal(duplicateSubmissions[0].job.id, duplicateSubmissions[1].job.id);
  const created = duplicateSubmissions[0];
  assert.equal(created.job.state, 'queued');
  assert.deepEqual(await storeB.getOwnedJob(created.job.id, OWNER_A), created.job);
  assert.equal(await storeB.getJob(created.job.id, OWNER_B), null);
  assert.deepEqual(await storeB.createJob(input), {
    job: created.job,
    created: false
  });
  await assert.rejects(storeB.createJob({
    ...input,
    archiveRef: OTHER_ARCHIVE_REF
  }), { code: 'SCAN_IDEMPOTENCY_CONFLICT' });

  const ttl = await clientA.pTTL(
    `${prefix}:{${OWNER_A}}:scan-job:${created.job.id}`
  );
  assert.ok(ttl > 30 * 24 * 60 * 60 * 1000 - 5000);
  assert.ok(ttl <= 30 * 24 * 60 * 60 * 1000);

  const contenders = await Promise.all([
    storeA.transitionJob({
      id: created.job.id,
      ownerId: OWNER_A,
      expectedState: 'queued',
      state: 'running'
    }),
    storeB.transitionJob({
      id: created.job.id,
      ownerId: OWNER_A,
      expectedState: 'queued',
      state: 'cancelled'
    })
  ]);
  assert.equal(contenders.filter(Boolean).length, 1);
  const winner = await storeA.getOwnedJob(created.job.id, OWNER_A);
  assert.ok(['running', 'cancelled'].includes(winner.state));
  if (winner.state === 'running') {
    const updated = await storeB.updateProgress({
      id: winner.id,
      ownerId: OWNER_A,
      progress: 40,
      stage: 'analyzing'
    });
    assert.equal(updated.progress, 40);
    await assert.rejects(storeA.updateProgress({
      id: winner.id,
      ownerId: OWNER_A,
      progress: 39,
      stage: 'analyzing'
    }), /Invalid scan job progress update/);
  }

  const retryInput = {
    ownerId: OWNER_A,
    idempotencyKey: createHash('sha256').update(`${prefix}-retry`).digest('hex'),
    archiveRef: OTHER_ARCHIVE_REF
  };
  const retryJob = await storeA.createJob(retryInput);
  const retryUpdates = await Promise.all([
    storeA.updateRetryMetadata({
      id: retryJob.job.id,
      ownerId: OWNER_A,
      expectedAttempt: 0
    }),
    storeB.updateRetryMetadata({
      id: retryJob.job.id,
      ownerId: OWNER_A,
      expectedAttempt: 0
    })
  ]);
  assert.equal(retryUpdates.filter(Boolean).length, 1);
  assert.equal((await storeA.getOwnedJob(retryJob.job.id, OWNER_A)).attempt, 1);

  const expiringStore = createRedisScanRecordStore({
    client: clientA,
    keyPrefix: prefix,
    retentionSeconds: 2
  });
  const expiringJob = await expiringStore.createJob({
    ownerId: OWNER_A,
    idempotencyKey: createHash('sha256').update(`${prefix}-expires`).digest('hex'),
    archiveRef: OTHER_ARCHIVE_REF
  });
  assert.ok(await clientA.pTTL(
    `${prefix}:{${OWNER_A}}:scan-job:${expiringJob.job.id}`
  ) > 0);
  await new Promise((resolve) => setTimeout(resolve, 2100));
  assert.equal(await storeB.getOwnedJob(expiringJob.job.id, OWNER_A), null);
});

test('real Redis owner-scoped persistence, atomic capacity, expiry, retention, and outage behavior', {
  skip: !integrationUrl || ['seed', 'verify'].includes(restartProbe)
    ? 'Set REDIS_INTEGRATION_URL to a disposable loopback Redis service'
    : false
}, async (t) => {
  const url = validateIntegrationUrl(integrationUrl);
  const prefix = `luminicent-it-${randomUUID().replace(/-/g, '')}`;
  const clientA = await createConnectedClient(url);
  const clientB = await createConnectedClient(url);
  t.after(async () => {
    await cleanPrefix(clientA, prefix);
    await Promise.all([closeClient(clientA), closeClient(clientB)]);
  });

  const registryA = createRedisSessionRegistry({
    client: clientA,
    keyPrefix: prefix,
    ttlMs: 1800,
    maxSessions: 3
  });
  const registryB = createRedisSessionRegistry({
    client: clientB,
    keyPrefix: prefix,
    ttlMs: 1800,
    maxSessions: 3
  });
  t.after(() => {
    registryA.close();
});

test('real Redis report persistence, ownership, retention, capacity, and delete races', {
    skip: !integrationUrl || ['seed', 'verify'].includes(restartProbe)
      ? 'Set REDIS_INTEGRATION_URL to a disposable loopback Redis service'
      : false
}, async (t) => {
    const url = validateIntegrationUrl(integrationUrl);
    const prefix = `luminicent-report-it-${randomUUID().replace(/-/g, '')}`;
    const clientA = await createConnectedClient(url);
    const clientB = await createConnectedClient(url);
    t.after(async () => {
      await cleanPrefix(clientA, prefix);
      await Promise.all([closeClient(clientA), closeClient(clientB)]);
    });

    const storeA = createRedisReportStore({
      client: clientA,
      keyPrefix: prefix,
      retentionSeconds: 30,
      maxReportsPerOwner: 2
    });
    const storeB = createRedisReportStore({
      client: clientB,
      keyPrefix: prefix,
      retentionSeconds: 30,
      maxReportsPerOwner: 2
    });
    const firstInput = {
      ownerId: OWNER_A,
      scanId: ARCHIVE_REF,
      source: 'github',
      displayName: 'safe-owner/safe-repo @ main',
      integrity: REPORT_INTEGRITY,
      report: {
        schemaVersion: '2.0.0',
        checks: [],
        findings: [],
        risk: { level: 'low' },
        limitations: []
      }
    };
    const first = await storeA.create(firstInput);
    assert.deepEqual(await storeB.get(first.id, OWNER_A), first);
    assert.equal(await storeB.get(first.id, OWNER_B), null);
    assert.deepEqual(await storeB.list(OWNER_A), {
      reports: [{
        reportId: first.id,
        source: 'github',
        status: 'completed',
        schemaVersion: '2.0.0',
        displayName: firstInput.displayName,
        createdAt: first.createdAt,
        expiresAt: first.expiresAt
      }],
      total: 1,
      limit: 20,
      offset: 0
    });
    assert.equal(await clientA.get(`${prefix}:{${OWNER_A}}:scan-report:${ARCHIVE_REF}`), first.id);
    await assert.rejects(storeB.create(firstInput), { code: 'REPORT_SCAN_CONFLICT' });

    const second = await storeB.create({
      ...firstInput,
      scanId: OTHER_ARCHIVE_REF,
      source: 'upload',
      displayName: null
    });
    assert.ok(await clientA.pTTL(`${prefix}:{${OWNER_A}}:report:${second.id}`) > 0);
    const overCapacity = await Promise.allSettled(
      Array.from({ length: 3 }, (_, index) => storeA.create({
        ...firstInput,
        scanId: randomUUID(),
        displayName: `capacity-${index}`
      }))
    );
    assert.deepEqual(overCapacity.map((result) =>
      result.status === 'rejected' && result.reason.code === 'REPORT_CAPACITY'
    ), [true, true, true]);
    assert.equal((await storeB.list(OWNER_A)).total, 2);
    assert.equal(await storeB.delete(first.id, OWNER_B), false);
    assert.equal(await storeB.delete(first.id, OWNER_A), true);
    assert.equal(await storeA.get(first.id, OWNER_A), null);

    const raceScanId = randomUUID();
    const raceInput = { ...firstInput, ownerId: OWNER_B, scanId: raceScanId };
    const original = await storeA.create(raceInput);
    let replacement;
    let interleaved = false;
    const raceStore = createRedisReportStore({
      client: {
        eval: async (script, options) => {
          if (!interleaved && script.includes('-- luminicent:delete-report')) {
            interleaved = true;
            assert.equal(await storeA.delete(original.id, OWNER_B), true);
            replacement = await storeA.create(raceInput);
          }
          return clientB.eval(script, options);
        }
      },
      keyPrefix: prefix,
      retentionSeconds: 30,
      maxReportsPerOwner: 2
    });
    assert.equal(await raceStore.delete(original.id, OWNER_B), false);
    assert.ok(replacement);
    assert.equal(await clientB.get(`${prefix}:{${OWNER_B}}:scan-report:${raceScanId}`), replacement.id);
    await assert.rejects(storeB.create(raceInput), { code: 'REPORT_SCAN_CONFLICT' });

    const stale = await storeA.create({
      ...firstInput,
      ownerId: OWNER_B,
      scanId: randomUUID()
    });
    await clientA.del(`${prefix}:{${OWNER_B}}:report:${stale.id}`);
    assert.equal((await storeA.list(OWNER_B)).reports.some((item) =>
      item.reportId === stale.id
    ), false);
    assert.equal(await clientA.zScore(`${prefix}:{${OWNER_B}}:reports`, stale.id), null);

    const expiringStore = createRedisReportStore({
      client: clientA,
      keyPrefix: prefix,
      retentionSeconds: 2,
      maxReportsPerOwner: 2
    });
    const expiring = await expiringStore.create({
      ...firstInput,
      ownerId: '54321',
      scanId: randomUUID()
    });
    assert.ok(await clientA.pTTL(`${prefix}:{54321}:report:${expiring.id}`) > 0);
    await new Promise((resolve) => setTimeout(resolve, 2100));
    assert.equal(await storeB.get(expiring.id, '54321'), null);
    assert.equal((await expiringStore.list('54321')).total, 0);
    registryB.close();
  });

  const capability = await registryA.create(OWNER_A);
  assert.equal(await registryB.verify(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), true);
  const rawCapabilityRecord = JSON.parse(await clientA.get(
    `${prefix}:{${OWNER_A}}:capability:${capability.sessionId}`
  ));
  assert.notEqual(rawCapabilityRecord.tokenDigest, capability.sessionToken);
  assert.equal(await registryB.getRemainingTtlMs(
    capability.sessionId,
    OWNER_A
  ) > 0, true);
  assert.equal(await registryB.verify(
    capability.sessionId,
    capability.sessionToken,
    OWNER_B
  ), false);
  assert.equal(await registryB.delete(
    capability.sessionId,
    capability.sessionToken,
    OWNER_B
  ), false);
  assert.equal(await registryB.verify(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), true);
  await clientA.set(`${prefix}:{${OWNER_A}}:capabilities`, 'wrong-key-type');
  await assert.rejects(registryA.delete(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), { code: 'PERSISTENCE_UNAVAILABLE' });
  assert.equal(await registryB.verify(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), true);
  await clientA.del(`${prefix}:{${OWNER_A}}:capabilities`);
  assert.equal(await registryA.delete(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), true);
  assert.equal(await registryB.verify(
    capability.sessionId,
    capability.sessionToken,
    OWNER_A
  ), false);

  const concurrentCreations = await Promise.allSettled(
    Array.from({ length: 12 }, (_, index) =>
      (index % 2 === 0 ? registryA : registryB).create(OWNER_A))
  );
  assert.equal(concurrentCreations.filter((result) => result.status === 'fulfilled').length, 3);
  assert.equal(concurrentCreations.filter((result) =>
    result.status === 'rejected' && result.reason.code === 'SESSION_CAPACITY'
  ).length, 9);
  for (const result of concurrentCreations) {
    if (result.status === 'fulfilled') {
      assert.equal(await registryB.verify(
        result.value.sessionId,
        result.value.sessionToken,
        OWNER_A
      ), true);
    }
  }
  const expiredCapability = concurrentCreations.find(
    (result) => result.status === 'fulfilled'
  ).value;
  assert.equal((await registryA.create(OWNER_B)).sessionId.length, 36);
  await new Promise((resolve) => setTimeout(resolve, 2100));
  assert.equal(await registryB.verify(
    expiredCapability.sessionId,
    expiredCapability.sessionToken,
    OWNER_A
  ), false);
  assert.equal(await registryB.has(expiredCapability.sessionId, OWNER_A), false);
  assert.equal(await registryB.delete(
    expiredCapability.sessionId,
    expiredCapability.sessionToken,
    OWNER_A
  ), false);
  const capabilityPattern = `${prefix}:{${OWNER_A}}:capability:*`;
  const existingCapabilityKeys = new Set();
  for await (const keyBatch of clientA.scanIterator({
    MATCH: capabilityPattern,
    COUNT: 100
  })) {
    for (const key of keyBatch) existingCapabilityKeys.add(key);
  }
  await clientA.set(`${prefix}:{${OWNER_A}}:capabilities`, 'wrong-key-type');
  await assert.rejects(registryA.create(OWNER_A), {
    code: 'PERSISTENCE_UNAVAILABLE'
  });
  const partialCapabilityKeys = [];
  for await (const keyBatch of clientA.scanIterator({
    MATCH: capabilityPattern,
    COUNT: 100
  })) {
    partialCapabilityKeys.push(...keyBatch);
  }
  const unexpectedCapabilityKeys = partialCapabilityKeys.filter((key) =>
    !existingCapabilityKeys.has(key)
  );
  assert.deepEqual(unexpectedCapabilityKeys, []);
  await clientA.del(`${prefix}:{${OWNER_A}}:capabilities`);

  const recordsA = createRedisScanRecordStore({
    client: clientA,
    keyPrefix: prefix,
    retentionSeconds: 30
  });
  const recordsB = createRedisScanRecordStore({
    client: clientB,
    keyPrefix: prefix,
    retentionSeconds: 30
  });
  const record = await recordsA.create({ ownerId: OWNER_A, source: 'github' });
  assert.deepEqual(await recordsB.get(record.id, OWNER_A), record);
  const configuredRetentionMs = await clientA.pTTL(`${prefix}:scan-record:${record.id}`);
  assert.ok(configuredRetentionMs > 30 * 1000 - 5000);
  assert.ok(configuredRetentionMs <= 30 * 1000);
  assert.equal(await recordsB.get(record.id, OWNER_B), null);
  assert.equal(Object.hasOwn(recordsA, 'list'), false);
  assert.equal(await recordsB.transition({
    id: record.id,
    ownerId: OWNER_B,
    expectedStatus: 'queued',
    status: 'running'
  }), null);
  await assert.rejects(recordsB.transition({
    id: record.id,
    ownerId: OWNER_A,
    expectedStatus: 'queued',
    status: 'completed'
  }), /Invalid scan record transition/);
  assert.equal((await recordsA.get(record.id, OWNER_A)).status, 'queued');

  const corruptedId = randomUUID();
  await clientA.set(`${prefix}:scan-record:${corruptedId}`, JSON.stringify({
    id: corruptedId,
    ownerId: OWNER_A,
    status: 'completed',
    source: 'upload'
  }), { EX: 30 });
  await assert.rejects(recordsB.get(corruptedId, OWNER_A), /Invalid scan record/);

  const expiringRecords = createRedisScanRecordStore({
    client: clientA,
    keyPrefix: prefix,
    retentionSeconds: 2
  });
  const expiringRecord = await expiringRecords.create({
    ownerId: OWNER_A,
    source: 'upload'
  });
  assert.ok(await clientA.pTTL(`${prefix}:scan-record:${expiringRecord.id}`) > 0);
  await new Promise((resolve) => setTimeout(resolve, 2300));
  assert.equal(await recordsB.get(expiringRecord.id, OWNER_A), null);

  const outageClient = await createConnectedClient(url);
  const outageRegistry = createRedisSessionRegistry({
    client: outageClient,
    keyPrefix: prefix
  });
  outageClient.destroy();
  await assert.rejects(
    outageRegistry.verify(record.id, 'not-a-capability', OWNER_A),
    { code: 'PERSISTENCE_UNAVAILABLE' }
  );
  await assert.rejects(
    outageRegistry.create(OWNER_A),
    { code: 'PERSISTENCE_UNAVAILABLE' }
  );
  const outageStore = createRedisScanRecordStore({
    client: outageClient,
    keyPrefix: prefix
  });
  await assert.rejects(
    outageStore.create({ ownerId: OWNER_A, source: 'upload' }),
    { code: 'PERSISTENCE_UNAVAILABLE' }
  );
  await assert.rejects(
    outageStore.get(record.id, OWNER_A),
    { code: 'PERSISTENCE_UNAVAILABLE' }
  );
  outageRegistry.close();
});
