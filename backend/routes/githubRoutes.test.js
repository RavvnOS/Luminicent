import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import express from 'express';
import session from 'express-session';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { cleanupFailedDeployment, createGithubRouter } from './githubRoutes.js';
import { createUploadRouter } from './upload.js';
import {
  configureProxyTrust,
  createSessionCookieOptions,
  createInMemorySessionRegistry,
  validateSecurityConfig
} from '../utils/accessControl.js';
import { analyzeProduction } from '../utils/productionAnalyzer.js';
import { createInMemoryReportStore } from '../test-utils/reportStore.js';
import { deriveReportIntegrityKey } from '../utils/reportIntegrity.js';

const API_TOKEN = Buffer.from('github-api-test-fixture-32-bytes!!').toString('base64url');
const OAUTH_SESSION_SECRET = Buffer.from('oauth-session-test-fixture-32-bytes!').toString('base64url');
const REPORT_INTEGRITY_KEY = deriveReportIntegrityKey(
  Buffer.from('github-report-integrity-test-secret-32').toString('base64url')
);
const CSRF_TOKEN = Buffer.alloc(32, 2).toString('base64url');
const GITHUB_OWNER_ID = '12345';

const setOAuthEnvironment = (testContext, overrides = {}) => {
  const values = {
    NODE_ENV: 'production',
    HOST: '127.0.0.1',
    LUMINICENT_TRUSTED_TLS_PROXY: 'true',
    LUMINICENT_LOCAL_ONLY: 'false',
    LUMINICENT_COMPOSE_LOCAL_ONLY: 'false',
    LUMINICENT_EXECUTION_MODE: 'disabled',
    LUMINICENT_BUILD_NETWORK: 'none',
    LUMINICENT_API_TOKEN: API_TOKEN,
    SESSION_SECRET: OAUTH_SESSION_SECRET,
    SESSION_SECURE: 'true',
    SESSION_SAME_SITE: 'none',
    SESSION_COOKIE_NAME: 'oauth_test_session',
    FRONTEND_URL: 'https://app.example.test',
    CORS_ORIGIN: 'https://app.example.test',
    GITHUB_CALLBACK_URL: 'https://api.example.test/api/github/callback',
    GITHUB_REDIRECT_URI: 'https://api.example.test/api/github/callback',
    GITHUB_CLIENT_ID: 'test-client-id',
    GITHUB_CLIENT_SECRET: 'test-provider-secret'
  };
  const keys = new Set([...Object.keys(values), ...Object.keys(overrides)]);
  const previous = new Map([...keys].map((key) => [key, process.env[key]]));
  Object.assign(process.env, values);
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  testContext.after(() => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
};

const startOAuthTestApp = async (testContext, httpClient, logged = [], oauthOverrides = {}) => {
  setOAuthEnvironment(testContext, oauthOverrides);
  const securityConfig = validateSecurityConfig(process.env);
  const backendApp = express();
  backendApp.locals.browserAllowedOrigins = ['https://app.example.test'];
  configureProxyTrust(backendApp, securityConfig);
  backendApp.use(session({
    name: process.env.SESSION_COOKIE_NAME,
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: createSessionCookieOptions(process.env, securityConfig)
  }));
  backendApp.use('/api/github', createGithubRouter({
    httpClient,
    logger: {
      error: (...args) => logged.push(args),
      warn: (...args) => logged.push(args)
    }
  }));
  const backend = http.createServer(backendApp);
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');

  const proxy = http.createServer((incoming, outgoing) => {
    const upstream = http.request({
      host: '127.0.0.1',
      port: backend.address().port,
      method: incoming.method,
      path: incoming.url,
      headers: {
        ...incoming.headers,
        host: 'api.example.test',
        'x-forwarded-host': 'app.example.test',
        'x-forwarded-proto': 'https'
      }
    }, (response) => {
      outgoing.writeHead(response.statusCode, response.headers);
      response.pipe(outgoing);
    });
    upstream.on('error', () => {
      outgoing.statusCode = 502;
      outgoing.end();
    });
    incoming.pipe(upstream);
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  testContext.after(async () => {
    await Promise.all([backend, proxy].map((server) => new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    })));
  });

  return {
    backendUrl: `http://127.0.0.1:${backend.address().port}`,
    proxyUrl: `http://127.0.0.1:${proxy.address().port}`
  };
};

const createRegistrySession = () => {
  const registry = createInMemorySessionRegistry({ sweepIntervalMs: 60_000 });
  const credentials = registry.create(GITHUB_OWNER_ID);
  return { registry, ownerId: GITHUB_OWNER_ID, ...credentials };
};

const startGithubServer = async (testContext, failureStage, cleanupFails = false, overrides = {}) => {
  const uploadsRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-github-test-'));
  const sessionRegistry = createInMemorySessionRegistry({ sweepIntervalMs: 60_000 });
  const credentials = sessionRegistry.create(GITHUB_OWNER_ID);
  const reportStore = overrides.reportStore || createInMemoryReportStore();
  let githubUserId = Number(GITHUB_OWNER_ID);
  const records = new Map();
  const scanRecords = new Map();
  const resources = new Set();
  const cleanupCalls = [];
  const discardCalls = [];
  const logged = [];
  const calls = { github: 0, archive: 0, analyze: 0, build: 0, run: 0 };
  const failure = Object.assign(new Error('private upstream detail'), { code: 'MOCK_FAILURE' });
  const orchestrator = {
    isExecutionEnabled() {
      return failureStage !== 'execution-disabled';
    },
    createSession(sessionId) {
      if (failureStage === 'session-record') throw failure;
      records.set(sessionId, { sessionId });
    },
    emitStatus() {},
    emit() {},
    discardSessionRecord(sessionId) {
      discardCalls.push(sessionId);
      records.delete(sessionId);
    },
    async buildImage(_context, _imageName, sessionId) {
      calls.build += 1;
      resources.add(`image:${sessionId}`);
      if (failureStage === 'build') throw failure;
    },
    async runContainer(_imageName, sessionId) {
      calls.run += 1;
      if (failureStage === 'runtime') throw failure;
      resources.add(`container:${sessionId}`);
      return {};
    },
    async cleanup(sessionId) {
      cleanupCalls.push(sessionId);
      if (cleanupFails) throw Object.assign(new Error('cleanup detail'), { code: 'MOCK_CLEANUP' });
      for (const resource of [...resources]) {
        if (resource.endsWith(`:${sessionId}`)) resources.delete(resource);
      }
      records.delete(sessionId);
    }
  };
  const app = express();
  app.use(express.json());
  app.locals.browserAllowedOrigins = ['http://localhost:5173'];
  app.use((req, _res, next) => {
    req.sessionRegistry = sessionRegistry;
    req.reportStore = reportStore;
    req.scanRecordStore = {
      async get(id, ownerId) {
        const record = scanRecords.get(id);
        return record?.ownerId === ownerId ? { ...record } : null;
      }
    };
    req.orchestrator = orchestrator;
    req.session = {
      githubAuth: { id: githubUserId, accessToken: 'test-github-access-token' },
      luminicentCsrfToken: CSRF_TOKEN
    };
    next();
  });
  app.use('/api', createUploadRouter({
    uploadsRoot,
    sessionRegistry,
    reportStore,
    reportIntegrityKey: REPORT_INTEGRITY_KEY,
    logger: { error: (...args) => logged.push(args), warn: (...args) => logged.push(args) }
  }));
  app.use('/api/github', createGithubRouter({
    reportIntegrityKey: REPORT_INTEGRITY_KEY,
    httpClient: {
      async get(url) {
        calls.github += 1;
        if (failureStage === 'github-auth-error') {
          throw Object.assign(new Error('private upstream detail'), {
            response: { status: 401 }
          });
        }
        if (failureStage === 'github-forbidden-error') {
          throw Object.assign(new Error('private upstream detail'), {
            response: { status: 403 }
          });
        }
        if (failureStage === 'github-rate-limit') {
          throw Object.assign(new Error('private upstream detail'), {
            response: { status: 429 }
          });
        }
        if (failureStage === 'github-network-error') throw failure;
        if (failureStage === 'before-orchestration') throw failure;
        if (url.endsWith('/user')) {
          return { data: { id: githubUserId, login: 'test-user' } };
        }
        if (url.includes('/branches/')) {
          return { data: { name: 'main' } };
        }
        if (url.endsWith('/repos/safe-owner/safe-repo')) {
          return { data: { full_name: 'safe-owner/safe-repo' } };
        }
        if (url.includes('/repos')) {
          return { data: [] };
        }
        return { data: { private: false } };
      }
    },
    async downloadArchive(_url, destination) {
      calls.archive += 1;
      fs.writeFileSync(destination, 'mock archive');
    },
    async safeExtract(_archive, destination) {
      fs.writeFileSync(path.join(destination, 'Dockerfile'), 'FROM scratch\n');
    },
    uploadsRoot,
    analyzer: overrides.analyzer || (async (...args) => {
      calls.analyze += 1;
      return analyzeProduction(...args);
    }),
    normalizeRoot: (root) => root,
    locateBuildContext: (root) => root,
    prepareDockerfile: (root) => path.join(root, 'Dockerfile'),
    uploadsDirectory: () => uploadsRoot,
    scheduleCleanup: () => ({ unref() {} }),
    logger: { error: (...args) => logged.push(args) }
  }));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  testContext.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    sessionRegistry.close();
    fs.rmSync(uploadsRoot, { recursive: true, force: true });
  });

  const deploy = (extraFields = {}) => fetch(`http://127.0.0.1:${server.address().port}/api/github/deploy`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'http://localhost:5173',
      'X-Luminicent-CSRF': CSRF_TOKEN
    },
    body: JSON.stringify({
      owner: 'safe-owner',
      repo: 'safe-repo',
      branch: 'main',
      sessionId: credentials.sessionId,
      sessionToken: credentials.sessionToken,
      ...extraFields
    })
  });
  const scan = (extraFields = {}) => fetch(`http://127.0.0.1:${server.address().port}/api/github/scan`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'http://localhost:5173',
      'X-Luminicent-CSRF': CSRF_TOKEN
    },
    body: JSON.stringify({
      owner: 'safe-owner',
      repo: 'safe-repo',
      branch: 'main',
      sessionId: credentials.sessionId,
      sessionToken: credentials.sessionToken,
      ...extraFields
    })
  });
  const deploymentStatus = (sessionId, sessionToken) => fetch(
    `http://127.0.0.1:${server.address().port}/api/github/deployments/${sessionId}`,
    {
      headers: {
        Authorization: `Bearer ${API_TOKEN}`,
        'X-Luminicent-Session-Token': sessionToken
      }
    }
  );
  const reportRequest = (method, endpoint) => fetch(
    `http://127.0.0.1:${server.address().port}${endpoint}`,
    {
      method,
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': CSRF_TOKEN
      }
    }
  );
  const githubUser = () => fetch(
    `http://127.0.0.1:${server.address().port}/api/github/user`
  );
  const githubRepos = () => fetch(
    `http://127.0.0.1:${server.address().port}/api/github/repos`
  );
  return {
    credentials,
    uploadsRoot,
    setGithubUserId(value) { githubUserId = value; },
    deploy,
    scan,
    deploymentStatus,
    reportRequest,
    githubUser,
    githubRepos,
    sessionRegistry,
    reportStore,
    scanRecords,
    records,
    resources,
    cleanupCalls,
    discardCalls,
    logged,
    calls,
    failure
  };

};

test('GitHub API authentication and availability failures return distinct sanitized responses', async (t) => {
  const expired = await startGithubServer(t, 'github-auth-error');
  const expiredResponse = await expired.githubUser();
  assert.equal(expiredResponse.status, 401);
  assert.deepEqual(await expiredResponse.json(), {
    error: 'GitHub session expired or is no longer authorized. Please log in again.'
  });

  const unavailable = await startGithubServer(t, 'github-network-error');
  const profileResponse = await unavailable.githubUser();
  assert.equal(profileResponse.status, 503);
  assert.deepEqual(await profileResponse.json(), {
    error: 'Unable to load GitHub profile. Please retry.'
  });
  const reposResponse = await unavailable.githubRepos();
  assert.equal(reposResponse.status, 503);
  assert.deepEqual(await reposResponse.json(), {
    error: 'Unable to load GitHub repositories.'
  });
  assert.equal(JSON.stringify(unavailable.logged).includes('private upstream detail'), false);

  const rateLimited = await startGithubServer(t, 'github-rate-limit');
  const rateLimitResponse = await rateLimited.githubUser();
  assert.equal(rateLimitResponse.status, 429);
  assert.deepEqual(await rateLimitResponse.json(), {
    error: 'GitHub API rate limit reached. Please try again shortly.'
  });
});

test('pre-orchestration deployment failure discards the session and capability idempotently', async (t) => {
  const { registry, ownerId, sessionId, sessionToken } = createRegistrySession();
  t.after(() => registry.close());
  const records = new Map([[sessionId, { sessionId }]]);
  let cleanupCalls = 0;
  const orchestrator = {
    discardSessionRecord(id) {
      records.delete(id);
    },
    async cleanup() {
      cleanupCalls += 1;
    }
  };

  await cleanupFailedDeployment({
    orchestrator,
    sessionRegistry: registry,
    sessionId,
    sessionToken,
    ownerId,
    orchestrationStarted: false,
    logger: { error() {} }
  });
  await cleanupFailedDeployment({
    orchestrator,
    sessionRegistry: registry,
    sessionId,
    sessionToken,
    ownerId,
    orchestrationStarted: false,
    logger: { error() {} }
  });

  assert.equal(records.has(sessionId), false);
  assert.equal(registry.verify(sessionId, sessionToken, ownerId), false);
  assert.equal(cleanupCalls, 0);
});

test('post-orchestration failure uses resource cleanup and does not directly discard the session', async (t) => {
  const { registry, ownerId, sessionId, sessionToken } = createRegistrySession();
  t.after(() => registry.close());
  let cleanupCalls = 0;
  let discardCalls = 0;
  const orchestrator = {
    discardSessionRecord() {
      discardCalls += 1;
    },
    async cleanup(id) {
      cleanupCalls += 1;
      assert.equal(id, sessionId);
    }
  };

  await cleanupFailedDeployment({
    orchestrator,
    sessionRegistry: registry,
    sessionId,
    sessionToken,
    ownerId,
    orchestrationStarted: true,
    logger: { error() {} }
  });

  assert.equal(cleanupCalls, 1);
  assert.equal(discardCalls, 0);
  assert.equal(registry.verify(sessionId, sessionToken, ownerId), false);
});

test('cleanup failure is logged without replacing deployment failure', async (t) => {
  const { registry, ownerId, sessionId, sessionToken } = createRegistrySession();
  t.after(() => registry.close());
  const logged = [];
  const orchestrator = {
    discardSessionRecord() {
      throw Object.assign(new Error('record cleanup failed'), { code: 'RECORD_CLEANUP_FAILED' });
    },
    async cleanup() {
      throw Object.assign(new Error('resource cleanup failed'), { code: 'RESOURCE_CLEANUP_FAILED' });
    }
  };
  const deploymentError = new Error('original deployment failure');
  let caughtError;

  try {
    throw deploymentError;
  } catch (error) {
    await cleanupFailedDeployment({
      orchestrator,
      sessionRegistry: registry,
      sessionId,
      sessionToken,
      ownerId,
      orchestrationStarted: false,
      logger: { error: (...args) => logged.push(args) }
    });
    caughtError = error;
  }

  assert.equal(caughtError, deploymentError);
  assert.equal(registry.verify(sessionId, sessionToken, ownerId), false);
  assert.deepEqual(logged.map((entry) => entry[1].code), [
    'RECORD_CLEANUP_FAILED',
    'RESOURCE_CLEANUP_FAILED'
  ]);
});

test('GitHub deploy fails closed before repository access or inline execution', async (t) => {
  const server = await startGithubServer(t, 'execution-disabled');
  const response = await server.deploy();
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    error: 'Isolated scan worker is unavailable; project scans are disabled'
  });
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), false);
  assert.equal(server.calls.github, 0);
  assert.equal(server.calls.archive, 0);
  assert.equal(server.calls.build, 0);
  assert.equal(server.calls.run, 0);
  assert.equal(server.records.size, 0);
  assert.equal(server.cleanupCalls.length, 0);
  assert.equal(server.resources.size, 0);
  assert.equal(JSON.stringify(server.logged).includes('private upstream detail'), false);
});

test('GitHub repository scan downloads and statically analyzes a branch without executing it', async (t) => {
  const server = await startGithubServer(t, 'execution-disabled');
  const response = await server.scan();
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.success, true);
  assert.equal(result.sessionId, server.credentials.sessionId);
  assert.match(result.reportId, /^[0-9a-f-]{36}$/i);
  assert.equal(result.message, 'Static analysis completed');
  assert.equal(result.report.schemaVersion, '2.0.0');
  assert.equal(Object.hasOwn(result.report, 'integrity'), false);
  assert.equal(server.calls.github, 2);
  assert.equal(server.calls.archive, 1);
  assert.equal(server.calls.analyze, 1);
  assert.equal(server.calls.build, 0);
  assert.equal(server.calls.run, 0);
  const persisted = await server.reportStore.get(result.reportId, GITHUB_OWNER_ID);
  assert.equal(persisted.source, 'github');
  assert.deepEqual(persisted.report, result.report);
  const listed = await server.reportRequest('GET', '/api/reports');
  assert.equal(listed.status, 200);
  assert.equal((await listed.json()).reports[0].reportId, result.reportId);
  const retrieved = await server.reportRequest('GET', `/api/reports/${result.reportId}`);
  assert.equal(retrieved.status, 200);
  const retrievedBody = await retrieved.json();
  assert.deepEqual(retrievedBody.report, result.report);
  assert.equal(Object.hasOwn(retrievedBody, 'integrity'), false);
  server.setGithubUserId(67890);
  assert.equal((await server.reportRequest('GET', `/api/reports/${result.reportId}`)).status, 404);
  assert.equal((await server.reportRequest('DELETE', `/api/reports/${result.reportId}`)).status, 404);
  server.setGithubUserId(Number(GITHUB_OWNER_ID));
  assert.equal((await server.reportRequest('DELETE', `/api/reports/${result.reportId}`)).status, 200);
  assert.equal((await server.reportRequest('GET', `/api/reports/${result.reportId}`)).status, 404);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('GitHub scan persistence failures do not return a successful report', async (t) => {
  const server = await startGithubServer(t, 'execution-disabled', false, {
    reportStore: {
      async create() {
        throw Object.assign(new Error('private redis detail'), {
          code: 'PERSISTENCE_UNAVAILABLE'
        });
      }
    }
  });
  const response = await server.scan();
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    error: 'Persistent report storage is unavailable'
  });
  assert.equal(server.calls.analyze, 1);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
  assert.equal(JSON.stringify(server.logged).includes('private redis detail'), false);
});

test('rejects risk-inconsistent analyzer output at the GitHub scan boundary', async (t) => {
  let analyzerCalls = 0;
  const server = await startGithubServer(t, 'execution-disabled', false, {
    analyzer: async (...args) => {
      analyzerCalls += 1;
      const report = await analyzeProduction(...args);
      report.risk.totalImpact = report.risk.score === 0 ? 30 : 0;
      return report;
    }
  });
  const response = await server.scan();

  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: 'Static security analysis failed.' });
  assert.equal(analyzerCalls, 1);
  assert.equal(server.calls.archive, 1);
  assert.equal(server.scanRecords.size, 0);
  assert.equal(server.resources.size, 0);
  assert.equal(
    server.sessionRegistry.verify(
      server.credentials.sessionId,
      server.credentials.sessionToken,
      GITHUB_OWNER_ID
    ),
    false
  );
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('GitHub repository scan does not download an unverified branch', async (t) => {
  const server = await startGithubServer(t, 'execution-disabled');
  const response = await server.scan({ branch: 'feature/not-returned-by-GitHub' });
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), {
    error: 'The selected branch is unavailable.'
  });
  assert.equal(server.calls.github, 2);
  assert.equal(server.calls.archive, 0);
  assert.equal(server.calls.analyze, 0);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('GitHub deploy rejects client-controlled commands and worker configuration', async (t) => {
  const server = await startGithubServer(t, 'build');
  const response = await server.deploy({
    command: 'run arbitrary code',
    hostPath: 'C:\\private',
    privileged: true,
    workerConfig: { network: 'unrestricted' },
    ownerId: 'attacker',
    userId: 'attacker'
  });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Invalid deployment request.' });
  assert.equal(server.calls.github, 0);
  assert.equal(server.calls.archive, 0);
  assert.equal(server.calls.build, 0);
  assert.equal(server.calls.run, 0);
});

test('GitHub deployment status is owner-bound and hides owner metadata', async (t) => {
  const server = await startGithubServer(t, 'build');
  server.setGithubUserId(67890);
  const otherUserStatus = await server.deploymentStatus(
    server.credentials.sessionId,
    server.credentials.sessionToken
  );
  assert.equal(otherUserStatus.status, 404);
  assert.deepEqual(await otherUserStatus.json(), { error: 'Scan not found' });

  server.scanRecords.set(server.credentials.sessionId, {
    id: server.credentials.sessionId,
    version: 1,
    ownerId: GITHUB_OWNER_ID,
    source: 'github',
    status: 'queued',
    versionNumber: 1,
    createdAt: '2026-03-01T10:00:00.000Z',
    updatedAt: '2026-03-01T10:00:00.000Z'
  });
  server.setGithubUserId(Number(GITHUB_OWNER_ID));
  const ownerStatus = await server.deploymentStatus(
    server.credentials.sessionId,
    server.credentials.sessionToken
  );
  assert.equal(ownerStatus.status, 200);
  assert.deepEqual(await ownerStatus.json(), {
    scan: {
      id: server.credentials.sessionId,
      version: 1,
      source: 'github',
      status: 'queued',
      versionNumber: 1,
      createdAt: '2026-03-01T10:00:00.000Z',
      updatedAt: '2026-03-01T10:00:00.000Z'
    }
  });

  server.setGithubUserId(67890);
  const deniedStatus = await server.deploymentStatus(
    server.credentials.sessionId,
    server.credentials.sessionToken
  );
  assert.equal(deniedStatus.status, 404);
  assert.deepEqual(await deniedStatus.json(), { error: 'Scan not found' });
  const otherUserDeploy = await server.deploy();
  assert.equal(otherUserDeploy.status, 404);
  assert.deepEqual(await otherUserDeploy.json(), { error: 'Scan not found' });
  assert.equal(server.calls.github, 0);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), true);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    '67890'
  ), false);

  const unknownStatus = await server.deploymentStatus(
    '95d07d30-29bc-4f4e-a120-05f3479f851c',
    'unknown-capability'
  );
  assert.equal(unknownStatus.status, 404);
  assert.deepEqual(await unknownStatus.json(), { error: 'Scan not found' });
});

test('GitHub deployment operations reject missing or malformed authenticated identity', async (t) => {
  const server = await startGithubServer(t, 'build');
  server.setGithubUserId('untrusted-name');
  const response = await server.deploy();
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), {
    error: 'Authenticated user session required'
  });
  assert.equal(server.calls.github, 0);
  assert.equal(server.sessionRegistry.verify(
    server.credentials.sessionId,
    server.credentials.sessionToken,
    GITHUB_OWNER_ID
  ), true);
  const statusResponse = await server.deploymentStatus(
    server.credentials.sessionId,
    server.credentials.sessionToken
  );
  assert.equal(statusResponse.status, 401);
  assert.deepEqual(await statusResponse.json(), {
    error: 'Authenticated user session required'
  });
});

test('OAuth keeps the session through a loopback proxy and uses only configured URLs', async (t) => {
  const providerCalls = [];
  const app = await startOAuthTestApp(t, {
    async post(url, body) {
      providerCalls.push({ url, body });
      return { data: { access_token: 'mock-access-token', scope: 'repo read:user' } };
    },
    async get(url, options) {
      providerCalls.push({ url, authorization: options.headers.Authorization });
      return {
        data: {
          id: 17,
          login: 'test-user',
          name: 'Test User',
          avatar_url: 'https://avatars.example.test/test.png',
          html_url: 'https://github.com/test-user',
          type: 'User'
        }
      };
    }
  });

  const directLogin = await fetch(`${app.backendUrl}/api/github/login`, {
    headers: {
      'x-forwarded-host': 'attacker.example',
      'x-forwarded-proto': 'http'
    },
    redirect: 'manual'
  });
  const directAuthorizationUrl = new URL(directLogin.headers.get('location'));
  assert.equal(directAuthorizationUrl.hostname, 'github.com');
  assert.equal(directAuthorizationUrl.searchParams.get('client_id'), 'test-client-id');
  assert.equal(
    directAuthorizationUrl.searchParams.get('redirect_uri'),
    'https://api.example.test/api/github/callback'
  );
  assert.equal(directAuthorizationUrl.searchParams.has('attacker.example'), false);

  const login = await fetch(`${app.proxyUrl}/api/github/login`, {
    headers: {
      'x-forwarded-host': 'evil.example',
      'x-forwarded-proto': 'http'
    },
    redirect: 'manual'
  });
  assert.equal(login.status, 302);
  const authorizationUrl = new URL(login.headers.get('location'));
  const state = authorizationUrl.searchParams.get('state');
  assert.ok(state);
  assert.equal(authorizationUrl.searchParams.get('client_id'), 'test-client-id');
  assert.equal(
    authorizationUrl.searchParams.get('redirect_uri'),
    'https://api.example.test/api/github/callback'
  );
  const initialCookie = login.headers.get('set-cookie');
  assert.match(initialCookie, /;\s*Secure/i);
  assert.match(initialCookie, /;\s*HttpOnly/i);
  assert.match(initialCookie, /;\s*SameSite=None/i);

  const callback = await fetch(
    `${app.proxyUrl}/api/github/callback?code=mock-authorization-code&state=${encodeURIComponent(state)}`,
    {
      headers: { cookie: initialCookie.split(';')[0] },
      redirect: 'manual'
    }
  );
  assert.equal(callback.status, 302);
  const frontendRedirect = new URL(callback.headers.get('location'));
  assert.equal(frontendRedirect.origin, 'https://app.example.test');
  assert.equal(frontendRedirect.searchParams.get('github_status'), 'success');
  assert.equal(frontendRedirect.searchParams.has('next'), false);
  const rotatedCookie = callback.headers.get('set-cookie');
  assert.ok(rotatedCookie);
  assert.match(rotatedCookie, /;\s*Secure/i);

  const user = await fetch(`${app.proxyUrl}/api/github/user`, {
    headers: { cookie: rotatedCookie.split(';')[0] }
  });
  assert.equal(user.status, 200);
  assert.equal((await user.json()).login, 'test-user');
  assert.deepEqual(providerCalls[0], {
    url: 'https://github.com/login/oauth/access_token',
    body: {
      client_id: 'test-client-id',
      client_secret: 'test-provider-secret',
      code: 'mock-authorization-code',
      redirect_uri: 'https://api.example.test/api/github/callback'
    }
  });
  assert.ok(providerCalls.some((call) =>
    call.url === 'https://api.github.com/user' &&
    call.authorization === 'Bearer mock-access-token'
  ));
});

test('OAuth token-exchange failure logs only a sanitized stage, status, and category', async (t) => {
  const logged = [];
  const app = await startOAuthTestApp(t, {
    async post() {
      throw Object.assign(new Error('upstream authorization-code-secret'), {
        code: 'MOCK_PROVIDER_FAILURE',
        response: {
          status: 401,
          data: {
            error: 'incorrect_client_credentials',
            error_description: 'provider-secret-description'
          }
        }
      });
    },
    async get() {
      throw new Error('must not fetch a user after a failed token exchange');
    }
  }, logged);

  const login = await fetch(`${app.proxyUrl}/api/github/login`, { redirect: 'manual' });
  const state = new URL(login.headers.get('location')).searchParams.get('state');
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const callback = await fetch(
    `${app.proxyUrl}/api/github/callback?code=authorization-code-secret&state=${state}`,
    { headers: { cookie }, redirect: 'manual' }
  );
  const location = new URL(callback.headers.get('location'));
  assert.equal(location.origin, 'https://app.example.test');
  assert.equal(
    location.searchParams.get('github_error'),
    'Unable to complete GitHub login. Please try again.'
  );
  assert.equal(location.href.includes('authorization-code-secret'), false);
  assert.equal(location.href.includes('provider-secret-description'), false);
  assert.deepEqual(logged, [[
    'GitHub OAuth callback failed',
    {
      stage: 'token_exchange',
      status: 401,
      category: 'invalid_client_credentials'
    }
  ]]);
  assert.equal(JSON.stringify(logged).includes('authorization-code-secret'), false);
  assert.equal(JSON.stringify(logged).includes('provider-secret-description'), false);
  assert.equal(JSON.stringify(logged).includes('upstream authorization-code-secret'), false);

  const replay = await fetch(
    `${app.proxyUrl}/api/github/callback?code=another-code&state=${state}`,
    { headers: { cookie }, redirect: 'manual' }
  );
  assert.equal(
    new URL(replay.headers.get('location')).searchParams.get('github_error'),
    'GitHub login failed. Please try again.'
  );
});

test('OAuth token exchange classifies provider errors without logging the response body', async (t) => {
  const logged = [];
  const app = await startOAuthTestApp(t, {
    async post() {
      return {
        status: 200,
        data: {
          error: 'bad_verification_code',
          error_description: 'authorization-code-secret'
        }
      };
    },
    async get() {
      throw new Error('must not fetch a user after a failed token exchange');
    }
  }, logged);

  const login = await fetch(`${app.proxyUrl}/api/github/login`, { redirect: 'manual' });
  const state = new URL(login.headers.get('location')).searchParams.get('state');
  const cookie = login.headers.get('set-cookie').split(';')[0];
  await fetch(
    `${app.proxyUrl}/api/github/callback?code=authorization-code-secret&state=${state}`,
    { headers: { cookie }, redirect: 'manual' }
  );
  assert.deepEqual(logged, [[
    'GitHub OAuth callback failed',
    {
      stage: 'token_exchange',
      status: 200,
      category: 'invalid_authorization_code'
    }
  ]]);
  assert.equal(JSON.stringify(logged).includes('authorization-code-secret'), false);
});

test('OAuth initiation fails safely when credentials or callback configuration are invalid', async (t) => {
  const missingClientId = await startOAuthTestApp(t, {
    async post() { throw new Error('must not exchange a code'); },
    async get() { throw new Error('must not request a user'); }
  }, [], { GITHUB_CLIENT_ID: undefined });
  const missingCredentialsResponse = await fetch(
    `${missingClientId.proxyUrl}/api/github/login`,
    { redirect: 'manual' }
  );
  assert.equal(missingCredentialsResponse.status, 302);
  const missingCredentialsRedirect = new URL(missingCredentialsResponse.headers.get('location'));
  assert.equal(missingCredentialsRedirect.searchParams.get('github_error'),
    'GitHub OAuth credentials are not configured on this server.');
  assert.equal(missingCredentialsRedirect.searchParams.has('client_id'), false);

  await assert.rejects(
    startOAuthTestApp(t, {
      async post() { throw new Error('must not exchange a code'); },
      async get() { throw new Error('must not request a user'); }
    }, [], { GITHUB_CALLBACK_URL: 'http://oauth.example.test/api/github/callback' }),
    /GITHUB_CALLBACK_URL must use HTTPS/
  );
});

test('OAuth callback rejects a mismatched state without exchanging the authorization code', async (t) => {
  const providerCalls = [];
  const logged = [];
  const app = await startOAuthTestApp(t, {
    async post(...args) {
      providerCalls.push(args);
      throw new Error('must not exchange a code for invalid state');
    },
    async get(...args) {
      providerCalls.push(args);
      throw new Error('must not request a user for invalid state');
    }
  }, logged);
  const login = await fetch(`${app.proxyUrl}/api/github/login`, { redirect: 'manual' });
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const callback = await fetch(
    `${app.proxyUrl}/api/github/callback?code=mock-code&state=wrong-state`,
    { headers: { cookie }, redirect: 'manual' }
  );
  const redirect = new URL(callback.headers.get('location'));
  assert.equal(redirect.searchParams.get('github_error'), 'GitHub login failed. Please try again.');
  assert.equal(providerCalls.length, 0);
  assert.deepEqual(logged, [[
    'GitHub OAuth callback state validation failed',
    { category: 'state_mismatch' }
  ]]);
});
