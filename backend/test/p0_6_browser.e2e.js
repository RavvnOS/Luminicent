import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { test } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from 'redis';
import { chromium } from 'playwright';
import AdmZip from 'adm-zip';
import multer from 'multer';
import { analyzeProduction } from '../utils/productionAnalyzer.js';
import { isValidStaticReport, UPLOAD_LIMITS } from '../routes/upload.js';
import { compareParityReports } from '../utils/parityComparator.js';
import { createApplication } from '../server.js';
import { startIsolatedRedis, reserveTcpPort } from '../test-utils/isolatedRedis.js';

const OWNER_A = '7001';
const OWNER_B = '7002';
const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const FRONTEND_ROOT = path.join(ROOT, 'frontend');
const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

test('archive SHA-256 evidence detects a one-byte mutation', () => {
  const original = Buffer.from('archive fixture');
  const mutated = Buffer.from(original);
  mutated[0] ^= 1;
  assert.notEqual(sha256(original), sha256(mutated));
});

const makeZip = (entries, wrapper = null) => {
  const zip = new AdmZip();
  for (const [name, data] of Object.entries(entries)) {
    const entry = zip.addFile(
      wrapper ? `${wrapper}/${name}` : name,
      Buffer.isBuffer(data) ? data : Buffer.from(data)
    );
    entry.header.time = new Date('2024-01-01T00:00:00.000Z');
  }
  return zip.toBuffer();
};

const PARITY_FIXTURE_FILES = {
  'README.md': '# Mixed project\n',
  'src/app.js': 'const API_KEY = "mixed-api-key-value-938271";\n',
  'src/route.js': [
    "import { query } from './helper.js';",
    "throw new Error('scanned source must not execute');",
    'export function handle(req) { query(req.query.id); }',
    "const express = require('express');",
    'const app = express();',
    "app.post('/route', handle);"
  ].join('\n'),
  'src/helper.js': [
    "import { execute } from './database.js';",
    'export function query(value) { execute(value); }'
  ].join('\n'),
  'src/database.js': [
    'export function execute(value) {',
    "  const sql = 'SELECT * FROM records WHERE id=' + value;",
    '  db.query(sql);',
    '}'
  ].join('\n'),
  'src/helper.py': 'def safe(value):\n    return value\n',
  'package.json': JSON.stringify({
    name: 'route-parity-fixture',
    version: '1.0.0',
    dependencies: { lodash: '4.17.20' }
  }),
  'package-lock.json': JSON.stringify({
    name: 'route-parity-fixture',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'route-parity-fixture',
        version: '1.0.0',
        dependencies: { lodash: '4.17.20' }
      },
      'node_modules/lodash': {
        version: '4.17.20',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz'
      }
    }
  }),
  'asset.bin': Buffer.from([0, 1, 2, 255]),
  'notes.unknown': 'unsupported format'
};
const PARITY_FIXTURE_ARCHIVE = makeZip(
  PARITY_FIXTURE_FILES,
  'fixture-owner-fixture-a-0123456'
);

const makeTraversalZip = () => {
  const zip = new AdmZip();
  zip.addFile('safe.txt', Buffer.from('must not be extracted'));
  const archive = zip.toBuffer();
  const safeName = Buffer.from('safe.txt');
  const traversalName = Buffer.from('../bad!!');
  let offset = 0;
  let replacements = 0;
  while ((offset = archive.indexOf(safeName, offset)) !== -1) {
    traversalName.copy(archive, offset);
    offset += safeName.length;
    replacements += 1;
  }
  assert.equal(replacements, 2, 'ZIP entry names appear in local and central directory records');
  return archive;
};

const mockOsvFetch = async (url) => {
  if (url.endsWith('/v1/querybatch')) {
    return new Response(JSON.stringify({
      results: [{ vulns: [{ id: 'GHSA-2aaa-2aaa-2aaa', modified: '2024-01-01T00:00:00Z' }] }]
    }), { headers: { 'content-type': 'application/json' } });
  }
  if (url.includes('/v1/vulns/GHSA-2aaa-2aaa-2aaa')) {
    return new Response(JSON.stringify({
      id: 'GHSA-2aaa-2aaa-2aaa',
      modified: '2024-01-01T00:00:00Z',
      summary: 'Deterministic route-parity dependency fixture advisory',
      affected: [{
        package: { ecosystem: 'npm', name: 'lodash' },
        database_specific: { severity: 'HIGH' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }]
      }],
      aliases: ['CVE-2026-12345']
    }), { headers: { 'content-type': 'application/json' } });
  }
  throw new Error(`Unexpected mocked OSV URL: ${url}`);
};

const waitForHttp = async (url, child, timeoutMs = 20_000) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error('The Go frontend exited before becoming ready');
    }
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(1000) });
      if (response.ok) return;
    } catch {}
    await delay(100);
  }
  throw new Error('Timed out waiting for the Go frontend');
};

const stopChild = async (child) => {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill();
  await Promise.race([exited, delay(5000)]);
  if (child.exitCode === null && child.signalCode === null) {
    const forcedExit = once(child, 'exit');
    child.kill('SIGKILL');
    await forcedExit;
  }
};

const captureEnvironment = (values) => {
  const previous = new Map(Object.keys(values).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(values)) process.env[key] = value;
  return () => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
};

const makeGitHubClient = () => {
  const userForToken = (token) => token.endsWith(OWNER_A)
    ? { id: Number(OWNER_A), login: 'e2e-user-a' }
    : { id: Number(OWNER_B), login: 'e2e-user-b' };
  const repositoriesFor = (login) => {
    const names = login === 'e2e-user-a'
      ? ['fixture-a', 'archive-failure', 'invalid-archive', 'missing-repo', 'api-offline']
      : ['fixture-b'];
    return names.map((name, index) => ({
      id: `${login}-${index}`,
      name,
      full_name: `${login}/${name}`,
      private: false,
      default_branch: 'main',
      description: 'Controlled P0.6 fixture',
      owner: { login }
    }));
  };

  return {
    async post(url, body) {
      assert.equal(url, 'https://github.com/login/oauth/access_token');
      assert.equal(body.client_id, 'p0-e2e-client');
      assert.equal(body.client_secret, 'p0-e2e-client-secret');
      return {
        data: {
          access_token: `controlled-test-token-${body.code === 'user-a-code' ? OWNER_A : OWNER_B}`,
          scope: 'repo read:user'
        }
      };
    },
    async get(url, options = {}) {
      const login = userForToken(options.headers?.Authorization?.replace(/^Bearer /, '')).login;
      if (url.endsWith('/user')) {
        const user = userForToken(options.headers?.Authorization?.replace(/^Bearer /, ''));
        return {
          data: {
            ...user,
            name: `P0 ${user.login}`,
            avatar_url: '',
            html_url: `https://github.com/${user.login}`,
            type: 'User'
          }
        };
      }
      if (url.includes('/user/repos?')) {
        return { data: repositoriesFor(login) };
      }
      if (url.includes('/repos/')) {
        const match = url.match(/\/repos\/([^/]+)\/([^/?]+)/);
        const [, owner, repo] = match || [];
        if (repo === 'api-offline') {
          throw Object.assign(new Error('Mock GitHub API unavailable'), {
            response: { status: 503 }
          });
        }
        if (url.includes('/branches/')) {
          if (repo === 'missing-repo') {
            throw Object.assign(new Error('Mock repository unavailable'), {
              response: { status: 404 }
            });
          }
          const branch = decodeURIComponent(url.split('/branches/')[1]);
          return { data: { name: branch } };
        }
        if (url.endsWith('/branches')) {
          return { data: [{ name: 'main', protected: false }] };
        }
        return {
          data: {
            id: `${owner}-${repo}`,
            full_name: `${owner}/${repo}`,
            name: repo,
            private: false,
            default_branch: 'main',
            owner: { login: owner }
          }
        };
      }
      throw new Error('Unexpected mocked GitHub request');
    }
  };
};

const runCommand = (command, args, options, timeoutMs = 90_000) =>
  new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      ...options,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    let output = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      reject(new Error('Go frontend build timed out'));
    }, timeoutMs);
    child.stdout.on('data', (chunk) => { output += chunk.toString(); });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
    child.once('error', (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
    child.once('exit', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) reject(new Error(`Go frontend build failed: ${output.trim()}`));
      else resolve();
    });
  });

test('isolated Redis startup refuses an unavailable configured executable', async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-redis-isolation-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  await assert.rejects(
    startIsolatedRedis({
      directory,
      executable: path.join(directory, 'missing-redis-server.exe'),
      startupTimeoutMs: 1000
    }),
    /Unable to start the configured isolated Redis process/
  );
});

test('isolated Redis startup refuses a listener that is not the spawned process', async () => {
  const child = new EventEmitter();
  child.pid = 9999;
  child.exitCode = null;
  child.signalCode = null;
  child.kill = () => {
    child.signalCode = 'SIGTERM';
    queueMicrotask(() => child.emit('exit', null, 'SIGTERM'));
    return true;
  };
  const client = {
    isOpen: true,
    on() {},
    async connect() {},
    async ping() {},
    async info() { return 'process_id:1234\n'; },
    async quit() { this.isOpen = false; }
  };
  await assert.rejects(
    startIsolatedRedis({
      directory: os.tmpdir(),
      port: 6398,
      startupTimeoutMs: 1000,
      spawnProcess: () => child,
      clientFactory: () => client
    }),
    /Redis isolation could not be verified against the owned process/
  );
  assert.equal(child.signalCode, 'SIGTERM');
});

test('P0.6 production-wiring authenticated browser journeys and two-user authorization', {
  timeout: 300_000
}, async (t) => {
  const cleanup = [];
  t.after(async () => {
    const failures = [];
    for (const action of cleanup.reverse()) {
      try {
        await action();
      } catch {
        failures.push('resource cleanup failed');
      }
    }
    if (failures.length) throw new Error(failures[0]);
  });

  const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-p06-'));
  cleanup.push(() => fs.rmSync(temporaryRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

  const redis = await startIsolatedRedis({
    directory: path.join(temporaryRoot, 'redis')
  }).catch(async (error) => {
    if (error.code !== 'ENOENT') throw error;
    throw new Error('P0.6 requires the configured Redis executable; no external Redis fallback is allowed');
  });
  cleanup.push(() => redis.close());

  const frontendPort = await reserveTcpPort();
  const frontendOrigin = `http://127.0.0.1:${frontendPort}`;
  const apiToken = Buffer.from('luminicent-p0-6-api-token-fixture-32-bytes').toString('base64url');
  const sessionSecret = Buffer.from('luminicent-p0-6-session-secret-fixture-32-bytes').toString('base64url');
  const environment = captureEnvironment({
    NODE_ENV: 'development',
    HOST: '127.0.0.1',
    PORT: '0',
    LUMINICENT_API_TOKEN: apiToken,
    SESSION_SECRET: sessionSecret,
    SESSION_COOKIE_NAME: 'luminicent_p06_session',
    SESSION_SECURE: 'false',
    SESSION_SAME_SITE: 'lax',
    SESSION_TTL_SECONDS: '3600',
    GITHUB_CLIENT_ID: 'p0-e2e-client',
    GITHUB_CLIENT_SECRET: 'p0-e2e-client-secret',
    FRONTEND_URL: frontendOrigin,
    CORS_ORIGIN: frontendOrigin,
    GITHUB_CALLBACK_URL: `${frontendOrigin}/api/github/callback`,
    GITHUB_REDIRECT_URI: `${frontendOrigin}/api/github/callback`,
    REDIS_URL: redis.url,
    LUMINICENT_EXECUTION_MODE: 'disabled',
    LUMINICENT_BUILD_NETWORK: 'none',
    LUMINICENT_LOCAL_ONLY: 'false',
    LUMINICENT_COMPOSE_LOCAL_ONLY: 'false',
    LUMINICENT_TRUSTED_TLS_PROXY: 'false'
  });
  cleanup.push(environment);

  const uploadsRoot = path.join(temporaryRoot, 'uploads');
  fs.mkdirSync(uploadsRoot, { recursive: true });
  const parityArchiveEvidence = { zip: null, zipBoundary: null, github: null };
  const analyzer = (projectRoot, source, orchestration, dependencies) =>
    analyzeProduction(projectRoot, source, orchestration, {
      ...dependencies,
      fetch: mockOsvFetch
    });
  const application = createApplication({
    redisClient: redis.client,
    uploadRouterOptions: {
      uploadsRoot,
      analyzer,
      uploadParser: (request, response, callback) => {
        const parser = multer({
          dest: uploadsRoot,
          limits: { fileSize: UPLOAD_LIMITS.compressedBytes, fields: 0 }
        }).single('file');
        parser(request, response, (error) => {
          if (!error && request.file?.path && request.file.originalname === 'mixed.zip') {
            const receivedBytes = fs.readFileSync(request.file.path);
            parityArchiveEvidence.zipBoundary = {
              sha256: sha256(receivedBytes),
              byteLength: receivedBytes.byteLength
            };
          }
          callback(error);
        });
      }
    },
    githubRouterOptions: {
      uploadsRoot,
      analyzer,
      httpClient: makeGitHubClient(),
      downloadArchive: async (url, destination) => {
        if (url.includes('/archive-failure/')) {
          throw Object.assign(new Error('Mock archive service unavailable'), {
            response: { status: 503 }
          });
        }
        if (url.includes('/invalid-archive/')) {
          fs.writeFileSync(destination, Buffer.from('not a ZIP archive'));
          return destination;
        }
        if (url.includes('/fixture-a/')) {
          const archiveBytes = Buffer.from(PARITY_FIXTURE_ARCHIVE);
          parityArchiveEvidence.github = {
            sha256: sha256(archiveBytes),
            byteLength: archiveBytes.byteLength
          };
          assert.ok(parityArchiveEvidence.zip, 'ZIP archive must be submitted before GitHub parity scan');
          assert.equal(parityArchiveEvidence.github.sha256, parityArchiveEvidence.zip.sha256);
          assert.equal(parityArchiveEvidence.github.byteLength, parityArchiveEvidence.zip.byteLength);
          fs.writeFileSync(destination, archiveBytes);
          return destination;
        }
        fs.writeFileSync(destination, makeZip({
          'README.md': '# GitHub fixture\n',
          'src/app.js': 'const API_KEY = "github-fixture-secret-value-827364";\n'
        }));
        return destination;
      }
    },
    logger: { warn() {}, error() {} }
  });
  cleanup.push(() => application.close());
  application.server.listen(0, '127.0.0.1');
  await once(application.server, 'listening');
  const backendOrigin = `http://127.0.0.1:${application.server.address().port}`;

  const frontendBinary = path.join(temporaryRoot, process.platform === 'win32'
    ? 'luminicent-frontend.exe'
    : 'luminicent-frontend');
  await runCommand('go', ['build', '-o', frontendBinary, '.'], { cwd: FRONTEND_ROOT });
  const frontend = spawn(frontendBinary, [], {
    env: {
      ...process.env,
      BACKEND_URL: backendOrigin,
      HOST: '127.0.0.1',
      PORT: String(frontendPort)
    },
    stdio: ['ignore', 'ignore', 'ignore'],
    windowsHide: true
  });
  cleanup.push(() => stopChild(frontend));
  await waitForHttp(`${frontendOrigin}/`, frontend);

  const browser = await chromium.launch({ headless: true });
  cleanup.push(() => browser.close());

  const createBrowserUser = async (code) => {
    const context = await browser.newContext({ baseURL: frontendOrigin });
    cleanup.push(() => context.close());
    const interceptedGithubRequests = [];
    await context.route('**/*', async (route) => {
      const requestUrl = new URL(route.request().url());
      if (requestUrl.origin === frontendOrigin && requestUrl.pathname === '/api/github/login') {
        const loginResponse = await route.fetch({ maxRedirects: 0 });
        assert.equal(loginResponse.status(), 302, 'production OAuth login route must redirect to GitHub');
        const authorization = new URL(loginResponse.headers().location);
        assert.equal(authorization.origin, 'https://github.com');
        assert.equal(authorization.pathname, '/login/oauth/authorize');
        assert.equal(authorization.searchParams.get('client_id'), 'p0-e2e-client');
        const callback = new URL('/api/github/callback', frontendOrigin);
        callback.searchParams.set('code', code);
        callback.searchParams.set('state', authorization.searchParams.get('state'));
        await route.fulfill({
          response: loginResponse,
          headers: {
            ...loginResponse.headers(),
            location: callback.toString()
          }
        });
        return;
      }
      if (requestUrl.hostname === 'github.com') {
        interceptedGithubRequests.push(requestUrl.toString());
        await route.abort();
        return;
      }
      if (requestUrl.origin !== frontendOrigin) {
        await route.abort();
        return;
      }
      await route.continue();
    });
    const page = await context.newPage();
    await page.goto('/');
    await page.locator('#github-tab').click();
    await page.locator('#github-login').click();
    const expectedLogin = code === 'user-a-code' ? 'e2e-user-a' : 'e2e-user-b';
    try {
      await page.getByText(`Signed in as @${expectedLogin}`).waitFor({ timeout: 15_000 });
    } catch {
      const state = await page.evaluate(() => ({
        url: location.href,
        status: document.querySelector('#authentication-status')?.textContent,
        error: document.querySelector('#github-error-message')?.textContent
      }));
      throw new Error(
        `OAuth test flow did not authenticate (${JSON.stringify({ ...state, interceptedGithubRequests })})`
      );
    }
    await page.locator('#repo-list .repo-item').first().waitFor();
    return { context, page, expectedLogin };
  };

  const guest = await browser.newContext({ baseURL: frontendOrigin });
  cleanup.push(() => guest.close());
  const guestResponse = await guest.request.get('/api/reports?limit=20&offset=0');
  assert.equal(guestResponse.status(), 401, 'unauthenticated report access must be denied');
  await guest.close();

  const userA = await createBrowserUser('user-a-code');
  const cookie = (await userA.context.cookies(frontendOrigin))
    .find((item) => item.name === 'luminicent_p06_session');
  assert.ok(cookie?.httpOnly);
  assert.equal(cookie.secure, false);
  assert.equal(cookie.sameSite, 'Lax');
  const browserStorage = await userA.page.evaluate(() => ({
    local: localStorage.length,
    session: sessionStorage.length,
    cookie: document.cookie
  }));
  assert.equal(browserStorage.local, 0);
  assert.equal(browserStorage.session, 0);
  assert.doesNotMatch(browserStorage.cookie, /session|token|csrf/i);

  await userA.page.reload();
  await userA.page.locator('#github-tab').click();
  await userA.page.getByText('Signed in as @e2e-user-a').waitFor();
  assert.equal(
    (await userA.page.evaluate(() => fetch('/api/github/user').then((response) => response.status))),
    200,
    'the Redis-backed browser session must survive refresh'
  );

  const zipFixtures = [
    {
      name: 'clean.zip',
      entries: {
        'README.md': '# Clean project\n',
        'src/app.js': 'export const add = (left, right) => left + right;\n'
      }
    },
    {
      name: 'vulnerable.zip',
      entries: {
        'README.md': '# Credential fixture\n',
        'src/config.js': 'const API_KEY = "production-api-key-value-827364";\n'
      }
    },
    {
      name: 'mixed.zip',
      entries: PARITY_FIXTURE_FILES,
      buffer: PARITY_FIXTURE_ARCHIVE
    },
    {
      name: 'unsupported.zip',
      entries: {
        'asset.bin': Buffer.from([0, 1, 2, 255]),
        'notes.unknown': 'unsupported format'
      }
    }
  ];
  const zipReports = [];
  for (const fixture of zipFixtures) {
    const archiveBuffer = fixture.buffer || makeZip(fixture.entries);
    if (fixture.name === 'mixed.zip') {
      parityArchiveEvidence.zip = {
        sha256: sha256(archiveBuffer),
        byteLength: archiveBuffer.byteLength
      };
    }
    await userA.page.locator('#upload-tab').click();
    await userA.page.locator('#zip-file').setInputFiles({
      name: fixture.name,
      mimeType: 'application/zip',
      buffer: archiveBuffer
    });
    const responsePromise = userA.page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/api/upload'
    );
    await userA.page.locator('#scan-upload').click();
    const response = await responsePromise;
    assert.equal(response.status(), 200, `${fixture.name} upload should return a validated report`);
    const body = await response.json();
    assert.equal(body.success, true);
    assert.ok(Array.isArray(body.report.issues));
    assert.ok(Array.isArray(body.report.scan.checks));
    await userA.page.locator('#report-section').waitFor({ state: 'visible' });
    const rendered = await userA.page.locator('#report-section').innerText();
    assert.match(rendered, /Analysis Coverage/i);
    assert.match(rendered, /Report ID:/);
    assert.doesNotMatch(rendered, /production-api-key-value-827364|mixed-api-key-value-938271/);
    if (fixture.name === 'vulnerable.zip' || fixture.name === 'mixed.zip') {
      assert.ok(body.report.issues.length > 0, `${fixture.name} should exercise a finding`);
    }
    if (fixture.name === 'mixed.zip' || fixture.name === 'unsupported.zip') {
      assert.equal(body.report.scan.status, 'partial');
    }
    zipReports.push({ reportId: body.reportId, body: body.report });
  }
  const reportActionFor = (page, reportId, action) => page.locator(
    `.saved-report-item button[data-report-id="${reportId}"][data-report-action="${action}"]`
  );
  const reportAction = (reportId, action) => reportActionFor(userA.page, reportId, action);
  const refreshSavedReports = async (page) => {
    const responsePromise = page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/api/reports' &&
      new URL(response.url()).searchParams.get('limit') === '20'
    );
    await page.locator('#saved-report-refresh').click();
    const response = await responsePromise;
    assert.equal(response.status(), 200);
    return response.json();
  };
  const readSavedReport = (page, reportId) => page.evaluate(async (id) => {
    const response = await fetch(`/api/reports/${encodeURIComponent(id)}`);
    return { status: response.status, body: await response.json() };
  }, reportId);
  const readSavedReports = (page) => page.evaluate(async () => {
    const response = await fetch('/api/reports?limit=50&offset=0');
    return { status: response.status, body: await response.json() };
  });
  const reportSectionState = async (page) => page.locator('#report-section').evaluate((section) => ({
    hidden: section.hidden,
    text: section.textContent.trim()
  }));
  const assertReportCleared = async (page, previousSignals) => {
    const report = await reportSectionState(page);
    assert.equal(report.hidden, true);
    assert.equal(report.text, '');
    for (const signal of previousSignals) {
      assert.equal(report.text.includes(signal), false, `stale report content remained: ${signal}`);
    }
  };

  await userA.page.locator('#saved-report-refresh').click();
  await userA.page.waitForFunction((count) =>
    document.querySelectorAll('.saved-report-item').length >= count, zipReports.length);
  const persistedZip = await userA.page.evaluate(async (reportId) => {
    const response = await fetch(`/api/reports/${encodeURIComponent(reportId)}`);
    return { status: response.status, body: await response.json() };
  }, zipReports[1].reportId);
  assert.equal(persistedZip.status, 200);
  assert.deepEqual(persistedZip.body.report.issues, zipReports[1].body.issues);

  await userA.page.reload();
  await userA.page.locator('#saved-report-refresh').click();
  await userA.page.waitForFunction((count) =>
    document.querySelectorAll('.saved-report-item').length >= count, zipReports.length);
  await reportAction(zipReports[1].reportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${zipReports[1].reportId}.`).waitFor();
  const successfulReportText = await userA.page.locator('#report-section').innerText();
  assert.match(successfulReportText, /<redacted>/);
  const previousFinding = zipReports[1].body.issues[0];
  const previousReportSignals = [
    previousFinding.title,
    `Security Score: ${zipReports[1].body.score}/100`,
    `${previousFinding.severity}: ${zipReports[1].body.issues.filter(
      (issue) => issue.severity.toLowerCase() === previousFinding.severity.toLowerCase()
    ).length}`,
    '<redacted>'
  ];
  for (const signal of previousReportSignals) {
    assert.ok(successfulReportText.includes(signal), `expected loaded report signal: ${signal}`);
  }

  const malformedReportUrl =
    `${frontendOrigin}/api/reports/${encodeURIComponent(zipReports[1].reportId)}`;
  let releaseMalformedResponse;
  let signalMalformedResponse;
  const malformedResponseReady = new Promise((resolve) => {
    signalMalformedResponse = resolve;
  });
  const malformedResponseGate = new Promise((resolve) => {
    releaseMalformedResponse = resolve;
  });
  await userA.context.route(malformedReportUrl, async (route) => {
    const actualResponse = await route.fetch();
    assert.equal(actualResponse.status(), 200);
    const actualPayload = await actualResponse.json();
    assert.equal(actualPayload.reportId, zipReports[1].reportId);
    signalMalformedResponse();
    await malformedResponseGate;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { 'cache-control': 'no-store' },
      body: JSON.stringify({
        ...actualPayload,
        report: {
          score: 1,
          status: 'READY',
          issues: [{
            severity: 'Critical',
            title: 'P0_6_1_INVALID_REPORT_MUST_NOT_RENDER',
            description: 'This malformed fixture must never appear as a report.'
          }],
          scan: {}
        }
      })
    });
  });
  await reportAction(zipReports[1].reportId, 'view').click();
  await malformedResponseReady;
  await userA.page.getByText('Loading report…').waitFor();
  await assertReportCleared(userA.page, previousReportSignals);
  releaseMalformedResponse();
  await userA.page.getByText('Invalid static scan report').waitFor();
  await assertReportCleared(userA.page, [
    ...previousReportSignals,
    'P0_6_1_INVALID_REPORT_MUST_NOT_RENDER'
  ]);
  await userA.context.unroute(malformedReportUrl);

  await reportAction(zipReports[1].reportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${zipReports[1].reportId}.`).waitFor();
  assert.match(await userA.page.locator('#report-section').innerText(), /<redacted>/);

  await userA.context.route(malformedReportUrl, async (route) => {
    const actualResponse = await route.fetch();
    assert.equal(actualResponse.status(), 200);
    await route.fulfill({
      status: 503,
      contentType: 'application/json',
      headers: { 'cache-control': 'no-store' },
      body: JSON.stringify({ error: 'Persistent report storage is unavailable' })
    });
  });
  await reportAction(zipReports[1].reportId, 'view').click();
  await userA.page.getByText('The service is temporarily unavailable. No scan result was produced.').waitFor();
  await assertReportCleared(userA.page, previousReportSignals);
  await userA.context.unroute(malformedReportUrl);

  await reportAction(zipReports[1].reportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${zipReports[1].reportId}.`).waitFor();
  const reportsBeforeInvalidZip = await userA.page.evaluate(async () => {
    const response = await fetch('/api/reports?limit=50&offset=0');
    return { status: response.status, body: await response.json() };
  });
  assert.equal(reportsBeforeInvalidZip.status, 200);
  const reportIdsBeforeInvalidZip = reportsBeforeInvalidZip.body.reports
    .map((report) => report.reportId).sort();
  const uploadsBeforeInvalidZip = fs.readdirSync(uploadsRoot).sort();
  assert.deepEqual(uploadsBeforeInvalidZip, [], 'prior successful scans must clean their temporary files');

  const invalidZipFixtures = [
    {
      name: 'corrupted.zip',
      buffer: Buffer.from('not a ZIP archive')
    },
    {
      name: 'traversal.zip',
      buffer: makeTraversalZip()
    }
  ];
  for (const fixture of invalidZipFixtures) {
    await userA.page.locator('#upload-tab').click();
    await userA.page.locator('#zip-file').setInputFiles({
      name: fixture.name,
      mimeType: 'application/zip',
      buffer: fixture.buffer
    });
    const failedUploadPromise = userA.page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/api/upload'
    );
    await userA.page.locator('#scan-upload').click();
    const failedUpload = await failedUploadPromise;
    const failedUploadBody = await failedUpload.json();
    assert.equal(failedUpload.status(), 400, `${fixture.name}: ${JSON.stringify(failedUploadBody)}`);
    assert.match(failedUploadBody.error, /Invalid or unsupported ZIP archive/);
    await userA.page.locator('#report-section').waitFor({ state: 'hidden' });
    await userA.page.getByText(
      'The request or selected file is invalid. Check the input and try again.'
    ).waitFor();
    assert.equal(
      await userA.page.locator('#global-error').innerText(),
      'The request or selected file is invalid. Check the input and try again.'
    );
    await assertReportCleared(userA.page, previousReportSignals);
    const reportsAfterInvalidZip = await userA.page.evaluate(async () => {
      const response = await fetch('/api/reports?limit=50&offset=0');
      return { status: response.status, body: await response.json() };
    });
    assert.equal(reportsAfterInvalidZip.status, 200);
    assert.deepEqual(
      reportsAfterInvalidZip.body.reports.map((report) => report.reportId).sort(),
      reportIdsBeforeInvalidZip,
      `${fixture.name} must not create a persisted report`
    );
    assert.deepEqual(fs.readdirSync(uploadsRoot).sort(), uploadsBeforeInvalidZip);
    assert.equal(fs.existsSync(path.join(temporaryRoot, 'bad!!')), false);
  }

  await userA.page.locator('#zip-file').setInputFiles({
    name: 'recovery.zip',
    mimeType: 'application/zip',
    buffer: makeZip({ 'src/recovery.js': 'export const recovery = true;\n' })
  });
  const recoveryResponsePromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/upload'
  );
  await userA.page.locator('#scan-upload').click();
  const recoveryResponse = await recoveryResponsePromise;
  assert.equal(recoveryResponse.status(), 200);
  const recoveryReport = await recoveryResponse.json();
  assert.equal(recoveryReport.success, true);
  assert.ok(recoveryReport.reportId);
  await userA.page.locator('#report-section').waitFor({ state: 'visible' });
  assert.match(await userA.page.locator('#report-section').innerText(), /Report ID:/);
  zipReports.push({ reportId: recoveryReport.reportId, body: recoveryReport.report });
  assert.deepEqual(fs.readdirSync(uploadsRoot).sort(), uploadsBeforeInvalidZip);

  const expiringId = zipReports[0].reportId;
  const reportKey = `luminicent:{${OWNER_A}}:report:${expiringId}`;
  const metadataKey = `luminicent:{${OWNER_A}}:report-metadata:${expiringId}`;
  await reportAction(zipReports[1].reportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${zipReports[1].reportId}.`).waitFor();
  assert.match(await userA.page.locator('#report-section').innerText(), /<redacted>/);
  await redis.client.expire(reportKey, 1);
  await redis.client.expire(metadataKey, 1);
  await delay(1200);
  await reportAction(expiringId, 'view').click();
  await userA.page.getByText('This report is missing or has expired.').waitFor();
  await assertReportCleared(userA.page, previousReportSignals);
  await userA.page.locator('#saved-report-refresh').click();
  await userA.page.waitForFunction((reportId) =>
    !document.querySelector(`[data-report-id="${reportId}"]`), expiringId);
  assert.equal(await redis.client.zScore(`luminicent:{${OWNER_A}}:reports`, expiringId), null);

  const deleteId = zipReports[1].reportId;
  await reportAction(deleteId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${deleteId}.`).waitFor();
  assert.match(await userA.page.locator('#report-section').innerText(), /<redacted>/);
  await reportAction(deleteId, 'delete').click();
  await userA.page.waitForFunction((reportId) =>
    !document.querySelector(`[data-report-id="${reportId}"]`), deleteId);
  assert.equal(await redis.client.exists(`luminicent:{${OWNER_A}}:report:${deleteId}`), 0);
  const deletedReportResponse = await userA.page.evaluate(async (reportId) => {
    const response = await fetch(`/api/reports/${encodeURIComponent(reportId)}`);
    return { status: response.status, body: await response.json() };
  }, deleteId);
  assert.equal(deletedReportResponse.status, 404);
  assert.equal(deletedReportResponse.body.error, 'Report not found');
  await assertReportCleared(userA.page, previousReportSignals);

  await userA.page.reload();
  const deletedHistoryRefreshPromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/reports' &&
    new URL(response.url()).searchParams.get('limit') === '20'
  );
  await userA.page.locator('#saved-report-refresh').click();
  const deletedHistoryRefresh = await deletedHistoryRefreshPromise;
  assert.equal(deletedHistoryRefresh.status(), 200);
  const deletedHistory = await deletedHistoryRefresh.json();
  assert.equal(deletedHistory.reports.some((report) => report.reportId === deleteId), false);
  await userA.page.waitForFunction((reportId) =>
    !document.querySelector(`[data-report-id="${reportId}"]`), deleteId);
  assert.equal(await reportAction(deleteId, 'view').count(), 0);
  await assertReportCleared(userA.page, previousReportSignals);
  await userA.page.evaluate((reportId) => {
    const item = document.createElement('article');
    item.className = 'saved-report-item';
    const staleView = document.createElement('button');
    staleView.type = 'button';
    staleView.textContent = 'View report';
    staleView.dataset.reportId = reportId;
    staleView.dataset.reportAction = 'view';
    item.append(staleView);
    document.querySelector('#saved-report-list').append(item);
  }, deleteId);
  const staleDeletedReadPromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${deleteId}`
  );
  await reportAction(deleteId, 'view').click();
  assert.equal((await staleDeletedReadPromise).status(), 404);
  await userA.page.getByText('This report is missing or has expired.').waitFor();
  await assertReportCleared(userA.page, previousReportSignals);

  await userA.page.locator('#github-tab').click();
  await userA.page.locator('#repo-list .repo-item').first().waitFor();
  await userA.page.locator('#repo-search').fill('fixture-a');
  await userA.page.locator('#repo-list').getByRole('button', { name: 'Select e2e-user-a/fixture-a' }).click();
  await userA.page.locator('#branch-select').selectOption('main');
  const githubResponsePromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/github/scan'
  );
  await userA.page.locator('#deploy-repo').click();
  const githubResponse = await githubResponsePromise;
  assert.equal(githubResponse.status(), 200);
  const githubReport = await githubResponse.json();
  assert.equal(githubReport.success, true);
  const zipParityReport = zipReports[2];
  assert.ok(zipParityReport.reportId, 'the parity ZIP report must come from the upload route response');
  assert.equal(isValidStaticReport(zipParityReport.body), true);
  assert.equal(isValidStaticReport(githubReport.report), true);
  assert.ok(zipParityReport.body.issues.length > 0, 'the parity ZIP report must contain real findings');
  assert.ok(githubReport.report.issues.length > 0, 'the parity GitHub report must contain real findings');
  assert.ok(githubReport.reportId, 'the parity GitHub report must come from the scan route response');
  assert.deepEqual(parityArchiveEvidence.github, parityArchiveEvidence.zip);
  assert.deepEqual(parityArchiveEvidence.zipBoundary, parityArchiveEvidence.zip,
    'the Express multipart boundary must receive the exact ZIP bytes passed to Playwright');
  assert.equal(
    parityArchiveEvidence.zip.sha256,
    parityArchiveEvidence.github.sha256,
    'ZIP upload bytes and bytes written by the GitHub archive response must have the same SHA-256'
  );
  assert.equal(
    parityArchiveEvidence.zip.byteLength,
    parityArchiveEvidence.github.byteLength,
    'ZIP upload bytes and bytes written by the GitHub archive response must have the same length'
  );
  t.diagnostic(
    `Archive identity: Playwright ZIP sha256=${parityArchiveEvidence.zip.sha256} bytes=${parityArchiveEvidence.zip.byteLength}; ` +
    `Express multipart sha256=${parityArchiveEvidence.zipBoundary.sha256} bytes=${parityArchiveEvidence.zipBoundary.byteLength}; ` +
    `GitHub mock response sha256=${parityArchiveEvidence.github.sha256} bytes=${parityArchiveEvidence.github.byteLength}.`
  );
  t.diagnostic(
    `Validated route reports: ZIP reportId=${zipParityReport.reportId}; GitHub reportId=${githubReport.reportId}.`
  );
  const zipDependencyFinding = zipParityReport.body.issues.find((issue) =>
    issue.checkId === 'dependency_vulnerability_analysis'
  );
  const githubDependencyFinding = githubReport.report.issues.find((issue) =>
    issue.checkId === 'dependency_vulnerability_analysis'
  );
  assert.ok(zipDependencyFinding, 'ZIP route must report the mocked OSV advisory');
  assert.ok(githubDependencyFinding, 'GitHub route must report the mocked OSV advisory');
  for (const [label, report, dependencyFinding] of [
    ['ZIP', zipParityReport.body, zipDependencyFinding],
    ['GitHub', githubReport.report, githubDependencyFinding]
  ]) {
    assert.equal(report.dependencyAnalysis.status, 'completed', `${label} dependency analysis must complete`);
    assert.equal(report.dependencyAnalysis.manifest, 'package-lock.json');
    assert.equal(report.dependencyAnalysis.packageCount, 1);
    assert.equal(report.dependencyAnalysis.advisoryCount, 1);
    assert.equal(dependencyFinding.severity, 'High');
    assert.equal(dependencyFinding.description, 'Deterministic route-parity dependency fixture advisory');
    assert.equal(dependencyFinding.dependency.package, 'lodash');
    assert.equal(dependencyFinding.dependency.installedVersion, '4.17.20');
    assert.equal(dependencyFinding.dependency.ecosystem, 'npm');
    assert.equal(dependencyFinding.dependency.manifest, 'package-lock.json');
    assert.equal(dependencyFinding.dependency.advisoryId, 'GHSA-2aaa-2aaa-2aaa');
    assert.deepEqual(dependencyFinding.dependency.cveIds, ['CVE-2026-12345']);
    assert.equal(dependencyFinding.fixedVersion, '4.17.21');
    assert.equal(dependencyFinding.affectedVersionRange, '< 4.17.21');
    const dependencyCoverage = report.scan.coverage.categories.find((category) =>
      category.id === 'dependency_analysis'
    );
    assert.equal(dependencyCoverage.status, 'completed');
    assert.equal(dependencyCoverage.findingCount, 1);
  }
  const parityResult = compareParityReports(
    zipParityReport.body,
    githubReport.report,
    'same wrapped archive through ZIP and GitHub application routes'
  );
  assert.equal(
    parityResult.passed,
    true,
    `Identical archive bytes must produce equivalent route reports: ${JSON.stringify(parityResult.failures)}`
  );
  const zipParityRecord = JSON.parse(await redis.client.get(
    `luminicent:{${OWNER_A}}:report:${zipParityReport.reportId}`
  ));
  assert.equal(zipParityRecord.ownerId, OWNER_A);
  assert.equal(zipParityRecord.source, 'upload');
  assert.deepEqual(zipParityRecord.report, zipParityReport.body);

  const githubTaintFinding = githubReport.report.issues.find((issue) =>
    issue.isTaintConfirmed && issue.taintTrace
  );
  assert.ok(githubTaintFinding, 'route parity fixture must produce a taint finding');
  assert.ok(githubTaintFinding.findingFingerprint);
  assert.ok(githubTaintFinding.impactWeight > 0);
  assert.ok(githubTaintFinding.taintTrace.source.expression);
  assert.ok(githubTaintFinding.taintTrace.sink.expression);
  assert.ok(githubTaintFinding.taintTrace.steps.length > 0);
  let routeMutationCount = 0;
  const rejectRouteMutation = (name, mutate) => {
    const changedReport = structuredClone(githubReport.report);
    mutate(changedReport);
    const changed = compareParityReports(zipParityReport.body, changedReport, `route-mutation-${name}`);
    assert.equal(changed.passed, false, `${name} mutation must be rejected`);
    routeMutationCount += 1;
  };
  rejectRouteMutation('severity', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .severity = 'Critical';
  });
  rejectRouteMutation('category', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .category = 'configuration';
  });
  rejectRouteMutation('evidence', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .evidence += ' changed';
  });
  rejectRouteMutation('finding fingerprint', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .findingFingerprint += '-changed';
  });
  rejectRouteMutation('source expression', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .taintTrace.source.expression += '.changed';
  });
  rejectRouteMutation('sink expression', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .taintTrace.sink.expression += '.changed';
  });
  rejectRouteMutation('taint trace step', (report) => {
    const finding = report.issues.find((issue) =>
      issue.findingFingerprint === githubTaintFinding.findingFingerprint
    );
    const step = finding.taintTrace.steps[0];
    const stringField = Object.keys(step).find((key) => typeof step[key] === 'string');
    assert.ok(stringField, 'taint trace step must include a string field');
    step[stringField] += '-changed';
  });
  if (Array.isArray(githubTaintFinding.taintTrace.sanitizers)) {
    rejectRouteMutation('sanitizer metadata', (report) => {
      const finding = report.issues.find((issue) =>
        issue.findingFingerprint === githubTaintFinding.findingFingerprint
      );
      finding.taintTrace.sanitizers.push({ name: 'route-parity-tamper' });
    });
  } else {
    t.diagnostic('Sanitizer metadata is not emitted in the route-produced taint trace; no synthetic sanitizer mutation was counted.');
  }
  rejectRouteMutation('per-finding risk contribution', (report) => {
    report.issues.find((issue) => issue.findingFingerprint === githubTaintFinding.findingFingerprint)
      .impactWeight += 1;
  });
  rejectRouteMutation('aggregate risk', (report) => {
    report.risk.score += 1;
  });
  rejectRouteMutation('coverage status', (report) => {
    report.scan.coverage.status = report.scan.coverage.status === 'partial' ? 'completed' : 'partial';
  });
  for (const [name, mutate] of [
    ['dependency name', (finding) => { finding.dependency.package = 'other-package'; }],
    ['dependency version', (finding) => { finding.dependency.installedVersion = '4.17.21'; }],
    ['dependency advisory identifier', (finding) => {
      finding.dependency.advisoryId = 'GHSA-3bbb-3bbb-3bbb';
    }]
  ]) {
    rejectRouteMutation(name, (report) => {
      const finding = report.issues.find((issue) =>
        issue.checkId === 'dependency_vulnerability_analysis'
      );
      mutate(finding);
    });
  }

  const normalizedZip = structuredClone(zipParityReport.body);
  const normalizedGithub = structuredClone(githubReport.report);
  normalizedZip.source = 'zip';
  normalizedGithub.source = 'github';
  normalizedZip.reportId = 'zip-transport-id';
  normalizedGithub.reportId = 'github-transport-id';
  normalizedZip.generatedAt = '2026-01-01T00:00:00.000Z';
  normalizedGithub.generatedAt = '2026-02-01T00:00:00.000Z';
  normalizedZip.acquisition = { source: 'zip', archivePath: 'temporary/zip.zip' };
  normalizedGithub.acquisition = { source: 'github', archivePath: 'temporary/github.zip' };
  normalizedZip.dependencyAnalysis.queriedAt = '2026-01-01T00:00:00.000Z';
  normalizedGithub.dependencyAnalysis.queriedAt = '2026-02-01T00:00:00.000Z';
  assert.equal(
    compareParityReports(normalizedZip, normalizedGithub, 'allowed-route-transport-variance').passed,
    true,
    'transport identity, generated time, temporary paths, and valid OSV query time remain normalized'
  );
  t.diagnostic(`Route-produced report mutations rejected by comparator: ${routeMutationCount}.`);
  const userAReportId = githubReport.reportId;
  assert.ok(userAReportId);
  assert.ok(Array.isArray(githubReport.report.issues));
  assert.ok(githubReport.report.issues.length > 0, 'the GitHub fixture must produce findings');
  assert.ok(Array.isArray(githubReport.report.scan.checks));
  assert.equal(githubReport.report.scan.findingCount, githubReport.report.issues.length);
  const githubEvidenceFinding = githubReport.report.issues.find((issue) =>
    typeof issue.evidence === 'string' && issue.evidence.length > 0
  );
  assert.ok(githubEvidenceFinding, 'the GitHub finding fixture must include evidence');
  const githubSeverityCounts = ['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((severity) => ({
    severity,
    count: githubReport.report.issues.filter((issue) =>
      issue.severity.toLowerCase() === severity.toLowerCase()
    ).length
  }));
  const githubSeveritySignals = githubSeverityCounts
    .filter(({ severity, count }) => count > 0 || severity !== 'Unknown')
    .map(({ severity, count }) => `${severity}: ${count}`);
  const githubReportSignals = [
    `Report ID: ${userAReportId}`,
    githubEvidenceFinding.title,
    ...githubSeveritySignals,
    githubEvidenceFinding.evidence
  ];
  await userA.page.locator('#report-section').waitFor({ state: 'visible' });
  const renderedGithubReport = await userA.page.locator('#report-section').innerText();
  assert.match(renderedGithubReport, /Analysis Coverage/i);
  for (const signal of githubReportSignals) {
    assert.ok(renderedGithubReport.includes(signal), `GitHub report should render ${signal}`);
  }
  assert.doesNotMatch(renderedGithubReport, /mixed-api-key-value-938271/);

  const githubReportKey = `luminicent:{${OWNER_A}}:report:${userAReportId}`;
  const persistedGithubRaw = await redis.client.get(githubReportKey);
  assert.ok(persistedGithubRaw, 'GitHub report data must be persisted in Redis');
  const persistedGithubRecord = JSON.parse(persistedGithubRaw);
  assert.equal(persistedGithubRecord.ownerId, OWNER_A);
  assert.equal(persistedGithubRecord.source, 'github');
  assert.deepEqual(persistedGithubRecord.report, githubReport.report);
  assert.equal(persistedGithubRecord.displayName, 'e2e-user-a/fixture-a @ main');
  assert.deepEqual(persistedGithubRecord.report, githubReport.report);
  assert.notEqual(await redis.client.zScore(`luminicent:{${OWNER_A}}:reports`, userAReportId), null);

  let githubHistory = await refreshSavedReports(userA.page);
  let githubHistoryEntry = githubHistory.reports.find((item) => item.reportId === userAReportId);
  assert.ok(githubHistoryEntry, 'GitHub report must appear in User A saved history');
  assert.equal(githubHistoryEntry.source, 'github');
  assert.equal(githubHistoryEntry.status, 'completed');
  assert.equal(githubHistoryEntry.displayName, persistedGithubRecord.displayName);

  const initialGithubRead = await readSavedReport(userA.page, userAReportId);
  assert.equal(initialGithubRead.status, 200);
  assert.equal(initialGithubRead.body.reportId, userAReportId);
  assert.equal(initialGithubRead.body.metadata.source, 'github');
  assert.equal(initialGithubRead.body.metadata.displayName, persistedGithubRecord.displayName);
  assert.deepEqual(initialGithubRead.body.report, githubReport.report);

  await userA.page.reload();
  await userA.page.locator('#github-tab').click();
  await userA.page.getByText('Signed in as @e2e-user-a').waitFor();
  githubHistory = await refreshSavedReports(userA.page);
  githubHistoryEntry = githubHistory.reports.find((item) => item.reportId === userAReportId);
  assert.ok(githubHistoryEntry, 'GitHub report must remain in history after browser refresh');
  const refreshedGithubReadPromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${userAReportId}`
  );
  await reportAction(userAReportId, 'view').click();
  const refreshedGithubRead = await refreshedGithubReadPromise;
  assert.equal(refreshedGithubRead.status(), 200);
  const refreshedGithubPayload = await refreshedGithubRead.json();
  assert.equal(refreshedGithubPayload.reportId, userAReportId);
  assert.equal(refreshedGithubPayload.metadata.source, 'github');
  assert.deepEqual(refreshedGithubPayload.report, githubReport.report);
  const refreshedGithubText = await userA.page.locator('#report-section').innerText();
  for (const signal of githubReportSignals) {
    assert.ok(refreshedGithubText.includes(signal), `refreshed GitHub report should render ${signal}`);
  }

  const githubHistoryUser = await createBrowserUser('user-a-code');
  assert.equal(githubHistoryUser.expectedLogin, 'e2e-user-a');
  const githubHistoryPage = githubHistoryUser.page;
  await githubHistoryPage.locator('#github-tab').click();
  const freshPageHistory = await refreshSavedReports(githubHistoryPage);
  assert.ok(freshPageHistory.reports.some((item) => item.reportId === userAReportId));
  const freshPageGithubReadPromise = githubHistoryPage.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${userAReportId}`
  );
  await reportActionFor(githubHistoryPage, userAReportId, 'view').click();
  const freshPageGithubRead = await freshPageGithubReadPromise;
  assert.equal(freshPageGithubRead.status(), 200);
  const freshPageGithubPayload = await freshPageGithubRead.json();
  assert.equal(freshPageGithubPayload.reportId, userAReportId);
  assert.deepEqual(freshPageGithubPayload.report, githubReport.report);
  const freshPageGithubText = await githubHistoryPage.locator('#report-section').innerText();
  for (const signal of githubReportSignals) {
    assert.ok(freshPageGithubText.includes(signal), `fresh-page report should render ${signal}`);
  }

  const githubHistoryBeforeFailures = await readSavedReports(userA.page);
  assert.equal(githubHistoryBeforeFailures.status, 200);
  const githubReportIdsBeforeFailures = githubHistoryBeforeFailures.body.reports
    .map((item) => item.reportId).sort();
  const assertGithubReportUnchanged = async () => {
    const history = await readSavedReports(userA.page);
    assert.equal(history.status, 200);
    assert.deepEqual(
      history.body.reports.map((item) => item.reportId).sort(),
      githubReportIdsBeforeFailures,
      'failed GitHub scan must not create a report or remove saved reports'
    );
    const storedReport = await readSavedReport(userA.page, userAReportId);
    assert.equal(storedReport.status, 200);
    assert.deepEqual(storedReport.body.report, githubReport.report);
    assert.equal(await redis.client.exists(githubReportKey), 1);
  };

  await userA.page.locator('#repo-search').fill('archive-failure');
  await userA.page.locator('#repo-list').getByRole('button', { name: 'Select e2e-user-a/archive-failure' }).click();
  await userA.page.locator('#branch-select').selectOption('main');
  const archiveFailure = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/github/scan'
  );
  await userA.page.locator('#deploy-repo').click();
  assert.equal((await archiveFailure).status(), 503);
  assert.equal(await userA.page.locator('#report-section').isVisible(), false);
  await userA.page.getByText('The service is temporarily unavailable. No scan result was produced.').waitFor();
  await assertGithubReportUnchanged();

  await userA.page.locator('#repo-search').fill('invalid-archive');
  await userA.page.locator('#repo-list').getByRole('button', { name: 'Select e2e-user-a/invalid-archive' }).click();
  await userA.page.locator('#branch-select').selectOption('main');
  const invalidArchive = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/github/scan'
  );
  await userA.page.locator('#deploy-repo').click();
  assert.equal((await invalidArchive).status(), 400);
  assert.equal(await userA.page.locator('#report-section').isVisible(), false);
  await assertGithubReportUnchanged();

  await userA.page.locator('#repo-search').fill('missing-repo');
  await userA.page.locator('#repo-list').getByRole('button', { name: 'Select e2e-user-a/missing-repo' }).click();
  await userA.page.locator('#branch-select').selectOption('main');
  const inaccessibleScan = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/github/scan'
  );
  await userA.page.locator('#deploy-repo').click();
  assert.equal((await inaccessibleScan).status(), 404);
  await userA.page.getByText('Repository or branch is unavailable to this GitHub account.').waitFor();
  await assertGithubReportUnchanged();

  await userA.page.locator('#repo-search').fill('fixture-a');
  await userA.page.locator('#repo-list').getByRole('button', { name: 'Select e2e-user-a/fixture-a' }).click();
  await userA.page.locator('#branch-select').selectOption('main');
  const githubRecoveryPromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/github/scan'
  );
  await userA.page.locator('#deploy-repo').click();
  const githubRecoveryResponse = await githubRecoveryPromise;
  assert.equal(githubRecoveryResponse.status(), 200);
  const githubRecoveryReport = await githubRecoveryResponse.json();
  assert.equal(githubRecoveryReport.success, true);
  assert.ok(githubRecoveryReport.reportId);
  assert.notEqual(githubRecoveryReport.reportId, userAReportId);
  assert.ok(githubRecoveryReport.report.issues.length > 0);
  const githubRecoveryKey = `luminicent:{${OWNER_A}}:report:${githubRecoveryReport.reportId}`;
  const persistedRecoveryRaw = await redis.client.get(githubRecoveryKey);
  assert.ok(persistedRecoveryRaw);
  const persistedRecoveryRecord = JSON.parse(persistedRecoveryRaw);
  assert.equal(persistedRecoveryRecord.ownerId, OWNER_A);
  assert.equal(persistedRecoveryRecord.source, 'github');
  assert.deepEqual(persistedRecoveryRecord.report, githubRecoveryReport.report);
  githubHistory = await refreshSavedReports(userA.page);
  assert.ok(githubHistory.reports.some((item) =>
    item.reportId === githubRecoveryReport.reportId && item.source === 'github'
  ));
  const recoveryRead = await readSavedReport(userA.page, githubRecoveryReport.reportId);
  assert.equal(recoveryRead.status, 200);
  assert.deepEqual(recoveryRead.body.report, githubRecoveryReport.report);

  const userB = await createBrowserUser('user-b-code');
  await userB.page.locator('#upload-tab').click();
  await userB.page.locator('#zip-file').setInputFiles({
    name: 'user-b.zip',
    mimeType: 'application/zip',
    buffer: makeZip({ 'src/app.js': 'export const owner = "B";\n' })
  });
  await userB.page.locator('#scan-upload').click();
  await userB.page.locator('#report-section').waitFor({ state: 'visible' });
  const userBReportId = await userB.page.locator('.report-id').innerText()
    .then((text) => text.replace(/^Report ID:\s*/, '').trim());
  const createCapability = async (user) => user.page.evaluate(async () => {
    const csrf = await (await fetch('/api/csrf')).json();
    const response = await fetch('/api/sessions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Luminicent-CSRF': csrf.csrfToken
      },
      body: '{}'
    });
    return response.json();
  });
  const capabilityA = await createCapability(userA);
  const capabilityB = await createCapability(userB);
  const crossAccess = async (user, otherId) => user.page.evaluate(async (reportId) => {
    const retrieval = await fetch(`/api/reports/${encodeURIComponent(reportId)}`);
    const csrf = await (await fetch('/api/csrf')).json();
    const deletion = await fetch(`/api/reports/${encodeURIComponent(reportId)}`, {
      method: 'DELETE',
      headers: { 'X-Luminicent-CSRF': csrf.csrfToken }
    });
    const listing = await (await fetch('/api/reports?limit=50&offset=0')).json();
    return {
      retrievalStatus: retrieval.status,
      deletionStatus: deletion.status,
      listedIds: listing.reports.map((report) => report.reportId)
    };
  }, otherId);

  const aAgainstB = await crossAccess(userA, userBReportId);
  const bAgainstA = await crossAccess(userB, userAReportId);
  assert.equal(aAgainstB.retrievalStatus, 404);
  assert.equal(aAgainstB.deletionStatus, 404);
  assert.equal(aAgainstB.listedIds.includes(userBReportId), false);
  assert.equal(bAgainstA.retrievalStatus, 404);
  assert.equal(bAgainstA.deletionStatus, 404);
  assert.equal(bAgainstA.listedIds.includes(userAReportId), false);
  assert.equal(bAgainstA.listedIds.includes(githubRecoveryReport.reportId), false);
  assert.ok(aAgainstB.listedIds.includes(userAReportId));
  assert.ok(bAgainstA.listedIds.includes(userBReportId));
  assert.equal(await redis.client.exists(`luminicent:{${OWNER_A}}:report:${userAReportId}`), 1);
  assert.equal(await redis.client.exists(`luminicent:{${OWNER_B}}:report:${userBReportId}`), 1);
  const userAOwnGithubRead = await readSavedReport(userA.page, userAReportId);
  assert.equal(userAOwnGithubRead.status, 200);
  assert.deepEqual(userAOwnGithubRead.body.report, githubReport.report);
  const userBOwnRead = await readSavedReport(userB.page, userBReportId);
  assert.equal(userBOwnRead.status, 200);
  assert.equal(userBOwnRead.body.reportId, userBReportId);
  const githubReportAfterDeniedAccess = await readSavedReport(userA.page, userAReportId);
  assert.equal(githubReportAfterDeniedAccess.status, 200);
  assert.deepEqual(githubReportAfterDeniedAccess.body.report, githubReport.report);

  await Promise.all([[userA, capabilityA], [userB, capabilityB]].map(([user, capability]) =>
    user.page.evaluate(async (scanCapability) => {
      const csrf = await (await fetch('/api/csrf')).json();
      await fetch('/api/cleanup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Luminicent-CSRF': csrf.csrfToken
        },
        body: JSON.stringify(scanCapability)
      });
    }, capability)
  ));

  const githubRecoveryFinding = githubRecoveryReport.report.issues.find((issue) =>
    typeof issue.evidence === 'string' && issue.evidence.length > 0
  );
  assert.ok(githubRecoveryFinding);
  const githubRecoverySignals = [
    `Report ID: ${githubRecoveryReport.reportId}`,
    githubRecoveryFinding.title,
    githubRecoveryFinding.evidence
  ];
  githubHistory = await refreshSavedReports(userA.page);
  assert.ok(githubHistory.reports.some((item) =>
    item.reportId === githubRecoveryReport.reportId
  ));
  await reportAction(githubRecoveryReport.reportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${githubRecoveryReport.reportId}.`).waitFor();
  const recoveredGithubText = await userA.page.locator('#report-section').innerText();
  for (const signal of githubRecoverySignals) assert.ok(recoveredGithubText.includes(signal));
  await redis.client.expire(githubRecoveryKey, 1);
  await redis.client.expire(
    `luminicent:{${OWNER_A}}:report-metadata:${githubRecoveryReport.reportId}`,
    1
  );
  await delay(1200);
  assert.equal(await redis.client.exists(githubRecoveryKey), 0);
  assert.equal(
    await redis.client.exists(
      `luminicent:{${OWNER_A}}:report-metadata:${githubRecoveryReport.reportId}`
    ),
    0
  );
  const expiredGithubReadPromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${githubRecoveryReport.reportId}`
  );
  await reportAction(githubRecoveryReport.reportId, 'view').click();
  assert.equal((await expiredGithubReadPromise).status(), 404);
  await userA.page.getByText('This report is missing or has expired.').waitFor();
  await assertReportCleared(userA.page, githubRecoverySignals);
  githubHistory = await refreshSavedReports(userA.page);
  assert.equal(githubHistory.reports.some((item) =>
    item.reportId === githubRecoveryReport.reportId
  ), false);
  assert.equal(
    await redis.client.zScore(`luminicent:{${OWNER_A}}:reports`, githubRecoveryReport.reportId),
    null
  );

  githubHistory = await refreshSavedReports(userA.page);
  assert.ok(githubHistory.reports.some((item) => item.reportId === userAReportId));
  await reportAction(userAReportId, 'view').click();
  await userA.page.getByText(`Loaded saved report ${userAReportId}.`).waitFor();
  const githubTextBeforeDelete = await userA.page.locator('#report-section').innerText();
  for (const signal of githubReportSignals) assert.ok(githubTextBeforeDelete.includes(signal));
  const githubDeletePromise = userA.page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${userAReportId}` &&
    response.request().method() === 'DELETE'
  );
  await reportAction(userAReportId, 'delete').click();
  const githubDeleteResponse = await githubDeletePromise;
  assert.equal(githubDeleteResponse.status(), 200);
  assert.equal((await githubDeleteResponse.json()).success, true);
  await assertReportCleared(userA.page, githubReportSignals);
  assert.equal(await redis.client.exists(githubReportKey), 0);
  const deletedGithubRead = await readSavedReport(userA.page, userAReportId);
  assert.equal(deletedGithubRead.status, 404);
  assert.equal(deletedGithubRead.body.error, 'Report not found');
  githubHistory = await refreshSavedReports(userA.page);
  assert.equal(githubHistory.reports.some((item) => item.reportId === userAReportId), false);
  await userA.page.reload();
  await userA.page.locator('#github-tab').click();
  await userA.page.getByText('Signed in as @e2e-user-a').waitFor();
  githubHistory = await refreshSavedReports(userA.page);
  assert.equal(githubHistory.reports.some((item) => item.reportId === userAReportId), false);
  assert.equal(await reportAction(userAReportId, 'view').count(), 0);
  await assertReportCleared(userA.page, githubReportSignals);

  await userA.page.locator('#github-logout').click();
  await userA.page.getByText('Signed out').waitFor();
  assert.equal(await userA.page.evaluate(() =>
    fetch('/api/reports?limit=20&offset=0').then((response) => response.status)
  ), 401);

  const sessionCookieB = (await userB.context.cookies(frontendOrigin))
    .find((item) => item.name === 'luminicent_p06_session');
  const sessionIdB = decodeURIComponent(sessionCookieB.value)
    .replace(/^s:/, '')
    .split('.')[0];
  const sessionKeyB = `luminicent:web-session:${sessionIdB}`;
  assert.equal(await redis.client.exists(sessionKeyB), 1);
  await redis.client.expire(sessionKeyB, 1);
  await delay(1200);
  assert.equal(await userB.page.evaluate(() =>
    fetch('/api/reports?limit=20&offset=0').then((response) => response.status)
  ), 401);

  const outageUser = await createBrowserUser('user-b-outage-code');
  await outageUser.page.locator('#upload-tab').click();
  await outageUser.page.locator('#zip-file').setInputFiles({
    name: 'outage-report.zip',
    mimeType: 'application/zip',
    buffer: makeZip({ 'src/outage.js': 'export const outageFixture = true;\n' })
  });
  const outageScanPromise = outageUser.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/upload'
  );
  await outageUser.page.locator('#scan-upload').click();
  const outageScan = await outageScanPromise;
  assert.equal(outageScan.status(), 200);
  const outageReport = await outageScan.json();
  assert.equal(outageReport.success, true);
  await outageUser.page.locator('#report-section').waitFor({ state: 'visible' });
  const outageReportAction = (action) => outageUser.page.locator(
    `.saved-report-item button[data-report-id="${outageReport.reportId}"][data-report-action="${action}"]`
  );
  const outageHistoryRefreshPromise = outageUser.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/reports' &&
    new URL(response.url()).searchParams.get('limit') === '20'
  );
  await outageUser.page.locator('#saved-report-refresh').click();
  assert.equal((await outageHistoryRefreshPromise).status(), 200);
  await outageReportAction('view').click();
  await outageUser.page.getByText(`Loaded saved report ${outageReport.reportId}.`).waitFor();
  const outageReportSignals = (await reportSectionState(outageUser.page)).text
    .split('\n').filter(Boolean);

  await redis.close();
  const unavailableReportPromise = outageUser.page.waitForResponse((response) =>
    new URL(response.url()).pathname === `/api/reports/${outageReport.reportId}`
  );
  await outageReportAction('view').click();
  assert.equal((await unavailableReportPromise).status(), 500);
  await outageUser.page.getByText('The service encountered an error. No scan result was produced.').waitFor();
  await assertReportCleared(outageUser.page, outageReportSignals);
  await outageUser.page.locator('#saved-report-refresh').click();
  await outageUser.page.getByText('The service encountered an error. No scan result was produced.').waitFor();
  assert.equal(await outageUser.page.locator('.saved-report-item').count(), 0);

  await application.close();
  const unavailableResponse = outageUser.page.waitForResponse((response) =>
    new URL(response.url()).pathname === '/api/reports'
  );
  await outageUser.page.locator('#saved-report-refresh').click();
  const backendUnavailable = await unavailableResponse;
  assert.equal(backendUnavailable.status(), 502);
  assert.match((await backendUnavailable.json()).error, /Backend unavailable/);
  assert.equal(
    await outageUser.page.locator('#saved-report-status').innerText(),
    'The service encountered an error. No scan result was produced.'
  );
});
