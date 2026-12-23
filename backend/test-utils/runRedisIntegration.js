import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { startIsolatedRedis } from './isolatedRedis.js';

const backendDirectory = fileURLToPath(new URL('../', import.meta.url));
const integrationTest = path.join(backendDirectory, 'integration-tests', 'redisPersistence.integration.js');

const runIntegrationTest = (environment, timeoutMs = 180_000) => new Promise((resolve, reject) => {
  const child = spawn(process.execPath, ['--test', integrationTest], {
    cwd: backendDirectory,
    env: environment,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true
  });
  let output = '';
  let settled = false;
  const timeout = setTimeout(() => {
    child.kill();
  }, timeoutMs);
  const finish = (error, result) => {
    if (settled) return;
    settled = true;
    clearTimeout(timeout);
    if (error) reject(error);
    else resolve(result);
  };
  child.stdout.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
  child.stderr.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
  child.once('error', (error) => finish(error));
  child.once('exit', (code, signal) => {
    if (signal && !code) {
      finish(new Error(`Redis integration test process was terminated (${signal})\n${output}`));
      return;
    }
    finish(null, { code, output });
  });
});

const runPhase = async (label, environment) => {
  const { code, output } = await runIntegrationTest(environment);
  process.stdout.write(`\n--- ${label} ---\n${output}`);
  assert.equal(code, 0, `${label} failed`);
  return output;
};

const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-redis-integration-'));
const redisDirectory = path.join(temporaryRoot, 'redis');
const restartPrefix = `luminicent-restart-it-${randomUUID().replace(/-/g, '')}`;
let redis;

try {
  redis = await startIsolatedRedis({
    directory: redisDirectory,
    appendOnly: true
  });
  const baseEnvironment = { ...process.env, REDIS_INTEGRATION_URL: redis.url };
  delete baseEnvironment.REDIS_RESTART_PROBE;
  delete baseEnvironment.REDIS_RESTART_PREFIX;
  delete baseEnvironment.REDIS_RESTART_SCAN_ID;

  await runPhase('real Redis persistence integration tests', baseEnvironment);

  const seedOutput = await runPhase('AOF restart seed', {
    ...baseEnvironment,
    REDIS_RESTART_PROBE: 'seed',
    REDIS_RESTART_PREFIX: restartPrefix
  });
  const scanId = seedOutput.match(/Restart recovery probe scan ID:\s*([0-9a-f-]{36})/i)?.[1];
  assert.ok(scanId, 'AOF seed phase must expose its generated scan ID');

  await redis.close();
  redis = await startIsolatedRedis({
    directory: redisDirectory,
    port: redis.port,
    appendOnly: true
  });
  await runPhase('AOF restart verification', {
    ...baseEnvironment,
    REDIS_RESTART_PROBE: 'verify',
    REDIS_RESTART_PREFIX: restartPrefix,
    REDIS_RESTART_SCAN_ID: scanId
  });
  process.stdout.write('\nRedis integration and AOF restart verification passed.\n');
} finally {
  try {
    if (redis) await redis.close();
  } finally {
    fs.rmSync(temporaryRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}
