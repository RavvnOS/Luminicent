import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import { createClient } from 'redis';

const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

export const reserveTcpPort = async () => {
  const server = net.createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return port;
};

const stopChild = async (child) => {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill();
  await Promise.race([exited, delay(5000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
    await exited;
  }
};

export const startIsolatedRedis = async ({
  directory,
  executable = process.env.LUMINICENT_REDIS_SERVER ||
    (process.platform === 'win32' ? 'redis-server.exe' : 'redis-server'),
  port: requestedPort,
  appendOnly = false,
  startupTimeoutMs = 5000,
  clientFactory = (options) => createClient(options),
  spawnProcess = spawn
} = {}) => {
  if (typeof directory !== 'string' || directory.length === 0) {
    throw new TypeError('An isolated Redis working directory is required');
  }
  fs.mkdirSync(directory, { recursive: true });
  const port = requestedPort || await reserveTcpPort();
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new TypeError('An isolated Redis TCP port is required');
  }

  const args = [
    '--bind', '127.0.0.1',
    '--port', String(port),
    '--dir', directory,
    '--dbfilename', 'dump.rdb',
    '--save', '',
    '--appendonly', appendOnly ? 'yes' : 'no',
    '--daemonize', 'no',
    '--loglevel', 'warning'
  ];
  const child = spawnProcess(executable, args, {
    cwd: directory,
    stdio: ['ignore', 'ignore', 'ignore'],
    windowsHide: true
  });
  let spawnError;
  child.once('error', (error) => { spawnError = error; });

  let client;
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    if (client?.isOpen) {
      try {
        await client.quit();
      } catch {
        client.destroy();
      }
    }
    await stopChild(child);
  };

  const deadline = Date.now() + startupTimeoutMs;
  try {
    while (Date.now() < deadline) {
      if (spawnError) throw new Error('Unable to start the configured isolated Redis process');
      if (child.exitCode !== null || child.signalCode !== null) {
        throw new Error('The isolated Redis process exited before becoming ready');
      }

      client = clientFactory({
        url: `redis://127.0.0.1:${port}`,
        socket: {
          connectTimeout: 300,
          reconnectStrategy: () => false
        }
      });
      client.on('error', () => {});
      try {
        await client.connect();
        await client.ping();
        const info = await client.info('server');
        const processId = Number(info.match(/^process_id:(\d+)$/m)?.[1]);
        if (!Number.isSafeInteger(processId) || processId !== child.pid) {
          throw new Error('Redis isolation could not be verified against the owned process');
        }
        return {
          child,
          client,
          port,
          url: `redis://127.0.0.1:${port}`,
          close
        };
      } catch (error) {
        if (error.message.includes('Redis isolation could not be verified')) throw error;
        if (client.isOpen) client.destroy();
        client = null;
        await delay(100);
      }
    }
    throw new Error('Timed out waiting for the owned isolated Redis process');
  } catch (error) {
    await close();
    throw error;
  }
};
