import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import {
  createWorkspace,
  extractArchiveSafely,
  resolveExtractedRepositoryRoot,
  UPLOAD_LIMITS
} from '../routes/upload.js';
import { analyzeProduction } from '../utils/productionAnalyzer.js';
import { compareParityReports } from '../utils/parityComparator.js';

const FIXTURES = {
  clean: {
    'README.md': '# Clean fixture\n',
    'src/app.js': 'export function greet(name) { return `Hello ${name}`; }\n'
  },
  vulnerable: {
    'README.md': '# Vulnerable fixture\n',
    'src/app.js': [
      "const express = require('express');",
      "const db = require('./db');",
      "const app = express();",
      "app.get('/user', (req, res) => {",
      "  const id = req.query.id;",
      "  db.query('SELECT * FROM users WHERE id = ' + id);",
      "  res.send(id);",
      "});",
      "eval(req.query.code);"
    ].join('\n')
  },
  mixed: {
    'README.md': '# Mixed fixture\n',
    'src/clean.js': 'export const total = (a, b) => a + b;\n',
    'src/vulnerable.py': 'import pickle\n\ndef load(data):\n    return pickle.loads(data)\n',
    'data.bin': Buffer.from([0, 1, 2, 3]),
    'notes.unknown': 'unsupported content'
  },
  dependency: {
    'package.json': JSON.stringify({ name: 'dependency-fixture', version: '1.0.0', dependencies: { lodash: '4.17.20' } }),
    'package-lock.json': JSON.stringify({
      name: 'dependency-fixture',
      lockfileVersion: 3,
      packages: {
        '': { name: 'dependency-fixture', version: '1.0.0', dependencies: { lodash: '4.17.20' } },
        'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz' }
      }
    }),
    'src/app.js': 'export function safe() { return true; }\n'
  },
  edge: {
    'src/nested/deep/a.js': 'export const a = 1;\n',
    'src/nested/deep/b.ts': 'export const b: number = 2;\n',
    'empty.txt': '',
    'unusual valid-name!.json': '{}',
    'asset.bin': Buffer.alloc(8)
  }
};

const mockFetch = async (url) => {
  if (url.endsWith('/v1/querybatch')) {
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': '80' }),
      text: async () => JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-PARITY-TEST', modified: '2024-01-01T00:00:00Z' }] }] }),
      json: async () => ({ results: [{ vulns: [{ id: 'GHSA-PARITY-TEST', modified: '2024-01-01T00:00:00Z' }] }] })
    };
  }
  if (url.includes('/v1/vulns/GHSA-PARITY-TEST')) {
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': '300' }),
      text: async () => JSON.stringify({
        id: 'GHSA-PARITY-TEST',
        modified: '2024-01-01T00:00:00Z',
        summary: 'Deterministic parity fixture vulnerability',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
        affected: [{
          package: { ecosystem: 'npm', name: 'lodash' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }]
        }],
        aliases: ['CVE-2026-PARITY']
      })
    };
  }
  throw new Error(`Unexpected mocked URL: ${url}`);
};

const makeZip = (entries, wrapper = null) => {
  const zip = new AdmZip();
  for (const [name, data] of Object.entries(entries)) {
    zip.addFile(wrapper ? `${wrapper}/${name}` : name, Buffer.isBuffer(data) ? data : Buffer.from(data));
  }
  return zip.toBuffer();
};

const assertStaticOnly = (report) => {
  assert.equal(report.schemaVersion, '2.0.0');
  assert.equal(Array.isArray(report.limitations), true);
  assert.ok(report.limitations.some((item) => item.includes('strictly static')));
};

for (const [fixtureName, files] of Object.entries(FIXTURES)) {
  test(`ZIP vs GitHub acquisition parity - ${fixtureName}`, async (t) => {
    const uploadsRoot = fs.mkdtempSync(path.join(os.tmpdir(), `luminicent-parity-${fixtureName}-`));
    t.after(() => fs.rmSync(uploadsRoot, { recursive: true, force: true }));

    const zipArchive = path.join(uploadsRoot, 'fixture.zip');
    const githubArchive = path.join(uploadsRoot, 'github.zip');
    fs.writeFileSync(zipArchive, makeZip(files));
    fs.writeFileSync(githubArchive, makeZip(files, 'fixture-owner-fixture-repo-0123456'));

    const extract = async (archivePath) => {
      const workspace = createWorkspace(uploadsRoot);
      try {
        await extractArchiveSafely(archivePath, workspace.path, UPLOAD_LIMITS, () => workspace.assertSafe());
        workspace.assertSafe();
        return resolveExtractedRepositoryRoot(workspace.path);
      } catch (error) {
        workspace.cleanup();
        throw error;
      }
    };

    const zipRoot = await extract(zipArchive);
    const githubRoot = await extract(githubArchive);
    const commonOptions = {
      fs,
      logger: { warn() {}, error() {} },
      fetch: fixtureName === 'dependency' ? mockFetch : async (url) => { throw new Error(`Live request prohibited: ${url}`); },
      now: () => new Date('2026-01-01T00:00:00.000Z'),
      staticOnly: true
    };
    const zipReport = await analyzeProduction(zipRoot, 'local-upload', null, commonOptions);
    const githubReport = await analyzeProduction(githubRoot, 'github:fixture-owner/fixture-repo', null, commonOptions);

    assertStaticOnly(zipReport);
    assertStaticOnly(githubReport);

    const result = compareParityReports(zipReport, githubReport, fixtureName);
    assert.equal(result.passed, true, JSON.stringify(result.failures, null, 2));
  });
}
