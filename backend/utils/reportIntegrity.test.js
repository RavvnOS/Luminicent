import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createReportIntegrity,
  deriveReportIntegrityKey,
  isReportIntegrityMetadata,
  verifyReportIntegrity
} from './reportIntegrity.js';

const key = deriveReportIntegrityKey(
  Buffer.from('report-integrity-test-secret-32-bytes').toString('base64url')
);
const binding = {
  ownerId: '7001',
  scanId: '123e4567-e89b-42d3-a456-426614174000',
  source: 'github'
};

test('report integrity signs deterministic full report content and its owner binding', () => {
  const report = {
    issues: [{ category: 'dynamic_execution', severity: 'High', evidence: 'sink()' }],
    scan: { coverage: { status: 'partial' } }
  };
  const integrity = createReportIntegrity(report, binding, key);
  const reordered = {
    scan: { coverage: { status: 'partial' } },
    issues: [{ evidence: 'sink()', severity: 'High', category: 'dynamic_execution' }]
  };

  assert.equal(isReportIntegrityMetadata(integrity), true);
  assert.equal(verifyReportIntegrity(reordered, binding, integrity, key), true);
  assert.equal(verifyReportIntegrity(report, { ...binding, ownerId: '7002' }, integrity, key), false);
  assert.equal(verifyReportIntegrity(report, { ...binding, source: 'upload' }, integrity, key), false);
  assert.equal(verifyReportIntegrity(report, { ...binding, displayName: 'other.zip' }, integrity, key), false);
});

test('report integrity rejects changes to findings, evidence, risk, and coverage', () => {
  const report = {
    issues: [{
      id: 'finding-1',
      category: 'dynamic_execution',
      severity: 'High',
      confidence: 'High',
      evidence: 'sink()',
      source: { file: 'src/input.js', line: 1 },
      sink: { file: 'src/exec.js', line: 9 },
      sanitizers: []
    }],
    risk: { totalImpact: 6, score: 18 },
    scan: { coverage: { status: 'partial', counts: { completed: 1 } } }
  };
  const integrity = createReportIntegrity(report, binding, key);
  const mutations = [
    (copy) => { copy.issues[0].category = 'configuration'; },
    (copy) => { copy.issues[0].severity = 'Critical'; },
    (copy) => { copy.issues[0].confidence = 'Low'; },
    (copy) => { copy.issues[0].evidence = 'different evidence'; },
    (copy) => { copy.issues[0].id = 'finding-2'; },
    (copy) => { copy.issues[0].checkId = 'different-check'; },
    (copy) => { copy.issues[0].source.line = 2; },
    (copy) => { copy.issues[0].sink.file = 'src/other.js'; },
    (copy) => { copy.issues[0].sanitizers.push({ name: 'escape' }); },
    (copy) => { copy.issues[0].impactWeight = 999; },
    (copy) => { copy.risk.totalImpact = 999; },
    (copy) => { copy.scan.coverage.counts.completed = 0; }
  ];

  for (const mutate of mutations) {
    const tampered = structuredClone(report);
    mutate(tampered);
    assert.equal(verifyReportIntegrity(tampered, binding, integrity, key), false);
  }
});

test('report integrity rejects missing, malformed, and replaced metadata', () => {
  const report = { findings: [], risk: { totalImpact: 0 } };
  const integrity = createReportIntegrity(report, binding, key);

  assert.equal(verifyReportIntegrity(report, binding, undefined, key), false);
  assert.equal(verifyReportIntegrity(report, binding, {
    ...integrity,
    digest: Buffer.alloc(32, 7).toString('base64url')
  }, key), false);
  assert.equal(verifyReportIntegrity(report, binding, {
    ...integrity,
    untrusted: true
  }, key), false);
});

test('report integrity keys are derived only from a sufficiently long server secret', () => {
  assert.throws(() => deriveReportIntegrityKey('short'), /validated session secret/);
  assert.throws(() => createReportIntegrity({}, binding, 'not-a-key'), /key is unavailable/);
});

test('report integrity rejects signatures after SESSION_SECRET rotation', () => {
  const oldKey = deriveReportIntegrityKey(
    Buffer.from('old-report-integrity-session-secret-32-bytes').toString('base64url')
  );
  const rotatedKey = deriveReportIntegrityKey(
    Buffer.from('new-report-integrity-session-secret-32-bytes').toString('base64url')
  );
  const report = { issues: [], scan: { coverage: { status: 'completed' } } };
  const integrity = createReportIntegrity(report, binding, oldKey);

  assert.equal(verifyReportIntegrity(report, binding, integrity, oldKey), true);
  assert.equal(verifyReportIntegrity(report, binding, integrity, rotatedKey), false);
});

test('report integrity binds scan ID and display name', () => {
  const report = { issues: [], scan: { coverage: { status: 'partial' } } };
  const boundIntegrity = createReportIntegrity(report, {
    ...binding,
    displayName: 'fixture.zip'
  }, key);

  assert.equal(verifyReportIntegrity(report, {
    ...binding,
    scanId: '223e4567-e89b-42d3-a456-426614174000',
    displayName: 'fixture.zip'
  }, boundIntegrity, key), false);
  assert.equal(verifyReportIntegrity(report, {
    ...binding,
    displayName: 'other.zip'
  }, boundIntegrity, key), false);
});
