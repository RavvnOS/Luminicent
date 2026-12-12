import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareParityReports } from './parityComparator.js';

const baseReport = () => ({
  schemaVersion: '2.0.0',
  score: 80,
  status: 'PARTIALLY_COMPLETE',
  findings: [{
    findingFingerprint: 'sink-v1:src/app.js:sql_injection_pattern_search:SQL001:10:20',
    ruleId: 'SQL001',
    checkId: 'sql_injection_pattern_search',
    category: 'injection',
    severity: 'high',
    file: 'src/app.js',
    line: 3,
    evidence: 'db.query(req.query.sql)',
    sourceSpan: { start: 10, end: 20 }
  }],
  risk: { score: 75, level: 'high', totalImpact: 75 },
  scan: {
    coverage: {
      status: 'partial',
      inventory: { filesInspected: 3, unsupportedFiles: 1 }
    },
    checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }]
  },
  limitations: ['Static-only analysis'],
  dependencyAnalysis: { source: 'OSV', inventory: { packageCount: 1 } }
});

const reportWithTaintTrace = () => {
  const report = baseReport();
  report.findings[0].source = 'req.query.id';
  report.findings[0].sink = {
    expression: 'db.query(value)',
    file: 'src/db.js',
    line: 9
  };
  report.findings[0].taintTrace = {
    source: { expression: 'req.query.id', file: 'src/request.js', line: 1 },
    sink: { expression: 'db.query(value)', file: 'src/db.js', line: 9 },
    steps: [
      { kind: 'source', file: 'src/request.js', line: 1 },
      { kind: 'sink', file: 'src/db.js', line: 9 }
    ],
    sanitizers: [{ name: 'encode', file: 'src/encode.js', line: 4 }],
    sanitized: false
  };
  return report;
};

test('parity comparator normalizes only approved non-semantic acquisition fields', () => {
  const zip = baseReport();
  const github = baseReport();
  zip.generatedAt = '2026-01-01T00:00:00.000Z';
  github.generatedAt = '2026-02-02T00:00:00.000Z';
  zip.reportId = 'zip-id';
  github.reportId = 'github-id';
  zip.scanId = 'zip-scan';
  github.scanId = 'github-scan';
  zip.sessionId = 'zip-session';
  github.sessionId = 'github-session';
  zip.repositoryId = 'zip-repository';
  github.repositoryId = 'github-repository';
  zip.timestamp = '2026-01-01T00:00:00.000Z';
  github.timestamp = '2026-02-02T00:00:00.000Z';
  zip.source = 'zip';
  github.source = 'github';
  zip.acquisition = {
    source: 'zip',
    archivePath: '/tmp/zip',
    validation: { safeExtraction: true, entriesVerified: 3 }
  };
  github.acquisition = {
    source: 'github',
    archivePath: '/tmp/github',
    validation: { safeExtraction: true, entriesVerified: 3 }
  };
  const result = compareParityReports(zip, github, 'allowlisted');
  assert.equal(result.passed, true);
  assert.deepEqual(result.failures, []);
});

test('parity comparator preserves non-transport report source metadata', () => {
  const zip = baseReport();
  const github = baseReport();
  zip.source = 'req.query.value';
  github.source = 'repository manifest';

  const result = compareParityReports(zip, github, 'source-metadata');

  assert.equal(result.passed, false);
  assert.ok(result.failures.some((failure) => failure.paths?.includes('source')));
  assert.equal(JSON.stringify(result.failures).includes('req.query.value'), false);
  assert.equal(JSON.stringify(result.failures).includes('repository manifest'), false);
});

test('parity comparator normalizes valid dependency query timestamps only', () => {
  const zip = baseReport();
  const github = baseReport();
  zip.dependencyAnalysis.queriedAt = '2026-01-01T00:00:00.000Z';
  github.dependencyAnalysis.queriedAt = '2026-01-02T12:34:56.000Z';

  assert.equal(compareParityReports(zip, github, 'dependency-query-time').passed, true);

  github.dependencyAnalysis.queriedAt = 'not-a-timestamp';
  const invalidTimestamp = compareParityReports(zip, github, 'invalid-query-time');
  assert.equal(invalidTimestamp.passed, false);
  assert.ok(invalidTimestamp.failures.some((failure) =>
    failure.paths?.includes('dependencyAnalysis.queriedAt')
  ));
});

test('acquisition validation differences are comparison-significant and report safe paths', () => {
  const zip = baseReport();
  const github = baseReport();
  zip.acquisition = {
    source: 'zip',
    archivePath: '/tmp/zip',
    validation: { safeExtraction: true, entriesVerified: 3 }
  };
  github.acquisition = {
    source: 'github',
    archivePath: '/tmp/github',
    validation: { safeExtraction: false, entriesVerified: 3 }
  };

  const result = compareParityReports(zip, github, 'acquisition-validation');
  assert.equal(result.passed, false);
  const mismatch = result.failures.find((failure) => failure.code === 'SECURITY_CONTENT_MISMATCH');
  assert.ok(mismatch);
  assert.ok(mismatch.paths.includes('acquisition.validation.safeExtraction'));
  assert.doesNotMatch(JSON.stringify(result.failures), /\/tmp\/zip|\/tmp\/github/);
});

test('parity diagnostics identify report-level risk and coverage paths without values', () => {
  const mutations = [
    ['risk.score', (report) => { report.risk.score = 12; }, 'risk.score'],
    ['coverage.status', (report) => { report.scan.coverage.status = 'completed'; }, 'scan.coverage.status']
  ];
  for (const [fixture, mutate, expectedPath] of mutations) {
    const zip = baseReport();
    const github = baseReport();
    mutate(github);
    const result = compareParityReports(zip, github, fixture);
    const mismatch = result.failures.find((failure) => failure.code === 'SECURITY_CONTENT_MISMATCH');
    assert.ok(mismatch);
    assert.ok(mismatch.paths.includes(expectedPath), `${fixture} should report ${expectedPath}`);
    assert.doesNotMatch(JSON.stringify(result.failures), /zip-secret|github-secret/);
  }
});

test('parity diagnostics stay bounded for reports with many differences', () => {
  const zip = baseReport();
  const github = baseReport();
  for (let index = 0; index < 40; index += 1) {
    zip[`integrityField${index}`] = `zip-secret-${index}`;
    github[`integrityField${index}`] = `github-secret-${index}`;
  }
  const result = compareParityReports(zip, github, 'bounded-diagnostics');
  const mismatch = result.failures.find((failure) => failure.code === 'SECURITY_CONTENT_MISMATCH');
  assert.ok(mismatch);
  assert.equal(mismatch.paths.length, 25);
  assert.equal(mismatch.truncated, true);
  assert.doesNotMatch(JSON.stringify(result.failures), /zip-secret|github-secret/);
});

test('normalizes object key order but preserves nested provenance and array order', () => {
  const zip = reportWithTaintTrace();
  const github = JSON.parse(JSON.stringify(zip));
  github.findings[0] = Object.fromEntries(Object.entries(github.findings[0]).reverse());
  github.findings[0].taintTrace = Object.fromEntries(
    Object.entries(github.findings[0].taintTrace).reverse()
  );
  const keyOrderResult = compareParityReports(zip, github, 'key-order');
  assert.equal(keyOrderResult.passed, true);
  assert.deepEqual(keyOrderResult, compareParityReports(zip, github, 'key-order'));

  github.findings[0].taintTrace.source = {
    line: 1,
    file: 'src/request.js',
    expression: 'constant.value'
  };
  assert.equal(compareParityReports(zip, github, 'nested-source').passed, false);

  const reordered = JSON.parse(JSON.stringify(zip));
  reordered.findings[0].taintTrace.steps.reverse();
  assert.equal(compareParityReports(zip, reordered, 'ordered-trace').passed, false);

  const differentDependencySource = JSON.parse(JSON.stringify(zip));
  differentDependencySource.dependencyAnalysis.source = 'unverified-provider';
  assert.equal(compareParityReports(zip, differentDependencySource, 'nested-dependency-source').passed, false);
});

test('reproduces the source-expression and reversed-trace false-parity regression', () => {
  const zip = reportWithTaintTrace();
  const github = JSON.parse(JSON.stringify(zip));
  github.findings[0].source = 'constant.value';
  github.findings[0].taintTrace.source.expression = 'constant.value';
  github.findings[0].taintTrace.steps.reverse();

  const result = compareParityReports(zip, github, 'audit-regression');
  assert.equal(result.passed, false);
  assert.ok(result.failures.some((failure) => failure.code === 'MISMATCHED_FINDING'));
});

test('rejects security-relevant finding mutations including source, sink, trace, and provenance', async (t) => {
  const mutations = [
    ['source expression', (finding) => { finding.taintTrace.source.expression = 'request.body.id'; }],
    ['source file', (finding) => { finding.taintTrace.source.file = 'src/other.js'; }],
    ['source line', (finding) => { finding.taintTrace.source.line = 2; }],
    ['sink expression', (finding) => { finding.sink.expression = 'other.call(value)'; }],
    ['sink file', (finding) => { finding.taintTrace.sink.file = 'src/other-db.js'; }],
    ['sink line', (finding) => { finding.taintTrace.sink.line = 10; }],
    ['trace step removed', (finding) => { finding.taintTrace.steps.pop(); }],
    ['sanitizer added', (finding) => { finding.taintTrace.sanitizers.push({ name: 'escape', file: 'src/sanitize.js', line: 4 }); }],
    ['sanitizer removed', (finding) => { finding.taintTrace.sanitizers.pop(); }],
    ['evidence', (finding) => { finding.evidence = 'different evidence'; }],
    ['fingerprint', (finding) => { finding.findingFingerprint = 'changed-fingerprint'; }],
    ['rule identifier', (finding) => { finding.ruleId = 'OTHER-RULE'; }],
    ['severity', (finding) => { finding.severity = 'critical'; }],
    ['confidence', (finding) => { finding.confidence = 'low'; }],
    ['nested security metadata', (finding) => { finding.provenance = { verifiedSource: false }; }]
  ];

  for (const [name, mutate] of mutations) {
    await t.test(name, () => {
      const zip = reportWithTaintTrace();
      const github = reportWithTaintTrace();
      mutate(github.findings[0]);
      const result = compareParityReports(zip, github, name);
      assert.equal(result.passed, false);
      assert.doesNotMatch(JSON.stringify(result.failures), /req\.body\.id|different evidence|db\.query\(value\)/);
    });
  }
});

test('parity comparator catches findings, severity, category, fingerprint, evidence, location, and duplicates', async (t) => {
  const mutations = [
    ['missing finding', (zip, github) => { github.findings = []; }],
    ['extra finding', (zip, github) => { github.findings.push({ ...baseReport().findings[0], findingFingerprint: 'extra' }); }],
    ['severity', (zip, github) => { github.findings[0].severity = 'low'; }],
    ['category', (zip, github) => { github.findings[0].category = 'different'; }],
    ['fingerprint', (zip, github) => { github.findings[0].findingFingerprint = 'changed'; }],
    ['evidence', (zip, github) => { github.findings[0].evidence = 'different'; }],
    ['location', (zip, github) => { github.findings[0].line = 999; }],
    ['duplicate', (zip, github) => { github.findings.push({ ...github.findings[0] }); }]
  ];
  for (const [name, mutate] of mutations) {
    await t.test(name, () => {
      const zip = baseReport();
      const github = baseReport();
      mutate(zip, github);
      assert.equal(compareParityReports(zip, github, name).passed, false);
    });
  }
});

test('parity comparator catches risk, coverage, inventory, limitation, dependency, and unknown field changes', () => {
  const mutations = [
    (report) => { report.risk.score = 20; },
    (report) => { report.risk.level = 'low'; },
    (report) => { report.scan.checks[0].status = 'failed'; },
    (report) => { report.scan.coverage.inventory.filesInspected = 1; },
    (report) => { report.limitations.push('Additional limitation'); },
    (report) => { report.dependencyAnalysis.inventory.packageCount = 2; },
    (report) => { report.unexpectedSecurityField = true; }
  ];
  for (const mutate of mutations) {
    const zip = baseReport();
    const github = baseReport();
    mutate(github);
    assert.equal(compareParityReports(zip, github, 'mutation').passed, false);
  }
});

test('parity comparator safely rejects malformed, empty, and incomplete reports', () => {
  assert.equal(compareParityReports(null, baseReport()).passed, false);
  assert.equal(compareParityReports({}, {}).passed, false);
  const zip = baseReport();
  const github = baseReport();
  delete github.findings;
  delete github.issues;
  assert.equal(compareParityReports(zip, github, 'incomplete').passed, false);
});
