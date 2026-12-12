import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import express from 'express';
import { createInMemorySessionRegistry } from '../utils/accessControl.js';
import { deflateRawSync } from 'node:zlib';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createUploadRouter, isValidStaticReport, UPLOAD_LIMITS } from './upload.js';
import { analyzeProduction } from '../utils/productionAnalyzer.js';
import { scanWorker } from '../utils/scanWorker.js';
import {
  calculateProjectRisk,
  calculateProjectRiskWithFindingContributions
} from '../utils/riskPrioritizationEngine.js';
import { createInMemoryReportStore } from '../test-utils/reportStore.js';
import { deriveReportIntegrityKey } from '../utils/reportIntegrity.js';

const crcTable = Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let bit = 0; bit < 8; bit += 1) {
    crc = (crc & 1) ? (0xEDB88320 ^ (crc >>> 1)) : (crc >>> 1);
  }
  return crc >>> 0;
});

const crc32 = (buffer) => {
  let crc = 0xFFFFFFFF;
  for (const byte of buffer) {
    crc = crcTable[(crc ^ byte) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
};

const makeZip = (files) => {
  const localRecords = [];
  const centralRecords = [];
  let localOffset = 0;

  for (const file of files) {
    const name = Buffer.from(file.name);
    const data = Buffer.from(file.data ?? '');
    const compressed = deflateRawSync(data);
    const checksum = crc32(data);
    const declaredSize = file.declaredSize ?? data.length;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034B50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(declaredSize, 22);
    local.writeUInt16LE(name.length, 26);
    localRecords.push(local, name, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014B50, 0);
    central.writeUInt16LE(0x0314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(declaredSize, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(
      file.externalAttributes ??
        (file.name.endsWith('/') ? 0x41ED0010 : 0x81A40000),
      38
    );
    central.writeUInt32LE(localOffset, 42);
    centralRecords.push(central, name);
    localOffset += local.length + name.length + compressed.length;
  }

  const centralDirectory = Buffer.concat(centralRecords);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054B50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralDirectory.length, 12);
  end.writeUInt32LE(localOffset, 16);
  return Buffer.concat([...localRecords, centralDirectory, end]);
};

const CSRF_TOKEN = Buffer.alloc(32, 1).toString('base64url');
const REPORT_INTEGRITY_KEY = deriveReportIntegrityKey(
  Buffer.from('upload-report-integrity-test-secret-32').toString('base64url')
);
const RISK_CANONICALIZATION_VECTORS = JSON.parse(fs.readFileSync(
  new URL('../test-utils/riskCanonicalization.vectors.json', import.meta.url),
  'utf8'
));

const startUploadServer = async (testContext, archiveLimits = UPLOAD_LIMITS, options = {}) => {
  const uploadsRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-upload-test-'));
  const sessionRegistry = createInMemorySessionRegistry();
  const reportStore = options.reportStore === false
    ? null
    : options.reportStore || createInMemoryReportStore();
  let identity = Object.hasOwn(options, 'identity')
    ? options.identity
    : { id: 12345, accessToken: 'server-side-test-token' };
  const app = express();
  app.locals.browserAllowedOrigins = ['http://localhost:5173'];
  app.use((req, _res, next) => {
    req.session = identity ? {
      githubAuth: identity,
      luminicentCsrfToken: CSRF_TOKEN
    } : {};
    if (req.get('x-test-unauthenticated') === 'true') req.session = {};
    req.orchestrator = {
      emitStatus() {},
      emit() {},
      isExecutionEnabled: () => options.executionEnabled !== false,
      async buildImage() {},
      async runContainer() { return {}; },
      async streamLogs() {},
      async cleanup() {},
      ...options.orchestrator
    };
    next();
  });
  app.use('/api', createUploadRouter({
    uploadsRoot,
    archiveLimits,
    logger: options.logger || { warn() {}, error() {} },
    sessionRegistry: options.sessionRegistry === false ? null : sessionRegistry,
    reportStore,
    analyzer: options.analyzer || analyzeProduction,
    analyzerDependencies: options.analyzerDependencies,
    reportIntegrityKey: REPORT_INTEGRITY_KEY,
    uploadParser: options.uploadParser
  }));
  app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Malformed JSON request' });
      return;
    }
    res.status(500).json({ error: 'Internal server error' });
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  testContext.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    sessionRegistry.close();
    fs.rmSync(uploadsRoot, { recursive: true, force: true });
  });

  const createSession = async (authorized = true, body) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/sessions`, {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': CSRF_TOKEN,
        ...(!authorized ? { 'X-Test-Unauthenticated': 'true' } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) })
    });
    return response;
  };
  const uploadWithSession = async (contents, session, signal, authorized = true, fields = {}) => {
    const form = new FormData();
    form.append('file', new Blob([contents], { type: 'application/zip' }), 'project.zip');
    for (const [name, value] of Object.entries(fields)) {
      form.append(name, String(value));
    }
    return fetch(`http://127.0.0.1:${server.address().port}/api/upload`, {
      method: 'POST',
      body: form,
      signal,
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': CSRF_TOKEN,
        ...(!authorized ? { 'X-Test-Unauthenticated': 'true' } : {}),
        ...(session ? {
          'X-Luminicent-Session-Id': session.sessionId,
          'X-Luminicent-Session-Token': session.sessionToken
        } : {})
      }
    });
  };
  const cleanupWithSession = (session, authorized = true) => fetch(
    `http://127.0.0.1:${server.address().port}/api/cleanup`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': CSRF_TOKEN,
        ...(!authorized ? { 'X-Test-Unauthenticated': 'true' } : {})
      },
      body: JSON.stringify(session)
    }
  );
  const reportRequest = (method, endpoint, authorized = true) => fetch(
    `http://127.0.0.1:${server.address().port}${endpoint}`,
    {
      method,
      headers: {
        Origin: 'http://localhost:5173',
        'X-Luminicent-CSRF': CSRF_TOKEN,
        ...(!authorized ? { 'X-Test-Unauthenticated': 'true' } : {}),
        ...(method === 'DELETE' ? { 'Content-Type': 'application/json' } : {})
      }
    }
  );

  return {
    uploadsRoot,
    port: server.address().port,
    sessionRegistry,
    reportStore,
    createSession,
    cleanupWithSession,
    reportRequest,
    uploadWithSession,
    setIdentity(value) { identity = value; },
    setIdentity(value) { identity = value; },
    upload: async (contents, signal) => {
      const sessionResponse = await createSession();
      assert.equal(sessionResponse.status, 201);
      return uploadWithSession(contents, await sessionResponse.json(), signal);
    }
  };
};

const assertRejectedAndClean = async (server, archive, expectedStatus, expectedMessage) => {
  const response = await server.upload(archive);
  assert.equal(response.status, expectedStatus);
  assert.deepEqual(await response.json(), { error: expectedMessage });
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
};

const restrictedMessage = 'Invalid or unsupported ZIP archive';
const limitMessage = 'Archive exceeds resource limits';

const V2_CHECKS = [
  ['dockerfile_presence', 'configuration', 'Configuration analysis'],
  ['dockerfile_configuration', 'configuration', 'Configuration analysis'],
  ['dockerignore_configuration', 'configuration', 'Configuration analysis'],
  ['environment_configuration', 'configuration', 'Configuration analysis'],
  ['image_metadata', 'container_metadata', 'Container metadata'],
  ['runtime_inspection', 'runtime_inspection', 'Runtime inspection'],
  ['secret_pattern_search', 'credential_indicators', 'Credential indicators'],
  ['sql_injection_pattern_search', 'injection_indicators', 'Injection indicators'],
  ['os_command_injection_pattern_search', 'injection_indicators', 'Injection indicators'],
  ['path_traversal_pattern_search', 'path_traversal', 'Path traversal'],
  ['ssrf_pattern_search', 'server_side_request_forgery', 'Server-side request forgery'],
  ['insecure_redirect_pattern_search', 'open_redirect', 'Open redirect'],
  ['server_side_template_injection_pattern_search', 'server_side_template_injection', 'Server-side template injection'],
  ['unsafe_html_output_pattern_search', 'cross_site_scripting', 'Cross-site scripting'],
  ['unsafe_deserialization_pattern_search', 'deserialization_indicators', 'Deserialization indicators'],
  ['weak_cryptography_pattern_search', 'weak_cryptography', 'Weak cryptography'],
  ['prototype_pollution_pattern_search', 'prototype_pollution', 'Prototype pollution'],
  ['dynamic_code_execution_pattern_search', 'dynamic_execution_indicators', 'Dynamic execution indicators'],
  ['insecure_transport_configuration', 'configuration', 'Configuration analysis'],
  ['dangerous_application_configuration', 'configuration', 'Configuration analysis'],
  ['infrastructure_configuration_analysis', 'configuration', 'Configuration analysis'],
  ['project_structure', 'project_structure', 'Project structure'],
  ['owasp_top_10', 'application_security', 'Application security assessment'],
  ['dynamic_vulnerability_testing', 'dynamic_testing', 'Dynamic testing'],
  ['dependency_vulnerability_analysis', 'dependency_analysis', 'Dependency analysis'],
  ['exploit_verification', 'exploit_verification', 'Exploit verification']
];

const makeValidStaticReport = ({ statusOverrides = {}, omitCheckIds = [] } = {}) => {
  const fileAnalysisCheckIds = new Set([
    'secret_pattern_search',
    'sql_injection_pattern_search',
    'os_command_injection_pattern_search',
    'path_traversal_pattern_search',
    'ssrf_pattern_search',
    'insecure_redirect_pattern_search',
    'server_side_template_injection_pattern_search',
    'unsafe_html_output_pattern_search',
    'unsafe_deserialization_pattern_search',
    'weak_cryptography_pattern_search',
    'prototype_pollution_pattern_search',
    'dynamic_code_execution_pattern_search',
    'insecure_transport_configuration',
    'dangerous_application_configuration',
    'infrastructure_configuration_analysis'
  ]);
  const defaultStatuses = {
    image_metadata: 'skipped',
    runtime_inspection: 'skipped',
    path_traversal_pattern_search: 'partial',
    ssrf_pattern_search: 'partial',
    unsafe_html_output_pattern_search: 'partial',
    weak_cryptography_pattern_search: 'partial',
    prototype_pollution_pattern_search: 'partial',
    infrastructure_configuration_analysis: 'skipped',
    owasp_top_10: 'unsupported',
    dynamic_vulnerability_testing: 'unsupported',
    exploit_verification: 'unsupported'
  };
  const checks = V2_CHECKS
    .filter(([id]) => !omitCheckIds.includes(id))
    .map(([id, category, categoryName]) => {
      const status = statusOverrides[id] || defaultStatuses[id] || 'completed';
      const reason = status === 'completed'
        ? undefined
        : {
            code: statusOverrides[id] ? 'test_status_override' :
              id === 'image_metadata' ? 'static_only_scope' :
                id === 'runtime_inspection' ? 'no_container_provided' :
                  id === 'insecure_redirect_pattern_search'
                    ? 'no_supported_source_files' :
                  id === 'server_side_template_injection_pattern_search'
                    ? 'no_supported_template_source_files' :
                  ['path_traversal_pattern_search', 'ssrf_pattern_search',
                    'unsafe_html_output_pattern_search', 'weak_cryptography_pattern_search',
                    'prototype_pollution_pattern_search'].includes(id)
                    ? 'no_supported_javascript_sources' :
                  id === 'infrastructure_configuration_analysis' ? 'no_supported_infrastructure_files' :
                    'not_implemented',
            message: `The ${id} check is not completed in this fixture.`
          };
      return {
        id,
        name: id,
        category,
        categoryName,
        status,
        scope: 'Static analysis fixture scope.',
        explanation: 'Describes the fixture check coverage.',
        findingCount: 0,
        evidence: fileAnalysisCheckIds.has(id) ? {
          filesInspected: 1,
          filesAnalyzed: 1,
          filesSkipped: 0,
          unsupportedFiles: 0,
          binaryFiles: 0,
          failedReads: 0,
          unreadableFiles: 0,
          unsupportedEncodings: 0,
          entriesInspected: 1,
          projectFilesInspected: 1,
          projectFilesSkipped: 0,
          projectUnsupportedFiles: 0,
          projectBinaryFiles: 0
        } : {},
        ...(reason ? { reason } : {})
      };
    });
  const coverageComplete = checks.every((check) => check.status === 'completed');
  const statusCounts = {
    completed: 0,
    partial: 0,
    skipped: 0,
    unsupported: 0,
    failed: 0
  };
  for (const check of checks) statusCounts[check.status] += 1;
  const categoriesById = new Map();
  for (const check of checks) {
    const category = categoriesById.get(check.category) || {
      id: check.category,
      name: check.categoryName,
      status: check.status,
      checks: [],
      findingCount: 0,
      reasons: []
    };
    category.checks.push(check.id);
    if (check.reason && !category.reasons.some((reason) => reason.code === check.reason.code)) {
      category.reasons.push(check.reason);
    }
    categoriesById.set(check.category, category);
  }
  const priority = ['failed', 'partial', 'unsupported', 'skipped', 'completed'];
  const categories = [...categoriesById.values()].map((category) => {
    category.status = priority.find((status) =>
      category.checks.some((id) => checks.find((check) => check.id === id).status === status)
    );
    return category;
  });
  const riskSummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    total: 0
  };
  return {
    score: 100,
    status: coverageComplete ? 'Excellent' : 'Needs Review',
    summary: { ...riskSummary },
    issues: [],
    scan: {
      status: coverageComplete ? 'completed' : 'partial',
      findingCount: 0,
      findingsDetected: false,
      coverage: {
        status: coverageComplete ? 'completed' : 'partial',
        checkCount: checks.length,
        counts: statusCounts,
        inventory: {
          filesInspected: 1,
          filesSkipped: 0,
          unreadableFiles: 0,
          unsupportedEncodings: 0,
          unsupportedFiles: 0,
          binaryFiles: 0,
          excludedFilesByPolicy: 0,
          excludedDirectoriesByPolicy: 0
        },
        categories
      },
      assessment: 'This fixture has static analysis coverage only.',
      checks
    },
    risk: {
      score: 0,
      level: coverageComplete ? 'Minimal' : 'Indeterminate',
      securityScore: 100,
      totalImpact: 0,
      formula: 'R = 100 * (1 - exp(-totalImpact / 30))',
      calibrationConstant: 30,
      summary: { ...riskSummary },
      rationale: coverageComplete
        ? 'No security findings were detected in any completed checks across all analyzed project files and manifests.'
        : 'No security findings were identified in the completed checks, but scan coverage is incomplete; overall project posture is indeterminate.'
    },
    schemaVersion: '2.0.0',
    findings: [],
    limitations: ['Static analysis does not evaluate runtime behavior.']
  };
};

const makeReportWithFinding = (findingOverrides = {}) => {
  const result = calculateProjectRisk([{
    checkId: 'sql_injection_pattern_search',
    category: 'injection',
    title: 'Potential SQL injection',
    description: 'Dynamic SQL construction was detected.',
    severity: 'High',
    confidence: 'High',
    cwe: ['CWE-89'],
    evidence: 'query = "SELECT * FROM users WHERE id=" + userId',
    file: 'src/db.js',
    line: 12,
    remediation: 'Use parameterized queries.',
    recommendation: 'Use parameterized queries.',
    origin: 'pattern_heuristic',
    ...findingOverrides
  }], { coverageComplete: false });
  const report = makeValidStaticReport();
  report.issues = result.findings;
  report.findings = result.findings;
  report.score = result.securityScore;
  report.status = result.status;
  report.summary = result.summary;
  report.scan.findingCount = result.findings.length;
  report.scan.findingsDetected = result.findings.length > 0;
  const findingCheck = report.scan.checks.find((check) =>
    check.id === result.findings[0].checkId
  );
  if (findingCheck) findingCheck.findingCount = 1;
  const findingCategory = V2_CHECKS.find(([id]) => id === result.findings[0].checkId)?.[1];
  report.scan.coverage.categories.find((category) =>
    category.id === findingCategory
  ).findingCount = 1;
  report.risk = {
    score: result.riskScore,
    level: result.riskLevel,
    securityScore: result.securityScore,
    totalImpact: result.totalImpact,
    formula: result.formula,
    calibrationConstant: result.calibrationConstant,
    summary: result.summary,
    rationale: result.rationale
  };
  return report;
};

const recalculateReportRisk = (report) => {
  const { risk, findingContributions } = calculateProjectRiskWithFindingContributions(
    report.issues,
    { coverageComplete: report.scan.status === 'completed' }
  );
  report.issues.forEach((finding, index) => {
    finding.impactWeight = findingContributions[index];
  });
  report.findings = structuredClone(report.issues);
  report.score = risk.securityScore;
  report.status = risk.status;
  report.summary = { ...risk.summary };
  report.risk = {
    score: risk.riskScore,
    level: risk.riskLevel,
    securityScore: risk.securityScore,
    totalImpact: risk.totalImpact,
    formula: risk.formula,
    calibrationConstant: risk.calibrationConstant,
    summary: { ...risk.summary },
    rationale: risk.rationale
  };
  return report;
};

test('validates a complete v2 static report and permits empty findings', () => {
  const report = makeValidStaticReport();
  assert.deepEqual(report.findings, []);
  assert.equal(isValidStaticReport(report), true);
  report.integrity = {
    version: 1,
    algorithm: 'hmac-sha256',
    digest: Buffer.alloc(32).toString('base64url')
  };
  assert.equal(isValidStaticReport(report), false);
});

test('normalizes analyzer risk labels and rejects noncanonical report metadata', () => {
  for (const vector of RISK_CANONICALIZATION_VECTORS) {
    const report = makeReportWithFinding({
      category: vector.category,
      severity: vector.severity,
      confidence: vector.confidence
    });
    assert.equal(isValidStaticReport(report), vector.accepted, vector.name);
    assert.equal(report.issues[0].category, vector.expectedCategory, vector.name);
    assert.equal(report.issues[0].severity, vector.expectedSeverity, vector.name);
    assert.equal(report.issues[0].confidence, vector.expectedConfidence, vector.name);

    for (const [field, rawValue, canonicalValue] of [
      ['category', vector.category, vector.expectedCategory],
      ['severity', vector.severity, vector.expectedSeverity],
      ['confidence', vector.confidence, vector.expectedConfidence]
    ]) {
      if (rawValue === canonicalValue) continue;
      const noncanonical = structuredClone(report);
      noncanonical.issues[0][field] = rawValue;
      noncanonical.findings[0][field] = rawValue;
      assert.equal(isValidStaticReport(noncanonical), false, `${vector.name}: raw ${field}`);
    }
  }

});

test('rejects reports missing required core properties', () => {
  for (const property of ['score', 'status', 'issues', 'scan']) {
    const report = makeValidStaticReport();
    delete report[property];
    assert.equal(isValidStaticReport(report), false, `accepted report missing ${property}`);
  }
});

test('rejects v2 reports that omit emitted checks or overstate static-only coverage', () => {
  const missingCheck = makeValidStaticReport({ omitCheckIds: ['dynamic_vulnerability_testing'] });
  assert.equal(isValidStaticReport(missingCheck), false);

  for (const id of [
    'image_metadata',
    'runtime_inspection',
    'owasp_top_10',
    'dynamic_vulnerability_testing',
    'exploit_verification'
  ]) {
    const report = makeValidStaticReport({ statusOverrides: { [id]: 'completed' } });
    assert.equal(isValidStaticReport(report), false, `accepted completed ${id}`);
  }
});

test('preserves legacy reports without a versioned check inventory', () => {
  const report = makeValidStaticReport({ omitCheckIds: ['dynamic_vulnerability_testing'] });
  delete report.schemaVersion;
  assert.equal(isValidStaticReport(report), true);
});

test('validates optional sections after category validation has completed', () => {
  let schemaVersionRead = false;
  const report = new Proxy(makeValidStaticReport(), {
    get(target, property, receiver) {
      if (property === 'schemaVersion') {
        schemaVersionRead = true;
        return '9.9.9';
      }
      return Reflect.get(target, property, receiver);
    }
  });

  assert.equal(isValidStaticReport(report), false);
  assert.equal(schemaVersionRead, true);
});

test('rejects unsupported schema versions and invalid optional-section types', () => {
  for (const [property, value] of [
    ['schemaVersion', '9.9.9'],
    ['schemaVersion', null],
    ['risk', []],
    ['findings', {}],
    ['limitations', 'not an array']
  ]) {
    const report = makeValidStaticReport();
    report[property] = value;
    assert.equal(isValidStaticReport(report), false, `accepted invalid ${property}`);
  }
});

test('rejects malformed or internally inconsistent risk objects', () => {
  const mutations = [
    (risk) => { risk.score = '0'; },
    (risk) => { risk.level = 'Unknown'; },
    (risk) => { risk.securityScore = 99; },
    (risk) => { risk.summary.total = 1; },
    (risk) => { risk.formula = 'custom'; },
    (risk) => { risk.calibrationConstant = 0; },
    (risk) => { risk.totalImpact = 30; }
  ];
  for (const mutate of mutations) {
    const report = makeValidStaticReport();
    mutate(report.risk);
    assert.equal(isValidStaticReport(report), false);
  }
});

test('requires complete risk metadata and rejects invalid numeric values', () => {
  const missingRisk = makeValidStaticReport();
  delete missingRisk.risk;
  assert.equal(isValidStaticReport(missingRisk), false);

  for (const property of [
    'score',
    'level',
    'securityScore',
    'totalImpact',
    'formula',
    'calibrationConstant',
    'summary',
    'rationale'
  ]) {
    const report = makeValidStaticReport();
    delete report.risk[property];
    assert.equal(isValidStaticReport(report), false, `accepted risk without ${property}`);
  }

  for (const [property, value] of [
    ['score', Number.NaN],
    ['score', Number.POSITIVE_INFINITY],
    ['score', -1],
    ['score', 101],
    ['securityScore', Number.NaN],
    ['securityScore', Number.NEGATIVE_INFINITY],
    ['totalImpact', Number.NaN],
    ['totalImpact', Number.POSITIVE_INFINITY],
    ['totalImpact', -1]
  ]) {
    const report = makeValidStaticReport();
    report.risk[property] = value;
    assert.equal(isValidStaticReport(report), false, `accepted invalid risk ${property}`);
  }

  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, -1, 101]) {
    const report = makeValidStaticReport();
    report.score = value;
    assert.equal(isValidStaticReport(report), false, `accepted invalid report score ${value}`);
  }

  const unexpectedRiskMetadata = makeValidStaticReport();
  unexpectedRiskMetadata.risk.providerScore = 100;
  assert.equal(isValidStaticReport(unexpectedRiskMetadata), false);
});

test('recomputes posture from findings and coverage instead of trusting risk metadata', () => {
  const forgedFindingRisk = makeReportWithFinding();
  Object.assign(forgedFindingRisk.risk, {
    score: 0,
    level: 'Indeterminate',
    securityScore: 100,
    totalImpact: 0
  });
  forgedFindingRisk.score = 100;
  forgedFindingRisk.status = 'Needs Review';
  assert.equal(isValidStaticReport(forgedFindingRisk), false);

  const inconsistentCoverage = makeValidStaticReport({
    statusOverrides: { sql_injection_pattern_search: 'partial' }
  });
  inconsistentCoverage.status = 'Excellent';
  assert.equal(isValidStaticReport(inconsistentCoverage), false);

  const inconsistentSummary = makeReportWithFinding();
  inconsistentSummary.risk.summary.high = 0;
  assert.equal(isValidStaticReport(inconsistentSummary), false);
});

test('rejects malformed findings and findings that differ from issues', () => {
  for (const makeInvalid of [
    (report) => { report.issues = [null]; },
    (report) => { report.issues = [{ severity: 'Critical', title: 'Finding', description: 'Issue' }]; },
    (report) => { report.findings = [null]; },
    (report) => { report.findings = [{ severity: 'Critical', title: 'Finding', description: 'Issue' }]; }
  ]) {
    const report = makeValidStaticReport();
    makeInvalid(report);
    assert.equal(isValidStaticReport(report), false);
  }
});

test('accepts normalized non-empty findings and rejects duplicate analyzer fingerprints', () => {
  const report = makeReportWithFinding();
  assert.equal(isValidStaticReport(report), true);

  const duplicate = { ...report.issues[0] };
  report.issues = [...report.issues, duplicate];
  report.findings = [...report.findings, duplicate];
  report.scan.findingCount = 2;
  report.scan.checks.find((check) => check.id === 'sql_injection_pattern_search').findingCount = 2;
  report.scan.coverage.categories.find((category) =>
    category.id === 'injection_indicators'
  ).findingCount = 2;
  report.risk.summary = { ...report.risk.summary, high: 2, total: 2 };
  report.summary = { ...report.summary, high: 2, total: 2 };

  assert.equal(isValidStaticReport(report), false);
});

test('validates each finding impact contribution against the risk engine', () => {
  const validAnalyzerReport = makeReportWithFinding();
  assert.equal(isValidStaticReport(validAnalyzerReport), true);

  const invalidContributions = [
    (finding) => { finding.impactWeight = 999999; },
    (finding) => { finding.impactWeight = -1; },
    (finding) => { finding.impactWeight = Number.POSITIVE_INFINITY; },
    (finding) => { delete finding.impactWeight; },
    (finding) => { finding.impactWeight += 0.01; }
  ];

  for (const mutate of invalidContributions) {
    const report = makeReportWithFinding();
    mutate(report.issues[0]);
    if (report.findings && report.findings !== report.issues) mutate(report.findings[0]);
    assert.equal(isValidStaticReport(report), false);
  }

  assert.equal(isValidStaticReport(makeValidStaticReport()), true);
});

test('risk engine contribution mapping is stable across input order for tied findings', () => {
  const findings = [
    {
      findingFingerprint: 'risk-tie-b',
      ruleId: 'LUM-RISK-TIE',
      checkId: 'sql_injection_pattern_search',
      category: 'injection',
      severity: 'High',
      confidence: 'High',
      title: 'Same finding shape',
      evidence: 'same evidence',
      file: 'src/app.js',
      line: 12
    },
    {
      findingFingerprint: 'risk-tie-a',
      ruleId: 'LUM-RISK-TIE',
      checkId: 'sql_injection_pattern_search',
      category: 'injection',
      severity: 'High',
      confidence: 'High',
      title: 'Same finding shape',
      evidence: 'same evidence',
      file: 'src/app.js',
      line: 12
    }
  ];
  const contributionsByFingerprint = (issues) => {
    const { findingContributions } = calculateProjectRiskWithFindingContributions(issues);
    return issues.map((issue, index) => [issue.findingFingerprint, findingContributions[index]])
      .sort(([left], [right]) => left.localeCompare(right));
  };

  assert.deepEqual(
    contributionsByFingerprint(findings),
    contributionsByFingerprint([...findings].reverse())
  );
  assert.deepEqual(contributionsByFingerprint(findings), [
    ['risk-tie-a', 6],
    ['risk-tie-b', 4]
  ]);
  assert.equal(calculateProjectRisk(findings).findings.length, 2);
});

test('requires finding checkIds metadata to include its primary checkId', () => {
  const report = makeReportWithFinding();
  report.issues[0].checkIds = ['dockerfile_presence'];
  assert.equal(isValidStaticReport(report), false);
});

test('validates required inventory counters and consistency while allowing extra metadata', () => {
  const invalidCases = [
    (inventory) => { inventory.filesInspected = '1'; },
    (inventory) => { inventory.filesSkipped = -1; },
    (inventory) => { inventory.unreadableFiles = 1.5; },
    (inventory) => { inventory.unsupportedEncodings = Number.NaN; },
    (inventory) => { inventory.unsupportedFiles = Number.POSITIVE_INFINITY; },
    (inventory) => { delete inventory.binaryFiles; },
    (inventory) => { inventory.filesInspected = 2; }
  ];
  for (const mutate of invalidCases) {
    const report = makeValidStaticReport();
    mutate(report.scan.coverage.inventory);
    assert.equal(isValidStaticReport(report), false);
  }

  const report = makeValidStaticReport();
  report.scan.coverage.inventory.source = 'static filesystem traversal';
  assert.equal(isValidStaticReport(report), true);
});

test('rejects malformed limitations and unexpected report values', () => {
  for (const [mutate, description] of [
    [(report) => { report.limitations = ['  ']; }, 'blank limitation'],
    [(report) => { report.scan.checks[0].status = 'ignored'; }, 'unknown check status'],
    [(report) => { report.status = 'Secure'; }, 'unknown report status'],
    [(report) => { report.scan.coverage.categories[0].status = 'ignored'; }, 'unknown category status']
  ]) {
    const report = makeValidStaticReport();
    mutate(report);
    assert.equal(isValidStaticReport(report), false, `accepted ${description}`);
  }
});

test('accepts valid partial, skipped, and unsupported coverage reports', () => {
  for (const status of ['partial', 'skipped', 'unsupported']) {
    const report = makeValidStaticReport({
      statusOverrides: { dockerfile_presence: status }
    });
    assert.equal(isValidStaticReport(report), true, `rejected ${status} coverage`);
  }
});

test('keeps schema, findings, and limitations optional when risk metadata remains complete', () => {
  const report = makeValidStaticReport();
  delete report.schemaVersion;
  delete report.findings;
  delete report.limitations;
  assert.equal(isValidStaticReport(report), true);
});

test('requires a verified browser identity to create a session or upload a project', async (t) => {
  const server = await startUploadServer(t);
  const createResponse = await server.createSession(false);
  assert.equal(createResponse.status, 401);
  assert.deepEqual(await createResponse.json(), { error: 'Authenticated user session required' });

  const uploadResponse = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    null,
    undefined,
    false
  );
  assert.equal(uploadResponse.status, 401);
  assert.deepEqual(await uploadResponse.json(), { error: 'Authenticated user session required' });
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('session capability creation is no-store and rejects missing Origin or CSRF', async (t) => {
  const server = await startUploadServer(t);
  const created = await server.createSession();
  assert.equal(created.status, 201);
  assert.equal(created.headers.get('cache-control'), 'no-store');
  const session = await created.json();
  assert.match(session.sessionId, /^[0-9a-f-]{36}$/i);
  assert.equal(Buffer.from(session.sessionToken, 'base64url').length, 32);
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), true);

  for (const headers of [
    { 'X-Luminicent-CSRF': CSRF_TOKEN },
    { Origin: 'http://attacker.example', 'X-Luminicent-CSRF': CSRF_TOKEN },
    { Origin: 'http://localhost:5173', 'X-Luminicent-CSRF': 'invalid' }
  ]) {
    const response = await fetch(`http://127.0.0.1:${server.port}/api/sessions`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(response.status, 403);
  }
  assert.equal(server.sessionRegistry.size, 1);
});

test('malformed JSON receives a safe 400 response', async (t) => {
  const server = await startUploadServer(t);
  const response = await fetch(`http://127.0.0.1:${server.port}/api/cleanup`, {
    method: 'POST',
    headers: {
      Origin: 'http://localhost:5173',
      'X-Luminicent-CSRF': CSRF_TOKEN,
      'Content-Type': 'application/json'
    },
    body: '{'
  });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Malformed JSON request' });
});

test('requires a valid server-side GitHub identity to create a session', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, { identity: { login: 'attacker' } });
  const response = await server.createSession();
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: 'Authenticated user session required' });
});

test('session creation fails closed when persistent storage is not injected', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, { sessionRegistry: false });
  const response = await server.createSession();
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: 'Persistent scan storage is unavailable' });
});

test('session creation rejects client-supplied owner and user IDs', async (t) => {
  const server = await startUploadServer(t);
  const response = await server.createSession(true, {
    ownerId: '67890',
    userId: '67890'
  });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Invalid session request' });
  assert.equal(server.sessionRegistry.size, 0);
});

test('requires a valid per-session capability before accepting an upload', async (t) => {
  const server = await startUploadServer(t);
  const sessionResponse = await server.createSession();
  const session = await sessionResponse.json();
  const denied = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    { ...session, sessionToken: 'wrong-session-capability' }
  );
  assert.equal(denied.status, 404);
  assert.deepEqual(await denied.json(), { error: 'Scan not found' });
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('a different authenticated user cannot upload or clean up another user session', async (t) => {
  let cleanupCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: { async cleanup() { cleanupCalls += 1; } }
  });
  const session = await (await server.createSession()).json();
  server.setIdentity({ id: 67890, accessToken: 'other-user-session' });
  const uploadResponse = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  const cleanupResponse = await server.cleanupWithSession(session);
  assert.equal(uploadResponse.status, 404);
  assert.deepEqual(await uploadResponse.json(), { error: 'Scan not found' });
  assert.equal(cleanupResponse.status, 404);
  assert.deepEqual(await cleanupResponse.json(), { error: 'Scan not found' });
  assert.equal(cleanupCalls, 0);
  server.setIdentity({ id: 12345, accessToken: 'owner-session' });
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), true);
});

test('unauthenticated requests cannot use an otherwise valid scan capability', async (t) => {
  let cleanupCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: { async cleanup() { cleanupCalls += 1; } }
  });
  const session = await (await server.createSession()).json();
  server.setIdentity(null);
  const uploadResponse = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  const cleanupResponse = await server.cleanupWithSession(session);
  assert.equal(uploadResponse.status, 401);
  assert.deepEqual(await uploadResponse.json(), { error: 'Authenticated user session required' });
  assert.equal(cleanupResponse.status, 401);
  assert.deepEqual(await cleanupResponse.json(), { error: 'Authenticated user session required' });
  assert.equal(cleanupCalls, 0);
  server.setIdentity({ id: 12345, accessToken: 'owner-session' });
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), true);
});

test('rejects client-supplied commands, paths, and worker settings in multipart fields', async (t) => {
  let buildCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: { async buildImage() { buildCalls += 1; } }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session,
    undefined,
    true,
    {
      command: 'arbitrary command',
      hostPath: 'C:\\private',
      privileged: true,
      workerConfig: '{"unrestricted":true}'
    }
  );
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Invalid upload' });
  assert.equal(buildCalls, 0);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('runs static security analysis and revokes its capability while execution is disabled', async (t) => {
  let buildCalls = 0;
  let runCalls = 0;
  let cleanupCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    executionEnabled: false,
    orchestrator: {
      async buildImage() { buildCalls += 1; },
      async runContainer() { runCalls += 1; },
      async cleanup() { cleanupCalls += 1; }
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.success, true);
  assert.equal(body.sessionId, session.sessionId);
  assert.match(body.reportId, /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.ok(body.report);
  assert.equal(body.message, 'Static analysis completed');
  assert.equal(buildCalls, 0);
  assert.equal(runCalls, 0);
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), false);
  const cleanupSession = await (await server.createSession()).json();
  assert.equal((await server.cleanupWithSession(cleanupSession)).status, 200);
  assert.equal(cleanupCalls, 0);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('ZIP report lifecycle is persisted, owner-scoped, listed, retrieved, and deleted', async (t) => {
  const server = await startUploadServer(t);
  const scanResponse = await server.upload(makeZip([{ name: 'package.json', data: '{}' }]));
  assert.equal(scanResponse.status, 200);
  const scan = await scanResponse.json();
  assert.match(scan.reportId, /^[0-9a-f-]{36}$/i);
  assert.equal(server.reportStore.records.has(scan.reportId), true);
  assert.ok(server.reportStore.records.get(scan.reportId).integrity);
  assert.equal(Object.hasOwn(scan.report, 'integrity'), false);

  const retrieved = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(retrieved.status, 200);
  assert.equal(retrieved.headers.get('cache-control'), 'no-store');
  const report = await retrieved.json();
  assert.equal(report.reportId, scan.reportId);
  assert.deepEqual(report.report, scan.report);
  assert.equal(Object.hasOwn(report, 'integrity'), false);
  assert.equal(Object.hasOwn(report.report, 'integrity'), false);
  assert.equal(report.metadata.source, 'upload');
  assert.equal(Object.hasOwn(report.metadata, 'ownerId'), false);

  const listed = await server.reportRequest('GET', '/api/reports?limit=10&offset=0');
  assert.equal(listed.status, 200);
  assert.equal(listed.headers.get('cache-control'), 'no-store');
  const listing = await listed.json();
  assert.equal(listing.total, 1);
  assert.deepEqual(listing.reports.map((item) => item.reportId), [scan.reportId]);
  assert.equal(Object.hasOwn(listing.reports[0], 'report'), false);

  server.setIdentity({ id: 67890, accessToken: 'other-user-token' });
  assert.equal((await server.reportRequest('GET', `/api/reports/${scan.reportId}`)).status, 404);
  const otherList = await (await server.reportRequest('GET', '/api/reports')).json();
  assert.equal(otherList.total, 0);
  assert.equal((await server.reportRequest('DELETE', `/api/reports/${scan.reportId}`)).status, 404);

  server.setIdentity(null);
  for (const [method, endpoint] of [
    ['GET', `/api/reports/${scan.reportId}`],
    ['GET', '/api/reports'],
    ['DELETE', `/api/reports/${scan.reportId}`]
  ]) {
    assert.equal((await server.reportRequest(method, endpoint, false)).status, 401);
  }

  server.setIdentity({ id: 12345, accessToken: 'server-side-test-token' });
  assert.deepEqual(await (await server.reportRequest(
    'DELETE',
    `/api/reports/${scan.reportId}`
  )).json(), { success: true, reportId: scan.reportId });
  assert.equal((await server.reportRequest('GET', `/api/reports/${scan.reportId}`)).status, 404);
  assert.equal((await (await server.reportRequest('GET', '/api/reports')).json()).total, 0);
});

test('ZIP scan persistence failures do not return a successful report', async (t) => {
  let analyzeCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    reportStore: {
      async create() {
        throw Object.assign(new Error('redis details'), { code: 'PERSISTENCE_UNAVAILABLE' });
      }
    },
    analyzer: async (...args) => {
      analyzeCalls += 1;
      return analyzeProduction(...args);
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    error: 'Persistent report storage is unavailable'
  });
  assert.equal(analyzeCalls, 1);
  assert.equal(
    server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'),
    false
  );
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('persisted reports are revalidated before retrieval and invalid pagination is rejected', async (t) => {
  const server = await startUploadServer(t);
  const scan = await (await server.upload(makeZip([
    { name: 'package.json', data: '{}' }
  ]))).json();
  const record = server.reportStore.records.get(scan.reportId);
  record.report.status = 'forged';

  const corrupted = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(corrupted.status, 500);
  assert.deepEqual(await corrupted.json(), {
    error: 'Stored report failed integrity validation'
  });
  const invalidPage = await server.reportRequest('GET', '/api/reports?limit=999');
  assert.equal(invalidPage.status, 400);
});

test('cleanup requires the matching session capability', async (t) => {
  let cleanupCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: { async cleanup() { cleanupCalls += 1; } }
  });
  const sessionA = await (await server.createSession()).json();
  const sessionB = await (await server.createSession()).json();

  const ownerOverride = await server.cleanupWithSession({
    ...sessionA,
    ownerId: '67890',
    userId: '67890'
  });
  assert.equal(ownerOverride.status, 400);
  assert.deepEqual(await ownerOverride.json(), { error: 'Invalid cleanup request' });

  const unauthorized = await server.cleanupWithSession({
    sessionId: sessionA.sessionId,
    sessionToken: sessionB.sessionToken
  });
  assert.equal(unauthorized.status, 404);
  assert.equal(cleanupCalls, 0);

  const authorized = await server.cleanupWithSession(sessionA);
  assert.equal(authorized.status, 200);
  assert.equal(cleanupCalls, 1);
});

test('real HTTP ZIP upload runs the static analyzer and returns a redacted partial report without Docker', async (t) => {
  let buildCalls = 0;
  let runCalls = 0;
  let dockerCalls = 0;
  const advisoryRequests = [];
  const osvFetch = async (url, options = {}) => {
    advisoryRequests.push({ url, body: options.body });
    if (url.endsWith('/v1/querybatch')) {
      const request = JSON.parse(options.body);
      return new Response(JSON.stringify({
        results: request.queries.map(() => ({}))
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    assert.fail(`unexpected OSV request: ${url}`);
  };
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    executionEnabled: false,
    orchestrator: {
      async buildImage() { buildCalls += 1; },
      async runContainer() { runCalls += 1; return {}; }
    },
    analyzerDependencies: {
      fetch: osvFetch,
      docker: {
        async listImages() { dockerCalls += 1; throw new Error('Docker must not be used by static analysis'); },
        getImage() { dockerCalls += 1; throw new Error('Docker must not be used by static analysis'); }
      },
      now: () => new Date('2026-10-30T00:00:00.000Z')
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([
      {
        name: 'package.json',
        data: JSON.stringify({
          name: 'harmless-fixture',
          version: '1.0.0',
          dependencies: { 'safe-placeholder-package': '1.0.0' }
        })
      },
      {
        name: 'package-lock.json',
        data: JSON.stringify({
          name: 'harmless-fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'harmless-fixture',
              version: '1.0.0',
              dependencies: { 'safe-placeholder-package': '1.0.0' }
            },
            'node_modules/safe-placeholder-package': { version: '1.0.0' }
          }
        })
      },
      {
        name: 'config/security.yml',
        data: 'tls_verify: false\nAPI_KEY: your_test_key_here\n'
      },
      {
        name: 'compose.yaml',
        data: 'services:\n  app:\n    privileged: true\n'
      },
      { name: 'README.md', data: 'Harmless static-analysis integration fixture.\n' }
    ]),
    session
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.success, true);
  assert.equal(body.sessionId, session.sessionId);
  assert.equal(body.message, 'Static analysis completed');
  assert.equal(body.report.scan.status, 'partial');
  assert.equal(body.report.scan.findingsDetected, true);
  assert.equal(body.report.scan.findingCount, body.report.issues.length);
  assert.equal(body.report.schemaVersion, '2.0.0');
  assert.ok(body.report.risk);
  assert.equal(typeof body.report.risk.score, 'number');
  assert.equal(body.report.risk.securityScore, body.report.score);
  assert.ok(Array.isArray(body.report.findings));
  assert.equal(body.report.findings.length, body.report.issues.length);
  assert.ok(Array.isArray(body.report.limitations));
  assert.equal(isValidStaticReport(body.report), true);
  const tlsFinding = body.report.issues.find((issue) => issue.checkId === 'insecure_transport_configuration');
  assert.ok(tlsFinding);
  assert.equal(tlsFinding.ruleId, 'LUM-TLS-001');
  assert.equal(tlsFinding.severity, 'High');
  assert.equal(tlsFinding.file, 'config/security.yml');
  assert.match(tlsFinding.recommendation, /Enable certificate verification/);
  const infrastructureFinding = body.report.issues.find((issue) =>
    issue.ruleId === 'LUM-IAC-COMPOSE-PRIVILEGED'
  );
  assert.equal(infrastructureFinding.file, 'compose.yaml');
  assert.equal(infrastructureFinding.line, 3);
  assert.equal(infrastructureFinding.sinkIdentityStatus, 'resolved');
  const infrastructureCheck = body.report.scan.checks.find((check) =>
    check.id === 'infrastructure_configuration_analysis'
  );
  assert.equal(infrastructureCheck.status, 'partial');
  assert.equal(infrastructureCheck.evidence.recognizedInfrastructureFiles, 1);
  assert.equal(body.report.issues.some((issue) => issue.ruleId === 'LUM-SEC-001'), false);
  assert.equal(body.report.scan.checks.find((check) => check.id === 'owasp_top_10').status, 'unsupported');
  assert.equal(body.report.scan.checks.find((check) => check.id === 'image_metadata').status, 'skipped');
  assert.equal(body.report.scan.checks.find((check) => check.id === 'dependency_vulnerability_analysis').status, 'completed');
  assert.equal(body.report.dependencyAnalysis.status, 'completed');
  assert.equal(body.report.dependencyAnalysis.packageCount, 1);
  assert.deepEqual(advisoryRequests.map(({ url }) => url), ['https://api.osv.dev/v1/querybatch']);
  assert.match(advisoryRequests[0].body, /safe-placeholder-package/);
  assert.doesNotMatch(JSON.stringify(body.report), /your_test_key_here|C:\\\\|\/tmp\/luminicent/);
  assert.equal(buildCalls, 0);
  assert.equal(runCalls, 0);
  assert.equal(dockerCalls, 0);
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('analyzes each uploaded archive independently and returns fresh session-scoped reports', async (t) => {
  let dockerCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    executionEnabled: false,
    analyzerDependencies: {
      docker: {
        async listImages() { dockerCalls += 1; throw new Error('Static analysis must not inspect Docker'); },
        getImage() { dockerCalls += 1; throw new Error('Static analysis must not inspect Docker'); }
      }
    }
  });
  const archiveA = makeZip([
    { name: 'config/security.yml', data: 'tls_verify: false\n' },
    { name: 'README.md', data: 'Harmless fixture A.\n' }
  ]);
  const archiveB = makeZip([
    { name: 'config/security.yml', data: 'tls_verify: true\n' },
    { name: 'README.md', data: 'Harmless fixture B.\n' },
    { name: 'test-only/markers.env', data: 'TEST_API_KEY=example-placeholder-value\n' },
    {
      name: 'Dockerfile',
      data: 'FROM node:20 AS build\nFROM node:20-slim\nUSER node\nHEALTHCHECK CMD true\n'
    },
    { name: '.dockerignore', data: 'node_modules\n' }
  ]);

  const sessionA = await (await server.createSession()).json();
  const responseA = await server.uploadWithSession(archiveA, sessionA);
  const resultA = await responseA.json();
  const sessionB = await (await server.createSession()).json();
  const responseB = await server.uploadWithSession(archiveB, sessionB);
  const resultB = await responseB.json();

  assert.equal(responseA.status, 200);
  assert.equal(responseB.status, 200);
  assert.equal(responseA.headers.get('cache-control'), 'no-store');
  assert.equal(responseB.headers.get('cache-control'), 'no-store');
  assert.notEqual(resultA.sessionId, resultB.sessionId);
  assert.equal(resultA.sessionId, sessionA.sessionId);
  assert.equal(resultB.sessionId, sessionB.sessionId);
  assert.notDeepEqual(resultA.report, resultB.report);

  const findingsA = resultA.report.issues.map(({ title, severity, ruleId }) => ({ title, severity, ruleId }));
  const findingsB = resultB.report.issues.map(({ title, severity, ruleId }) => ({ title, severity, ruleId }));
  assert.deepEqual(findingsA, [
    { title: 'Dockerfile Missing', severity: 'Critical', ruleId: undefined },
    { title: 'TLS certificate verification is disabled', severity: 'High', ruleId: 'LUM-TLS-001' }
  ]);
  assert.deepEqual(findingsB, []);
  assert.equal(resultA.report.scan.checks.find((check) => check.id === 'dockerfile_presence').status, 'completed');
  assert.equal(resultA.report.scan.checks.find((check) => check.id === 'dockerfile_presence').findingCount, 1);
  assert.equal(resultB.report.scan.checks.find((check) => check.id === 'dockerfile_presence').status, 'completed');
  assert.equal(resultB.report.scan.checks.find((check) => check.id === 'dockerfile_presence').findingCount, 0);
  assert.equal(resultA.report.scan.status, 'partial');
  assert.equal(resultB.report.scan.status, 'partial');
  assert.equal(resultB.report.issues.some((issue) => issue.ruleId === 'LUM-TLS-001'), false);
  assert.equal(resultB.report.issues.some((issue) => issue.ruleId === 'LUM-SEC-001'), false);
  assert.doesNotMatch(JSON.stringify([resultA.report, resultB.report]), /example-placeholder-value|C:\\\\|\/tmp\/luminicent/);
  assert.equal(dockerCalls, 0);
  assert.equal(server.sessionRegistry.verify(sessionA.sessionId, sessionA.sessionToken, '12345'), false);
  assert.equal(server.sessionRegistry.verify(sessionB.sessionId, sessionB.sessionToken, '12345'), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('analyzer failures return no report, clean temporary files, and revoke the capability', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async () => {
      throw new Error('private analyzer detail');
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'README.md', data: 'Harmless fixture.\n' }]),
    session
  );

  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: 'Upload processing failed' });
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('rejects risk-inconsistent analyzer output at the ZIP upload boundary', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async (...args) => {
      const report = await analyzeProduction(...args);
      report.risk.totalImpact = report.risk.score === 0 ? 30 : 0;
      return report;
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'README.md', data: 'Static analysis fixture.\n' }]),
    session
  );

  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: 'Upload processing failed' });
  assert.equal(
    server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'),
    false
  );
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('backend-emitted malformed reports never produce HTTP 200 success', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async () => ({
      score: 1,
      status: 'READY',
      issues: [{
        severity: 'Critical',
        title: 'P0_6_1_BACKEND_MALFORMED_REPORT',
        description: 'This report must not reach the success response.'
      }],
      scan: {}
    })
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'README.md', data: 'Static analysis fixture.\n' }]),
    session
  );

  assert.notEqual(response.status, 200);
  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: 'Upload processing failed' });
  assert.doesNotMatch(JSON.stringify(await server.reportStore.records), /P0_6_1_BACKEND_MALFORMED_REPORT/);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('rejects forged finding contributions before persisting a ZIP report', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async () => {
      const report = makeReportWithFinding();
      report.issues[0].impactWeight = 999999;
      report.findings[0].impactWeight = 999999;
      return report;
    }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'README.md', data: 'Static analysis fixture.\n' }]),
    session
  );

  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: 'Upload processing failed' });
  assert.equal(server.reportStore.records.size, 0);
  assert.equal(
    server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'),
    false
  );
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('rejects signed report tampering before retrieval or rendering', async (t) => {
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async () => {
      const report = makeReportWithFinding({
        category: 'dynamic_execution',
        checkId: 'dynamic_code_execution_pattern_search'
      });
      report.issues[0].source = { file: 'src/input.js', line: 2, expression: 'userInput' };
      report.issues[0].sink = { file: 'src/exec.js', line: 9, expression: 'eval(value)' };
      report.issues[0].sanitizers = [];
      return report;
    }
  });
  const scan = await (await server.upload(makeZip([
    { name: 'README.md', data: 'Static analysis fixture.\n' }
  ]))).json();
  const record = server.reportStore.records.get(scan.reportId);
  assert.ok(record.integrity);
  assert.equal(Object.hasOwn(scan.report, 'integrity'), false);
  assert.equal(isValidStaticReport(record.report), true);

  const mutations = [
    ['finding classification with recomputed risk', (report) => {
      report.issues[0].category = 'configuration';
      recalculateReportRisk(report);
    }],
    ['finding severity with recomputed risk', (report) => {
      report.issues[0].severity = 'Medium';
      recalculateReportRisk(report);
    }],
    ['finding confidence with recomputed risk', (report) => {
      report.issues[0].confidence = 'Low';
      recalculateReportRisk(report);
    }],
    ['finding evidence', (report) => { report.issues[0].evidence = 'different evidence'; }],
    ['finding identifier', (report) => { report.issues[0].id = 'LUM-FIND-TAMPERED'; }],
    ['finding check identifier', (report) => {
      report.issues[0].checkId = 'sql_injection_pattern_search';
    }],
    ['source information', (report) => { report.issues[0].source.line = 3; }],
    ['sink information', (report) => { report.issues[0].sink.expression = 'otherSink(value)'; }],
    ['sanitizer information', (report) => {
      report.issues[0].sanitizers.push({ name: 'escape', file: 'src/sanitize.js' });
    }],
    ['finding contribution', (report) => { report.issues[0].impactWeight = 999; }],
    ['aggregate risk', (report) => { report.risk.totalImpact += 1; }],
    ['coverage metadata', (report) => {
      report.scan.coverage.inventory.filesInspected += 1;
    }]
  ];

  for (const [name, mutate] of mutations) {
    const storedReport = record.report;
    const tamperedReport = structuredClone(storedReport);
    mutate(tamperedReport);
    if (name.includes('recomputed risk')) {
      assert.equal(isValidStaticReport(tamperedReport), true, name);
    }
    record.report = tamperedReport;
    const response = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
    assert.equal(response.status, 500, name);
    assert.deepEqual(await response.json(), {
      error: 'Stored report failed integrity validation'
    });
    assert.equal(JSON.stringify(record.report).includes('private analyzer detail'), false);
    record.report = storedReport;
  }

  const validResponse = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(validResponse.status, 200);
  const body = await validResponse.json();
  assert.equal(Object.hasOwn(body, 'integrity'), false);
  assert.equal(Object.hasOwn(body.report, 'integrity'), false);
});

test('rejects missing and replaced report signatures and identifies legacy reports explicitly', async (t) => {
  const server = await startUploadServer(t);
  const scan = await (await server.upload(makeZip([
    { name: 'package.json', data: '{}' }
  ]))).json();
  const record = server.reportStore.records.get(scan.reportId);
  const integrity = record.integrity;

  delete record.integrity;
  const legacy = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(legacy.status, 409);
  assert.deepEqual(await legacy.json(), {
    error: 'This saved report predates integrity protection and must be rescanned'
  });

  record.integrity = {
    version: 1,
    algorithm: 'hmac-sha256',
    digest: Buffer.alloc(32, 9).toString('base64url')
  };
  const replaced = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(replaced.status, 500);
  assert.deepEqual(await replaced.json(), {
    error: 'Stored report failed integrity validation'
  });

  record.integrity = integrity;
  const valid = await server.reportRequest('GET', `/api/reports/${scan.reportId}`);
  assert.equal(valid.status, 200);
});

test('upload requests cannot provide report integrity metadata', async (t) => {
  const server = await startUploadServer(t);
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'README.md', data: 'No integrity metadata is accepted from clients.' }]),
    session,
    undefined,
    true,
    { integrity: JSON.stringify({ version: 1, digest: 'attacker-value' }) }
  );
  assert.equal(response.status, 400);
  assert.equal(server.reportStore.records.size, 0);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('rejects contradictory coverage results and cleans the upload session', async (t) => {
  let corruptReport = (report) => report;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async (...args) => corruptReport(await analyzeProduction(...args))
  });
  const mutations = [
    (report) => {
      report.scan.checks.find((check) => check.id === 'dockerfile_presence').findingCount += 1;
    },
    (report) => {
      report.scan.coverage.categories.find((category) => category.id === 'configuration').findingCount += 1;
    },
    (report) => {
      report.scan.coverage.categories.find((category) => category.id === 'configuration').status = 'completed';
    },
    (report) => {
      report.scan.coverage.counts.unknown = 0;
    },
    (report) => {
      report.scan.checks[1].id = report.scan.checks[0].id;
    },
    (report) => {
      report.scan.checks.find((check) => check.id === 'owasp_top_10').reason.message = ' ';
    }
  ];

  for (const mutate of mutations) {
    corruptReport = (report) => {
      mutate(report);
      return report;
    };
    const session = await (await server.createSession()).json();
    const response = await server.uploadWithSession(
      makeZip([{ name: 'README.md', data: 'Harmless fixture.\n' }]),
      session
    );

    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), { error: 'Upload processing failed' });
    assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), false);
    assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
  }
});

test('accepts a safely extracted archive and returns a static security report when the worker is unavailable', async (t) => {
  let buildCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: { async buildImage() { buildCalls += 1; } }
  });
  const sessionResponse = await server.createSession();
  const session = await sessionResponse.json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  const body = await response.json();
  assert.equal(response.status, 200);
  assert.equal(body.success, true);
  assert.equal(body.sessionId, session.sessionId);
  assert.ok(body.report);
  assert.equal(body.message, 'Static analysis completed');
  assert.equal(buildCalls, 0);
  assert.equal(server.sessionRegistry.verify(session.sessionId, session.sessionToken, '12345'), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('runs the static analyzer directly while the isolated worker is unavailable', async (t) => {
  let analyzeCalls = 0;
  let buildCalls = 0;
  let dockerCalls = 0;
  let analyzerOptions;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    analyzer: async (...args) => {
      analyzeCalls += 1;
      analyzerOptions = args[3];
      return analyzeProduction(...args);
    },
    analyzerDependencies: {
      docker: {
        async listImages() { dockerCalls += 1; throw new Error('Static analysis must not inspect Docker'); },
        getImage() { dockerCalls += 1; throw new Error('Static analysis must not inspect Docker'); }
      }
    },
    orchestrator: { async buildImage() { buildCalls += 1; } }
  });
  const response = await server.upload(makeZip([{ name: 'package.json', data: '{}' }]));
  const body = await response.json();

  assert.deepEqual(scanWorker.getStatus(), {
    state: 'unavailable',
    reason: 'isolated_worker_not_configured'
  });
  assert.equal(response.status, 200);
  assert.equal(body.success, true);
  assert.equal(body.message, 'Static analysis completed');
  assert.equal(body.report.schemaVersion, '2.0.0');
  assert.equal(analyzeCalls, 1);
  assert.equal(analyzerOptions.staticOnly, true);
  assert.equal(buildCalls, 0);
  assert.equal(dockerCalls, 0);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});

test('rejects malformed ZIP archives with a sanitized response and cleanup', async (t) => {
  const server = await startUploadServer(t);
  await assertRejectedAndClean(server, Buffer.from('not a ZIP'), 400, restrictedMessage);
});

test('revokes the upload session capability after an extraction failure before orchestration', async (t) => {
  const server = await startUploadServer(t);
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(Buffer.from('not a ZIP'), session);

  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: restrictedMessage });
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
  const laterCleanup = await server.cleanupWithSession(session);
  assert.equal(laterCleanup.status, 404);
});

test('rejects absolute, drive-prefixed, UNC, and traversal entry paths', async (t) => {
  const server = await startUploadServer(t);
  for (const name of ['/absolute.txt', 'C:\\outside.txt', '\\\\server\\share.txt', '../outside.txt']) {
    await assertRejectedAndClean(server, makeZip([{ name, data: 'unsafe' }]), 400, restrictedMessage);
  }
});

test('rejects duplicate normalized entry paths', async (t) => {
  const server = await startUploadServer(t);
  const archive = makeZip([
    { name: 'src/file.txt', data: 'one' },
    { name: 'src//file.txt', data: 'two' }
  ]);
  await assertRejectedAndClean(server, archive, 400, restrictedMessage);
});

test('rejects unsupported ZIP entry types', async (t) => {
  const server = await startUploadServer(t);
  const archive = makeZip([{
    name: 'link',
    data: 'target',
    externalAttributes: 0xA1FF0000
  }]);
  await assertRejectedAndClean(server, archive, 400, restrictedMessage);
});

test('rejects excessive path nesting', async (t) => {
  const server = await startUploadServer(t, { ...UPLOAD_LIMITS, pathDepth: 2 });
  await assertRejectedAndClean(
    server,
    makeZip([{ name: 'one/two/three.txt', data: 'content' }]),
    413,
    limitMessage
  );
});

test('rejects an archive that exceeds the entry-count limit', async (t) => {
  const server = await startUploadServer(t, { ...UPLOAD_LIMITS, entries: 2 });
  await assertRejectedAndClean(
    server,
    makeZip([
      { name: 'one.txt', data: '1' },
      { name: 'two.txt', data: '2' },
      { name: 'three.txt', data: '3' }
    ]),
    413,
    limitMessage
  );
});

test('enforces individual expanded-file limits against streamed bytes', async (t) => {
  const server = await startUploadServer(t, { ...UPLOAD_LIMITS, fileBytes: 3 });
  await assertRejectedAndClean(
    server,
    makeZip([{ name: 'large.txt', data: '1234', declaredSize: 2 }]),
    413,
    limitMessage
  );
});

test('enforces cumulative expanded-size limits against streamed bytes', async (t) => {
  const server = await startUploadServer(t, { ...UPLOAD_LIMITS, expandedBytes: 3 });
  await assertRejectedAndClean(
    server,
    makeZip([
      { name: 'first.txt', data: '12', declaredSize: 2 },
      { name: 'second.txt', data: '34', declaredSize: 1 }
    ]),
    413,
    limitMessage
  );
});

test('enforces the compressed upload limit', async (t) => {
  const server = await startUploadServer(t, { ...UPLOAD_LIMITS, compressedBytes: 1 });
  await assertRejectedAndClean(
    server,
    makeZip([{ name: 'file.txt', data: 'content' }]),
    413,
    'Upload exceeds the configured compressed upload limit'
  );
});

test('cleans the request-owned extraction workspace after rejection', async (t) => {
  const server = await startUploadServer(t);
  await assertRejectedAndClean(
    server,
    makeZip([{ name: '../outside.txt', data: 'must not be written' }]),
    400,
    restrictedMessage
  );
});

test('worker unavailability is sanitized and does not invoke Docker cleanup', async (t) => {
  const loggedErrors = [];
  let cleanupCalls = 0;
  const server = await startUploadServer(t, UPLOAD_LIMITS, {
    orchestrator: {
      async buildImage() { throw new Error('should not run'); },
      async cleanup() { cleanupCalls += 1; }
    },
    logger: { warn() {}, error: (...args) => loggedErrors.push(args) }
  });
  const session = await (await server.createSession()).json();
  const response = await server.uploadWithSession(
    makeZip([{ name: 'package.json', data: '{}' }]),
    session
  );
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.success, true);
  assert.equal(body.message, 'Static analysis completed');
  assert.equal(cleanupCalls, 0);
  assert.equal(JSON.stringify(loggedErrors).includes('should not run'), false);
  assert.deepEqual(fs.readdirSync(server.uploadsRoot), []);
});
