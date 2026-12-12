const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const RISK_CANONICALIZATION_VECTORS = JSON.parse(fs.readFileSync(
  path.resolve(__dirname, '../../../backend/test-utils/riskCanonicalization.vectors.json'),
  'utf8'
));

class Element {
  constructor(tagName = 'div') {
    this.tagName = tagName;
    this.children = [];
    this.listeners = {};
    this.attributes = {};
    this.hidden = false;
    this.disabled = false;
    this.dataset = {};
    this.scrollHeight = 0;
    this.files = [];
    this.value = '';
    this.className = '';
    this._textContent = '';
    this._innerHTML = '';
    this.classList = {
      add: (value) => this.classNames().add(value),
      remove: (value) => this.classNames().delete(value),
      toggle: (value, force) => {
        const names = this.classNames();
        const enabled = force === undefined ? !names.has(value) : force;
        if (enabled) names.add(value);
        else names.delete(value);
        this.className = [...names].join(' ');
        return enabled;
      }
    };
  }

  classNames() {
    return new Set(String(this.className || '').split(/\s+/).filter(Boolean));
  }

  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  set textContent(value) {
    this._textContent = String(value ?? '');
    this.children = [];
  }

  get textContent() {
    return this._textContent + this.children.map((child) =>
      typeof child === 'string' ? child : child.textContent || ''
    ).join('');
  }

  set innerHTML(value) {
    this._innerHTML = String(value);
    this.children = [];
  }

  get innerHTML() {
    return this._innerHTML;
  }
}

class TestFormData {
  constructor() {
    this.entries = [];
  }

  append(...values) {
    this.entries.push(values);
  }
}

const reportFixture = {
  score: 84,
  status: 'Needs Review',
  issues: [{
    findingFingerprint: 'fixture:tls-finding',
    category: 'network_tls',
    severity: 'High',
    title: '<img src=x onerror=alert(1)>',
    description: 'TLS verification is disabled.',
    recommendation: 'Enable certificate verification.',
    checkId: 'insecure_transport_configuration',
    ruleId: 'LUM-TLS-001',
    cwe: ['CWE-798'],
    confidence: 'High',
    severityRationale: 'High: a provider-specific setting has a literal value.',
    locations: [
      { file: 'config/security.yml', line: 1 },
      { file: 'src/auth.js', line: 9 }
    ],
    occurrences: 2,
    file: 'config/security.yml',
    line: 1,
    evidence: 'TLS verification disabled'
  }],
  summary: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0, total: 1 },
  dependencyAnalysis: {
    source: 'OSV',
    status: 'partial',
    packageCount: 1,
    queriedPackageCount: 1,
    discoveredCount: 4,
    declarationsDiscoveredCount: 4,
    resolvedCount: 3,
    submittedCount: 3,
    unresolvedCount: 1,
    inspectedCount: 2,
    skippedCount: 2,
    advisoryCount: 0,
    reason: 'dependency_query_partial'
  },
  scan: {
    status: 'partial',
    findingsDetected: true,
    findingCount: 1,
    coverage: {
      status: 'partial',
      checkCount: 4,
      counts: { completed: 2, partial: 1, skipped: 0, unsupported: 1, failed: 0 },
      inventory: {
        filesInspected: 8,
        filesSkipped: 3,
        unreadableFiles: 1,
        unsupportedEncodings: 1,
        unsupportedFiles: 2,
        binaryFiles: 1,
        excludedFilesByPolicy: 4,
        excludedDirectoriesByPolicy: 2
      },
      categories: [
        { id: 'configuration', name: 'Configuration analysis', status: 'completed', findingCount: 1, checks: ['insecure_transport_configuration'], reasons: [] },
        { id: 'credential_indicators', name: 'Credential indicators', status: 'completed', findingCount: 0, checks: ['secret_pattern_search'], reasons: [] },
        { id: 'application_security', name: 'Application security assessment', status: 'unsupported', findingCount: 0, checks: ['owasp_top_10'], reasons: [{ code: 'not_implemented', message: 'This check is not implemented.' }] },
        { id: 'dependency_analysis', name: 'Dependency analysis', status: 'partial', findingCount: 0, checks: ['dependency_vulnerability_analysis'], reasons: [{ code: 'advisory_query_partial', message: 'Advisory lookup was incomplete.' }] }
      ]
    },
    assessment: 'Findings were reported, but coverage is incomplete.',
    checks: [
      {
        id: 'insecure_transport_configuration',
        name: 'Insecure transport configuration',
        category: 'configuration',
        categoryName: 'Configuration analysis',
        status: 'completed',
        scope: 'TLS configuration checks.',
        explanation: '1 finding reported within the stated scope.',
        evidence: { filesInspected: 3, entriesInspected: 4 },
        findingCount: 1
      },
      {
        id: 'secret_pattern_search',
        name: 'Hard-coded credential indicators',
        category: 'credential_indicators',
        categoryName: 'Credential indicators',
        status: 'completed',
        scope: 'Bounded credential indicator checks.',
        explanation: 'No issues found within the stated scope.',
        evidence: {
          filesInspected: 3,
          filesSkipped: 1,
          unreadableFiles: 0,
          unsupportedEncodings: 1,
          readErrors: [{ file: 'src/invalid.js', code: 'invalid_utf8' }],
          skippedFileDetails: [{ file: 'src/invalid.js', reason: 'invalid_utf8' }],
          entriesInspected: 4
        },
        findingCount: 0
      },
      {
        id: 'owasp_top_10',
        name: 'OWASP Top 10 assessment',
        category: 'application_security',
        categoryName: 'Application security assessment',
        status: 'unsupported',
        scope: 'Application-level OWASP assessment.',
        explanation: 'This check is not implemented.',
        reason: { code: 'not_implemented', message: 'This check is not implemented.' },
        evidence: {},
        findingCount: 0
      },
      {
        id: 'dependency_vulnerability_analysis',
        name: 'Dependency vulnerability analysis',
        category: 'dependency_analysis',
        categoryName: 'Dependency analysis',
        status: 'partial',
        scope: 'Supported npm lockfiles.',
        explanation: 'Advisory lookup was incomplete.',
        reason: { code: 'advisory_query_partial', message: 'Advisory lookup was incomplete.' },
        evidence: {
          manifestsInspected: 1,
          packagesDiscovered: 4,
          packagesResolved: 3,
          packagesUnresolved: 1,
          packagesInspected: 2,
          packagesSkipped: 2
        },
        findingCount: 0
      }
    ]
  }
};

function refreshFixtureRisk(report) {
  const compareText = (left, right) => {
    const leftText = String(left);
    const rightText = String(right);
    return leftText < rightText ? -1 : leftText > rightText ? 1 : 0;
  };
  const categoryByCheck = {
    secret_pattern_search: 'credentials',
    injection_pattern_search: 'injection',
    unsafe_deserialization_pattern_search: 'deserialization',
    dynamic_code_execution_pattern_search: 'dynamic_execution',
    insecure_transport_configuration: 'network_tls',
    dependency_vulnerability_analysis: 'dependency',
    project_structure: 'project_structure'
  };
  const candidates = report.issues.map((issue, index) => {
    const category = String(
      issue.category || categoryByCheck[issue.checkId] || 'configuration'
    ).trim().toLowerCase();
    const confidence = issue.confidence ||
      (category === 'dependency' || category === 'configuration' ||
        category === 'project_structure' ? 'High' : 'Medium');
    const cvssScore = issue.cvssScore !== undefined && issue.cvssScore !== null
      ? Number(issue.cvssScore)
      : issue.dependency?.cvssScore !== undefined && issue.dependency?.cvssScore !== null
        ? Number(issue.dependency.cvssScore)
        : null;
    const severity = String(issue.severity || 'Unknown').trim().toLowerCase();
    const severityWeights = { critical: 10, high: 6, medium: 3, low: 1, unknown: 0.5 };
    const severityWeight = cvssScore !== null && Number.isFinite(cvssScore)
      ? cvssScore >= 9 ? 10
        : cvssScore >= 7 ? 6
          : cvssScore >= 4 ? 3
            : cvssScore > 0 ? 1
              : severityWeights[severity] ?? 0.5
      : severityWeights[severity] ?? 0.5;
    const confidenceMultiplier = ({ high: 1, medium: 0.75, low: 0.35 })[
      String(confidence).trim().toLowerCase()
    ] ?? 0.75;
    const relationship = issue.dependency?.relationship || 'direct';
    const categoryWeight = category === 'dependency'
      ? relationship === 'transitive' ? 0.65 : 1
      : ({ credentials: 1, injection: 1, deserialization: 1, dynamic_execution: 1,
        application: 1, dependency_direct: 1, dependency_transitive: 0.65,
        network_tls: 0.85, configuration: 0.5,
        project_structure: 0.5, docker: 0.5 })[String(category).trim().toLowerCase()] ?? 1;
    issue.category = category;
    issue.confidence = confidence;
    issue.checkId = issue.checkId || 'static_analysis';
    issue.cvssScore = cvssScore;
    issue.findingFingerprint = issue.findingFingerprint || `fixture:finding:${issue.id || index}`;
    if (category === 'dependency' && !issue.ruleId) issue.ruleId = 'LUM-DEP-OSV';
    const file = String(issue.file || issue.dependency?.manifest || '')
      .replace(/\\/g, '/').replace(/^\.\//, '');
    return {
      issue,
      index,
      category,
      confidence,
      cvssScore: cvssScore === null ? -1 : cvssScore,
      relationship,
      baseWeight: severityWeight * confidenceMultiplier * categoryWeight,
      ruleId: issue.ruleId,
      checkId: issue.checkId,
      fingerprint: issue.sinkIdentityStatus === 'unresolved'
        ? `unresolved:${index}`
        : issue.findingFingerprint,
      file,
      line: Number.isInteger(issue.line) && issue.line > 0 ? issue.line : Number.MAX_SAFE_INTEGER,
      title: String(issue.title || 'Security finding'),
      evidence: String(issue.evidence || ''),
      advisory: String(issue.dependency?.advisoryId || issue.cveIds?.[0] || '')
    };
  });
  const severityRank = (severity) =>
    ({ critical: 5, high: 4, medium: 3, low: 2, unknown: 1 })[
      String(severity || '').trim().toLowerCase()
    ] || 0;
  const confidenceRank = (confidence) =>
    ({ high: 3, medium: 2, low: 1 })[String(confidence || '').trim().toLowerCase()] || 0;
  const dependencyRank = (relationship) =>
    relationship === 'direct' ? 2 : relationship === 'transitive' ? 1 : 0;
  candidates.sort((left, right) =>
    severityRank(right.issue.severity) - severityRank(left.issue.severity) ||
    confidenceRank(right.confidence) - confidenceRank(left.confidence) ||
    (Number.isFinite(right.cvssScore) ? right.cvssScore : -1) -
      (Number.isFinite(left.cvssScore) ? left.cvssScore : -1) ||
    (Math.abs(right.baseWeight - left.baseWeight) > 1e-9
      ? right.baseWeight - left.baseWeight
      : 0) ||
    compareText(left.category, right.category) ||
    dependencyRank(right.relationship) - dependencyRank(left.relationship) ||
    compareText(left.ruleId || left.checkId, right.ruleId || right.checkId) ||
    compareText(left.file, right.file) ||
    left.line - right.line ||
    compareText(left.title, right.title) ||
    compareText(left.evidence, right.evidence) ||
    compareText(left.advisory, right.advisory) ||
    compareText(left.fingerprint, right.fingerprint)
  );
  const ruleCounts = new Map();
  let rawTotalImpact = 0;
  for (const candidate of candidates) {
    const ruleKey = candidate.ruleId || candidate.checkId ||
      candidate.category || 'generic_rule';
    const occurrence = (ruleCounts.get(ruleKey) || 0) + 1;
    ruleCounts.set(ruleKey, occurrence);
    const effectiveWeight = candidate.baseWeight / (1 + 0.5 * (occurrence - 1));
    candidate.issue.impactWeight = Number(effectiveWeight.toFixed(2));
    rawTotalImpact += effectiveWeight;
  }
  if (report.findings !== undefined) report.findings = report.issues;

  const summary = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: report.issues.length };
  for (const issue of report.issues) summary[issue.severity.toLowerCase()] += 1;
  const coverageComplete = report.scan.status === 'completed';
  const totalImpact = Number(rawTotalImpact.toFixed(2));
  const riskScore = Math.max(0, Math.min(100,
    Math.round(100 * (1 - Math.exp(-rawTotalImpact / 30)))
  ));
  const securityScore = 100 - riskScore;
  const level = !coverageComplete && riskScore < 15
    ? 'Indeterminate'
    : riskScore >= 90 ? 'Critical'
      : riskScore >= 70 ? 'High'
        : riskScore >= 40 ? 'Medium'
          : riskScore >= 15 ? 'Low' : 'Minimal';
  const status = (report.issues.length === 0 && !coverageComplete) ||
    (!coverageComplete && securityScore >= 75)
    ? 'Needs Review'
    : securityScore >= 90 ? 'Excellent'
      : securityScore >= 75 ? 'Good'
        : securityScore >= 60 ? 'Needs Improvement' : 'Poor';
  const parts = ['critical', 'high', 'medium', 'low', 'unknown']
    .filter((severity) => summary[severity] > 0)
    .map((severity) => `${summary[severity]} ${severity[0].toUpperCase()}${severity.slice(1)}`);
  const rationale = report.issues.length === 0
    ? coverageComplete
      ? 'No security findings were detected in any completed checks across all analyzed project files and manifests.'
      : 'No security findings were identified in the completed checks, but scan coverage is incomplete; overall project posture is indeterminate.'
    : `Project risk is ${level} (score ${riskScore}/100, security score ${securityScore}/100) based on ${parts.join(', ')} severity finding(s) with confidence and category weighting applied.${coverageComplete ? '' : ' Analysis coverage is partial; additional risks may exist in uninspected scope.'}`;
  report.score = securityScore;
  report.status = status;
  report.summary = { ...summary };
  report.risk = {
    score: riskScore,
    level,
    securityScore,
    totalImpact,
    formula: 'R = 100 * (1 - exp(-totalImpact / 30))',
    calibrationConstant: 30,
    summary,
    rationale
  };
}

refreshFixtureRisk(reportFixture);

const fullCheckDefinitions = [
  ['dockerfile_presence', 'Dockerfile presence', 'configuration', 'Configuration analysis', 'completed'],
  ['dockerfile_configuration', 'Dockerfile configuration', 'configuration', 'Configuration analysis', 'completed'],
  ['dockerignore_configuration', '.dockerignore configuration', 'configuration', 'Configuration analysis', 'completed'],
  ['environment_configuration', 'Environment configuration', 'configuration', 'Configuration analysis', 'completed'],
  ['image_metadata', 'Docker image metadata', 'container_metadata', 'Container metadata', 'skipped', 'static_only_scope'],
  ['runtime_inspection', 'Runtime inspection', 'runtime_inspection', 'Runtime inspection', 'skipped', 'no_container_provided'],
  ['secret_pattern_search', 'Hard-coded credential indicators', 'credential_indicators', 'Credential indicators', 'completed'],
  ['sql_injection_pattern_search', 'SQL injection patterns', 'injection_indicators', 'Injection indicators', 'partial', 'no_supported_injection_source_files'],
  ['os_command_injection_pattern_search', 'OS command injection patterns', 'injection_indicators', 'Injection indicators', 'completed'],
  ['unsafe_deserialization_pattern_search', 'Unsafe deserialization patterns', 'deserialization_indicators', 'Deserialization indicators', 'completed'],
  ['dynamic_code_execution_pattern_search', 'Dynamic code execution patterns', 'dynamic_execution_indicators', 'Dynamic execution indicators', 'completed'],
  ['insecure_transport_configuration', 'Insecure transport configuration', 'configuration', 'Configuration analysis', 'completed'],
  ['dangerous_application_configuration', 'Dangerous application configuration', 'configuration', 'Configuration analysis', 'completed'],
  ['project_structure', 'Project structure', 'project_structure', 'Project structure', 'completed'],
  ['owasp_top_10', 'OWASP Top 10 assessment', 'application_security', 'Application security assessment', 'unsupported', 'not_implemented'],
  ['dynamic_vulnerability_testing', 'Dynamic vulnerability testing', 'dynamic_testing', 'Dynamic testing', 'unsupported', 'not_implemented'],
  ['dependency_vulnerability_analysis', 'Dependency vulnerability analysis', 'dependency_analysis', 'Dependency analysis', 'failed', 'dependency_analysis_not_completed'],
  ['exploit_verification', 'Exploit verification', 'exploit_verification', 'Exploit verification', 'unsupported', 'not_implemented']
];

function refreshCoverage(report) {
  const statuses = ['completed', 'partial', 'skipped', 'unsupported', 'failed'];
  const counts = Object.fromEntries(statuses.map((status) => [
    status,
    report.scan.checks.filter((check) => check.status === status).length
  ]));
  const groups = new Map();
  for (const check of report.scan.checks) {
    const category = groups.get(check.category) || {
      id: check.category,
      name: check.categoryName,
      checks: [],
      reasons: [],
      findingCount: 0
    };
    category.checks.push(check.id);
    category.findingCount += check.findingCount;
    if (check.reason && !category.reasons.some((reason) => reason.code === check.reason.code)) {
      category.reasons.push(check.reason);
    }
    groups.set(check.category, category);
  }
  const priority = ['failed', 'partial', 'unsupported', 'skipped', 'completed'];
  const categories = [...groups.values()].map((category) => ({
    ...category,
    status: priority.find((status) =>
      category.checks.some((id) =>
        report.scan.checks.find((check) => check.id === id).status === status
      )
    )
  }));
  const status = counts.completed === report.scan.checks.length ? 'completed' : 'partial';
  report.scan.status = status;
  report.scan.coverage = {
    ...report.scan.coverage,
    status,
    checkCount: report.scan.checks.length,
    counts,
    categories
  };
}

function makeFullCoverageReport() {
  const report = JSON.parse(JSON.stringify(reportFixture));
  report.schemaVersion = '2.0.0';
  report.issues = [];
  report.scan.findingsDetected = false;
  report.scan.findingCount = 0;
  report.scan.checks = fullCheckDefinitions.map(([id, name, category, categoryName, status, reasonCode]) => ({
    id,
    name,
    category,
    categoryName,
    status,
    scope: `${name} scope.`,
    explanation: status === 'completed' ? 'Completed within the reported scope.' : `Check status: ${status}.`,
    ...(reasonCode ? { reason: { code: reasonCode, message: `Check status: ${status}.` } } : {}),
    evidence: {},
    findingCount: 0
  }));
  refreshCoverage(report);
  refreshFixtureRisk(report);
  return report;
}

function createDashboard(uploadResponse, fetchOverrides = {}) {
  const elements = new Map();
  const uploadTab = new Element('button');
  uploadTab.dataset.source = 'upload';
  const githubTab = new Element('button');
  githubTab.dataset.source = 'github';
  const logsSection = new Element('section');
  const logsConnection = new Element('span');
  logsConnection.dataset.state = 'disconnected';
  const logsConnectionLabel = new Element('span');
  logsConnectionLabel.textContent = 'DISCONNECTED';
  const logsAvailability = new Element('p');
  logsAvailability.textContent = 'Deployment worker unavailable. No deployment logs can currently be generated.';
  const terminalOutput = new Element('div');
  terminalOutput.textContent = 'Waiting for terminal output...';
  elements.set('upload-tab', uploadTab);
  elements.set('github-tab', githubTab);
  elements.set('logs-section', logsSection);
  elements.set('logs-connection-status', logsConnection);
  elements.set('logs-connection-label', logsConnectionLabel);
  elements.set('logs-availability', logsAvailability);
  elements.set('terminal-output', terminalOutput);
  const calls = [];
  let onReady;
  let formData;
  const socketEvents = {};
  const document = {
    title: 'Luminicent',
    addEventListener(type, listener) {
      if (type === 'DOMContentLoaded') onReady = listener;
    },
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, new Element());
      return elements.get(id);
    },
    createElement(tagName) {
      return new Element(tagName);
    },
    createTextNode(value) {
      return new Element('#text').tapText(value);
    },
    querySelectorAll(selector) {
      return selector === '.source-btn' ? [uploadTab, githubTab] : [];
    }
  };
  Element.prototype.tapText = function tapText(value) {
    this.textContent = value;
    return this;
  };
  const socket = {
    connected: true,
    on(event, handler) {
      socketEvents[event] = handler;
    },
    emit(_event, _data, callback) {
      callback?.({ success: true });
    },
    disconnect() {}
  };
  const window = {
    io: () => socket,
    location: { search: '', pathname: '/' },
    history: { replaceState() {} }
  };
  const fetch = async (url, options = {}) => {
    calls.push({ url, options });
    if (fetchOverrides[url]) return fetchOverrides[url](options);
    let body;
    if (url === '/api/health') body = { ok: true, persistenceReady: true };
    else if (url === '/api/github/user') body = { id: 12345, login: 'test-user' };
    else if (url === '/api/csrf') body = { csrfToken: 'csrf-test-token' };
    else if (url === '/api/sessions') body = { sessionId: 'session-test', sessionToken: 'capability-test' };
    else if (url === '/api/upload') body = uploadResponse?.success
      ? { ...uploadResponse, reportId: uploadResponse.reportId || 'report-test-id' }
      : uploadResponse;
    else if (url === '/api/cleanup') body = { success: true };
    else body = {};
    return {
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify(body);
      }
    };
  };
  const context = {
    document,
    window,
    fetch,
    Headers,
    FormData: class extends TestFormData {
      constructor() {
        super();
        formData = this;
      }
    },
    URLSearchParams,
    Date,
    setTimeout,
    clearTimeout,
    console
  };
  const source = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
  vm.runInNewContext(source, context);
  onReady();
  return { elements, calls, socketEvents, get formData() { return formData; } };
}

async function submitAndWait(dashboard) {
  const file = { name: 'harmless.zip', size: 128 };
  dashboard.elements.get('zip-file').files = [file];
  dashboard.elements.get('upload-form').listeners.submit({ preventDefault() {} });
  for (let attempt = 0; attempt < 30; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    if (dashboard.elements.get('scan-upload-progress').hidden) return;
  }
  throw new Error('upload handler did not finish');
}

test('execution logs disclose worker unavailability and reflect actual socket state', async () => {
  const dashboard = createDashboard({ success: false });
  const connection = dashboard.elements.get('logs-connection-status');
  const connectionLabel = dashboard.elements.get('logs-connection-label');
  const availability = dashboard.elements.get('logs-availability');

  assert.equal(dashboard.elements.get('logs-section').hidden, false);
  assert.equal(connectionLabel.textContent, 'DISCONNECTED');
  assert.equal(connection.dataset.state, 'disconnected');
  assert.match(availability.textContent, /Deployment worker unavailable/);
  assert.match(availability.textContent, /No deployment logs can currently be generated/);
  assert.match(dashboard.elements.get('terminal-output').textContent, /Waiting for terminal output/);

  dashboard.elements.get('github-tab').listeners.click();
  for (let attempt = 0; attempt < 30 && !dashboard.socketEvents.connect; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  assert.equal(typeof dashboard.socketEvents.connect, 'function');

  dashboard.socketEvents.connect();
  assert.equal(connectionLabel.textContent, 'CONNECTED · NO DEPLOYMENT');
  assert.equal(connection.dataset.state, 'connected');

  dashboard.socketEvents.disconnect('transport close');
  assert.equal(connectionLabel.textContent, 'DISCONNECTED');
  assert.equal(connection.dataset.state, 'disconnected');
});

test('authenticated ZIP upload renders the backend finding and partial coverage as text', async () => {
  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: reportFixture
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /LUM-TLS-001/);
  assert.match(reportElement.textContent, /High/);
  assert.match(reportElement.textContent, /Evidence: TLS verification disabled/);
  assert.match(reportElement.textContent, /CWE: CWE-798/);
  assert.match(reportElement.textContent, /Confidence: High/);
  assert.match(reportElement.textContent, /Severity rationale: High:/);
  assert.match(reportElement.textContent, /Additional occurrences: src\/auth.js:9 \(2 total\)/);
  assert.match(reportElement.textContent, /Enable certificate verification/);
  assert.match(reportElement.textContent, /Partial coverage/);
  assert.match(reportElement.textContent, /Configuration analysis/);
  assert.match(reportElement.textContent, /Credential indicators/);
  assert.match(reportElement.textContent, /Coverage evidence: filesInspected: 3/);
  assert.match(reportElement.textContent, /readErrors: file=src\/invalid.js code=invalid_utf8/);
  assert.match(reportElement.textContent, /skippedFileDetails: file=src\/invalid.js reason=invalid_utf8/);
  assert.match(reportElement.textContent, /Dependency declarations discovered: 4/);
  assert.match(reportElement.textContent, /Packages submitted to OSV: 3/);
  assert.match(reportElement.textContent, /Reason \(not_implemented\)/);
  assert.match(reportElement.textContent, /unsupported/);
  assert.match(reportElement.textContent, /dependency_query_partial/);
  assert.match(reportElement.textContent, /<img src=x onerror=alert\(1\)>/);
  assert.equal(reportElement.innerHTML, '');

  const uploadCall = dashboard.calls.find((call) => call.url === '/api/upload');
  assert.ok(uploadCall);
  assert.equal(uploadCall.options.credentials, 'same-origin');
  assert.equal(uploadCall.options.headers.get('X-Luminicent-CSRF'), 'csrf-test-token');
  assert.equal(uploadCall.options.headers.get('X-Luminicent-Session-Id'), 'session-test');
  assert.equal(uploadCall.options.headers.get('X-Luminicent-Session-Token'), 'capability-test');
  assert.equal(dashboard.formData.entries[0][0], 'file');
  assert.equal(dashboard.formData.entries[0][2], 'harmless.zip');
});

test('authenticated GitHub scan submits the selected repository and branch and renders its report', async () => {
  let scanRequest;
  const dashboard = createDashboard(null, {
    '/api/github/user': async () => ({
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify({ id: 12345, login: 'test-user' });
      }
    }),
    '/api/github/repos?page=1&per_page=100': async () => ({
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify([{
          id: 7,
          name: 'safe-repo',
          full_name: 'test-user/safe-repo',
          private: false,
          default_branch: 'main',
          owner: { login: 'test-user' }
        }]);
      }
    }),
    '/api/github/branches?owner=test-user&repo=safe-repo': async () => ({
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify([{ name: 'main', default: true }]);
      }
    }),
    '/api/github/scan': async (options) => {
      scanRequest = options;
      return {
        ok: true,
        status: 200,
        async text() {
          return JSON.stringify({
            success: true,
            sessionId: 'session-test',
            reportId: 'report-test-id',
            report: reportFixture,
            message: 'Static analysis completed'
          });
        }
      };
    }
  });

  dashboard.elements.get('github-tab').listeners.click();
  for (let attempt = 0; attempt < 30 && !dashboard.elements.get('repo-list').innerHTML.includes('safe-repo'); attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  dashboard.elements.get('repo-list').listeners.click({
    target: { closest: () => ({ dataset: { repoIndex: '0' } }) }
  });
  for (let attempt = 0; attempt < 30 && !dashboard.elements.get('branch-loading').hidden; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }

  const scanButton = dashboard.elements.get('deploy-repo');
  assert.equal(scanButton.disabled, false);
  scanButton.listeners.click();
  for (let attempt = 0; attempt < 30 && scanButton.textContent !== 'Scan Repository'; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }

  assert.equal(scanRequest.method, 'POST');
  assert.deepEqual(JSON.parse(scanRequest.body), {
    owner: 'test-user',
    repo: 'safe-repo',
    branch: 'main',
    sessionId: 'session-test',
    sessionToken: 'capability-test'
  });
  assert.equal(scanRequest.headers.get('X-Luminicent-CSRF'), 'csrf-test-token');
  assert.equal(dashboard.elements.get('report-section').hidden, false);
  assert.match(dashboard.elements.get('report-section').textContent, /LUM-TLS-001/);
});

test('authenticated users can list, retrieve, and delete saved reports without exposing capability tokens', async () => {
  let deleted = false;
  const reportId = '123e4567-e89b-42d3-a456-426614174003';
  const dashboard = createDashboard(null, {
    '/api/reports?limit=20&offset=0': async () => ({
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify(deleted
          ? { reports: [], total: 0, limit: 20, offset: 0 }
          : {
            reports: [{
              reportId,
              source: 'github',
              status: 'completed',
              schemaVersion: '2.0.0',
              displayName: 'safe-owner/safe-repo @ main',
              createdAt: '2026-03-01T10:00:00.000Z',
              expiresAt: '2026-03-31T10:00:00.000Z'
            }],
            total: 1,
            limit: 20,
            offset: 0
          });
      }
    }),
    [`/api/reports/${reportId}`]: async (options) => {
      if (options.method === 'DELETE') {
        deleted = true;
        return {
          ok: true,
          status: 200,
          async text() { return JSON.stringify({ success: true, reportId }); }
        };
      }
      return {
        ok: true,
        status: 200,
        async text() { return JSON.stringify({ reportId, report: reportFixture }); }
      };
    }
  });

  dashboard.elements.get('saved-report-refresh').listeners.click();
  for (let attempt = 0; attempt < 30 && dashboard.elements.get('saved-report-list').children.length === 0; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  const list = dashboard.elements.get('saved-report-list');
  assert.equal(list.children.length, 1);
  assert.match(list.textContent, /safe-owner\/safe-repo @ main/);

  const actions = list.children[0].children[1].children;
  const viewButton = actions.find((button) => button.dataset.reportAction === 'view');
  const deleteButton = actions.find((button) => button.dataset.reportAction === 'delete');
  list.listeners.click({ target: { closest: () => viewButton } });
  for (let attempt = 0; attempt < 30 && !dashboard.elements.get('saved-report-status').textContent.startsWith('Loaded saved report'); attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  assert.match(dashboard.elements.get('report-section').textContent, /Report ID:/);
  assert.match(dashboard.elements.get('report-section').textContent, /LUM-TLS-001/);

  list.listeners.click({ target: { closest: () => deleteButton } });
  for (let attempt = 0; attempt < 30 && !deleted; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  for (let attempt = 0; attempt < 30 && dashboard.elements.get('saved-report-status').textContent !== 'No saved reports are available.'; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  assert.equal(deleted, true);
  assert.equal(dashboard.elements.get('saved-report-list').children.length, 0);
  assert.equal(dashboard.elements.get('report-section').hidden, true);
  const getCall = dashboard.calls.find((call) => call.url === `/api/reports/${reportId}` && call.options.method !== 'DELETE');
  const deleteCall = dashboard.calls.find((call) => call.url === `/api/reports/${reportId}` && call.options.method === 'DELETE');
  assert.equal(getCall.options.credentials, 'same-origin');
  assert.equal(getCall.url.includes('capability-test'), false);
  assert.equal(deleteCall.options.headers.get('X-Luminicent-CSRF'), 'csrf-test-token');
});

test('legacy saved-report rejection clears previously rendered report content', async () => {
  const reportId = '123e4567-e89b-42d3-a456-426614174004';
  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: JSON.parse(JSON.stringify(reportFixture))
  }, {
    '/api/reports?limit=20&offset=0': async () => ({
      ok: true,
      status: 200,
      async text() {
        return JSON.stringify({
          reports: [{
            reportId,
            source: 'upload',
            status: 'completed',
            createdAt: '2026-03-01T10:00:00.000Z',
            expiresAt: '2026-03-31T10:00:00.000Z'
          }],
          total: 1,
          limit: 20,
          offset: 0
        });
      }
    }),
    [`/api/reports/${reportId}`]: async () => ({
      ok: false,
      status: 409,
      async text() {
        return JSON.stringify({
          error: 'This saved report predates integrity protection and must be rescanned'
        });
      }
    })
  });
  await submitAndWait(dashboard);
  assert.equal(dashboard.elements.get('report-section').hidden, false);

  dashboard.elements.get('saved-report-refresh').listeners.click();
  for (let attempt = 0; attempt < 30 &&
      dashboard.elements.get('saved-report-list').children.length === 0; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  const list = dashboard.elements.get('saved-report-list');
  const viewButton = list.children[0].children[1].children.find(
    (button) => button.dataset.reportAction === 'view'
  );
  list.listeners.click({ target: { closest: () => viewButton } });
  for (let attempt = 0; attempt < 30 &&
      dashboard.elements.get('saved-report-status').textContent === 'Loading report…'; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, true);
  assert.equal(reportElement.children.length, 0);
  assert.doesNotMatch(reportElement.textContent, /LUM-TLS-001|Risk:|Evidence:/);
  assert.match(dashboard.elements.get('saved-report-status').textContent,
    /predates integrity protection and must be rescanned/);
});

test('renders zero findings with all coverage statuses and their reasons', async () => {
  const report = JSON.parse(JSON.stringify(reportFixture));
  report.issues = [];
  report.scan.findingsDetected = false;
  report.scan.findingCount = 0;
  for (const check of report.scan.checks) check.findingCount = 0;
  for (const category of report.scan.coverage.categories) category.findingCount = 0;
  report.scan.coverage.checkCount = 6;
  report.scan.coverage.counts = {
    completed: 2,
    partial: 1,
    skipped: 1,
    unsupported: 1,
    failed: 1
  };
  report.scan.checks.push(
    {
      id: 'image_metadata',
      name: 'Image metadata',
      category: 'container_metadata',
      categoryName: 'Container metadata',
      status: 'skipped',
      scope: 'Image metadata checks.',
      explanation: 'Image metadata is outside this scan.',
      reason: { code: 'static_only_scope', message: 'Not part of this scan.' },
      evidence: {},
      findingCount: 0
    },
    {
      id: 'runtime_inspection',
      name: 'Runtime inspection',
      category: 'runtime_inspection',
      categoryName: 'Runtime inspection',
      status: 'failed',
      scope: 'Runtime metadata checks.',
      explanation: 'Runtime metadata could not be read.',
      reason: { code: 'runtime_inspection_failed', message: 'Runtime metadata could not be read.' },
      evidence: {},
      findingCount: 0
    }
  );
  report.scan.coverage.categories.push(
    {
      id: 'container_metadata',
      name: 'Container metadata',
      status: 'skipped',
      findingCount: 0,
      checks: ['image_metadata'],
      reasons: [{ code: 'static_only_scope', message: 'Not part of this scan.' }]
    },
    {
      id: 'runtime_inspection',
      name: 'Runtime inspection',
      status: 'failed',
      findingCount: 0,
      checks: ['runtime_inspection'],
      reasons: [{ code: 'runtime_inspection_failed', message: 'Runtime metadata could not be read.' }]
    }
  );
  refreshFixtureRisk(report);
  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /No findings were reported by completed checks, but coverage is incomplete/);
  for (const status of ['completed', 'partial', 'skipped', 'unsupported', 'failed']) {
    assert.match(reportElement.textContent, new RegExp(status));
  }
  assert.match(reportElement.textContent, /Reason \(static_only_scope\): Not part of this scan\./);
  assert.match(reportElement.textContent, /Reason \(runtime_inspection_failed\): Runtime metadata could not be read\./);
});

test('renders all 18 backend checks using their reported completed, partial, skipped, unsupported, and failed states', async () => {
  const report = makeFullCoverageReport();
  const dashboard = createDashboard({ success: true, sessionId: 'session-test', report });
  await submitAndWait(dashboard);

  const text = dashboard.elements.get('report-section').textContent;
  assert.match(text, /Coverage Status: Partial \(11\/18 checks completed\)/);
  assert.match(text, /Completed: 11, Partial: 1, Skipped: 2, Unsupported: 3, Failed: 1/);
  for (const [, name] of fullCheckDefinitions) {
    assert.ok(text.includes(name), `missing backend check ${name}`);
  }
  assert.match(text, /OWASP Top 10 assessment — unsupported/);
  assert.match(text, /Docker image metadata — skipped/);
  assert.match(text, /SQL injection patterns — partial/);
  assert.doesNotMatch(text, /OWASP Top 10 assessment — completed/);
  assert.doesNotMatch(text, /Docker image metadata — completed/);
  assert.doesNotMatch(text, /SQL injection patterns — completed/);
});

test('renders an unknown but valid check from the report inventory', async () => {
  const report = makeFullCoverageReport();
  report.scan.checks.push({
    id: 'future_extension_analysis',
    name: 'Future extension analysis',
    category: 'future_extension',
    categoryName: 'Future extension',
    status: 'completed',
    scope: 'Future extension scope.',
    explanation: 'Completed within the reported scope.',
    evidence: {},
    findingCount: 0
  });
  report.scan.coverage.checkCount += 1;
  report.scan.coverage.counts.completed += 1;
  refreshCoverage(report);
  refreshFixtureRisk(report);
  const dashboard = createDashboard({ success: true, sessionId: 'session-test', report });
  await submitAndWait(dashboard);

  const text = dashboard.elements.get('report-section').textContent;
  assert.match(text, /Coverage Status: Partial \(12\/19 checks completed\)/);
  assert.match(text, /Future extension analysis — completed/);
  assert.doesNotMatch(text, /Coverage summary metadata disagrees with the listed checks/);
});

test('renders versionless reports with required coverage integrity metadata', async () => {
  const report = makeFullCoverageReport();
  delete report.schemaVersion;
  delete report.summary;
  delete report.findings;
  delete report.limitations;
  const dashboard = createDashboard({ success: true, sessionId: 'session-test', report });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /Coverage Status: Partial \(11\/18 checks completed\)/);
  assert.doesNotMatch(reportElement.textContent, /Coverage summary metadata disagrees/);
  assert.match(reportElement.textContent, /OWASP Top 10 assessment — unsupported/);
});

test('does not render a known unsupported check as completed', async () => {
  const report = makeFullCoverageReport();
  const unsupportedCheck = report.scan.checks.find((check) => check.id === 'owasp_top_10');
  unsupportedCheck.status = 'completed';
  delete unsupportedCheck.reason;
  refreshCoverage(report);
  const dashboard = createDashboard({ success: true, sessionId: 'session-test', report });
  await submitAndWait(dashboard);

  assert.equal(dashboard.elements.get('report-section').hidden, true);
});

test('malformed successful response never displays a report and revokes its capability', async () => {
  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: { status: 'Good', issues: [] }
  });
  await submitAndWait(dashboard);

  assert.equal(dashboard.elements.get('report-section').hidden, true);
  assert.match(dashboard.elements.get('global-error').textContent, /invalid static scan report/i);
  assert.ok(dashboard.calls.some((call) => call.url === '/api/cleanup'));
});

test('rejects malformed or inconsistent risk posture and clears stale report content', async (t) => {
  const uploadResponse = {
    success: true,
    sessionId: 'session-test',
    report: JSON.parse(JSON.stringify(reportFixture))
  };
  const dashboard = createDashboard(uploadResponse);
  await submitAndWait(dashboard);
  assert.equal(dashboard.elements.get('report-section').hidden, false);

  uploadResponse.report = JSON.parse(JSON.stringify(reportFixture));
  delete uploadResponse.report.risk;
  await submitAndWait(dashboard);
  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, true);
  assert.equal(reportElement.children.length, 0);
  assert.doesNotMatch(reportElement.textContent, /LUM-TLS-001/);
  assert.doesNotMatch(reportElement.textContent, /Risk:|Coverage Status:|Evidence:/);
  assert.match(dashboard.elements.get('global-error').textContent, /Invalid static scan risk/i);

  uploadResponse.report = JSON.parse(JSON.stringify(reportFixture));
  await submitAndWait(dashboard);
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /LUM-TLS-001/);

  const invalidCases = [
    ['missing risk score', (report) => { delete report.risk.score; }],
    ['invalid risk level', (report) => { report.risk.level = 'Safe'; }],
    ['invalid score', (report) => { report.score = Number.POSITIVE_INFINITY; }],
    ['mismatched risk score', (report) => { report.risk.score += 1; }],
    ['aggregate risk disconnected from findings', (report) => {
      report.risk.score = 63;
      report.risk.totalImpact = 30;
      report.risk.level = 'Medium';
      report.risk.securityScore = 37;
      report.score = 37;
      report.status = 'Poor';
    }],
    ['forged finding contribution', (report) => { report.issues[0].impactWeight = 999999; }],
    ['missing finding contribution', (report) => { delete report.issues[0].impactWeight; }],
    ['non-finite finding contribution', (report) => {
      report.issues[0].impactWeight = Number.POSITIVE_INFINITY;
    }],
    ['changed finding with stale aggregate risk', (report) => {
      report.issues[0].category = 'configuration';
      report.issues[0].impactWeight = 3;
    }],
    ['mismatched raw coverage status', (report) => {
      report.scan.coverage.status = 'completed';
    }],
    ['inconsistent finding summary', (report) => { report.risk.summary.high = 0; }],
    ['inconsistent posture', (report) => { report.status = 'Excellent'; }],
    ['malformed nested risk summary', (report) => { report.risk.summary = []; }]
  ];
  for (const [name, mutate] of invalidCases) {
    await t.test(name, async () => {
      const report = JSON.parse(JSON.stringify(reportFixture));
      mutate(report);
      const invalidDashboard = createDashboard({
        success: true,
        sessionId: 'session-test',
        report
      });
      await submitAndWait(invalidDashboard);
      assert.equal(invalidDashboard.elements.get('report-section').hidden, true);
      assert.equal(invalidDashboard.elements.get('report-section').children.length, 0);
      assert.doesNotMatch(
        invalidDashboard.elements.get('report-section').textContent,
        /LUM-TLS-001|Risk:|Coverage Status:|Evidence:/
      );
      assert.match(invalidDashboard.elements.get('global-error').textContent, /Invalid static scan|Inconsistent static scan/i);
    });
  }
});

test('uses shared canonical risk vectors for frontend acceptance and contributions', async (t) => {
  const severityWeights = { Critical: 10, High: 6, Medium: 3, Low: 1, Unknown: 0.5 };
  const confidenceMultipliers = { High: 1, Medium: 0.75, Low: 0.35 };
  for (const vector of RISK_CANONICALIZATION_VECTORS) {
    await t.test(vector.name, async () => {
      const report = JSON.parse(JSON.stringify(reportFixture));
      const issue = report.issues[0];
      if (vector.accepted) {
        issue.category = vector.expectedCategory;
        issue.severity = vector.expectedSeverity;
        issue.confidence = vector.expectedConfidence;
        refreshFixtureRisk(report);
        const expectedContribution = Number((
          severityWeights[vector.expectedSeverity] *
          confidenceMultipliers[vector.expectedConfidence] *
          vector.categoryWeight
        ).toFixed(2));
        assert.equal(issue.impactWeight, expectedContribution);
        const dashboard = createDashboard({
          success: true,
          sessionId: 'session-test',
          report
        });
        await submitAndWait(dashboard);
        assert.equal(dashboard.elements.get('report-section').hidden, false);
        assert.match(dashboard.elements.get('report-section').textContent,
          new RegExp(`Risk contribution: ${expectedContribution}`));

        for (const [field, rawValue, canonicalValue] of [
          ['category', vector.category, vector.expectedCategory],
          ['severity', vector.severity, vector.expectedSeverity],
          ['confidence', vector.confidence, vector.expectedConfidence]
        ]) {
          if (rawValue === canonicalValue) continue;
          const noncanonicalReport = JSON.parse(JSON.stringify(report));
          noncanonicalReport.issues[0][field] = rawValue;
          const invalidDashboard = createDashboard({
            success: true,
            sessionId: 'session-test',
            report: noncanonicalReport
          });
          await submitAndWait(invalidDashboard);
          assert.equal(invalidDashboard.elements.get('report-section').hidden, true,
            `${vector.name}: raw ${field}`);
        }
      } else {
        issue.category = vector.category;
        issue.severity = vector.severity;
        issue.confidence = vector.confidence;
        const dashboard = createDashboard({
          success: true,
          sessionId: 'session-test',
          report
        });
        await submitAndWait(dashboard);
        assert.equal(dashboard.elements.get('report-section').hidden, true);
        assert.equal(dashboard.elements.get('report-section').children.length, 0);
      }
    });
  }
});

test('a new upload clears the previous report immediately and a failed upload leaves it hidden', async () => {
  let releaseUpload;
  let uploadStarted;
  const started = new Promise((resolve) => { uploadStarted = resolve; });
  const dashboard = createDashboard(null, {
    '/api/upload': async () => {
      uploadStarted();
      await new Promise((resolve) => { releaseUpload = resolve; });
      return {
        ok: false,
        status: 500,
        async text() {
          return JSON.stringify({ error: 'Upload processing failed' });
        }
      };
    }
  });
  const reportElement = new Element();
  dashboard.elements.set('report-section', reportElement);
  reportElement.append(new Element('p').tapText('Previous scan result'));
  reportElement.hidden = false;
  dashboard.elements.get('zip-file').files = [{ name: 'new-fixture.zip', size: 128 }];
  dashboard.elements.get('upload-form').listeners.submit({ preventDefault() {} });

  assert.equal(reportElement.hidden, true);
  assert.equal(reportElement.children.length, 0);
  await started;
  releaseUpload();
  for (let attempt = 0; attempt < 30; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    if (dashboard.elements.get('scan-upload-progress').hidden) break;
  }
  assert.equal(reportElement.hidden, true);
  assert.equal(reportElement.children.length, 0);
  assert.doesNotMatch(reportElement.textContent, /Previous scan result/);
});

test('switching scan tabs clears stale global and tab-specific error banners', () => {
  const dashboard = createDashboard({ success: false });
  const globalError = dashboard.elements.get('global-error');
  const githubError = dashboard.elements.get('github-error');
  globalError.textContent = 'The service is temporarily unavailable.';
  globalError.hidden = false;
  githubError.hidden = false;
  dashboard.elements.get('github-tab').listeners.click();
  assert.equal(globalError.hidden, true);
  assert.equal(githubError.hidden, true);

  globalError.textContent = 'The service is temporarily unavailable.';
  globalError.hidden = false;
  githubError.hidden = false;
  dashboard.elements.get('upload-tab').listeners.click();
  assert.equal(globalError.hidden, true);
  assert.equal(githubError.hidden, true);
});

test('renders v2 report schema with risk level, posture, dependency metadata, and limitations', async () => {
  const v2Report = JSON.parse(JSON.stringify(reportFixture));
  v2Report.schemaVersion = '2.0.0';
  v2Report.limitations = [
    'Static-only analysis; runtime exploitability was not evaluated.',
    'Unsupported file formats were skipped.'
  ];
  v2Report.issues.push({
    id: 'LUM-FIND-002',
    ruleId: 'LUM-DEP-OSV',
    checkId: 'dependency_vulnerability_analysis',
    category: 'dependency',
    severity: 'High',
    confidence: 'High',
    title: 'Dependency vulnerability: requests (GHSA-j8r2-6x86-q33q)',
    description: 'Requests leaks headers during redirect',
    cwe: ['CWE-200'],
    cveIds: ['CVE-2023-32681'],
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    fixedVersion: '2.31.1',
    affectedVersionRange: '>= 2.0.0, < 2.31.1',
    dependency: {
      package: 'requests',
      installedVersion: '2.31.0',
      ecosystem: 'PyPI',
      advisoryId: 'GHSA-j8r2-6x86-q33q',
      relationship: 'direct'
    },
    severityRationale: 'High severity advisory with CVSS 7.5',
    remediation: 'Upgrade requests to 2.31.1 or later.'
  });
  v2Report.scan.findingCount = v2Report.issues.length;
  const depCheck = v2Report.scan.checks.find((check) => check.id === 'dependency_vulnerability_analysis');
  if (depCheck) depCheck.findingCount = 1;
  const depCat = v2Report.scan.coverage.categories.find((cat) => cat.id === 'dependency_analysis');
  if (depCat) depCat.findingCount = 1;
  refreshFixtureRisk(v2Report);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: v2Report
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /Risk: Low/);
  assert.match(reportElement.textContent, /Posture: Needs Improvement/);
  assert.match(reportElement.textContent, /69Score/);
  assert.match(reportElement.textContent, /Risk Prioritization/);
  assert.match(reportElement.textContent, /Project risk is Low \(score 31\/100, security score 69\/100\) based on 2 High severity finding/);
  assert.match(reportElement.textContent, /Analysis Limitations/);
  assert.match(reportElement.textContent, /Static-only analysis; runtime exploitability was not evaluated/);
  assert.match(reportElement.textContent, /CVE: CVE-2023-32681/);
  assert.match(reportElement.textContent, /CVSS: 7.5/);
  assert.match(reportElement.textContent, /Package: requests@2.31.0 \(PyPI\)/);
  assert.match(reportElement.textContent, /Fixed in: 2.31.1/);
  assert.match(reportElement.textContent, /Relationship: direct/);
  assert.match(reportElement.textContent, /Dependency declarations discovered: 4/);
  assert.match(reportElement.textContent, /Package versions resolved: 3/);
  assert.match(reportElement.textContent, /Packages submitted to OSV: 3/);
  assert.match(reportElement.textContent, /Packages unresolved: 1/);
  assert.match(reportElement.textContent, /Packages successfully inspected: 2/);
  assert.match(reportElement.textContent, /Packages skipped: 2/);
  assert.match(reportElement.textContent, /Files inspected: 8; skipped: 3; unreadable: 1; unsupported encodings: 1/);
});

test('renders executive summary with distinct risk, scan status, and coverage metrics', async () => {
  const report = JSON.parse(JSON.stringify(reportFixture));
  report.projectName = 'my-secure-repo';
  report.scan.timestamp = '2026-10-30T10:00:00Z';
  report.scan.durationMs = 245;
  refreshFixtureRisk(report);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.hidden, false);
  assert.match(reportElement.textContent, /Executive Security Summary/);
  assert.match(reportElement.textContent, /Project: my-secure-repo/);
  assert.match(reportElement.textContent, /Scan date: 2026-10-30T10:00:00Z/);
  assert.match(reportElement.textContent, /Duration: 245ms/);
  assert.match(reportElement.textContent, /Risk Posture/);
  assert.match(reportElement.textContent, /Security Score: 84\/100/);
  assert.match(reportElement.textContent, /Risk: Low \(16\/100\)/);
  assert.match(reportElement.textContent, /Scan Completion/);
  assert.match(reportElement.textContent, /Scan Status: Partial/);
  assert.match(reportElement.textContent, /Analysis Coverage/);
  assert.match(reportElement.textContent, /Coverage Status: Partial \(2\/4 checks completed\)/);
  assert.match(reportElement.textContent, /Severity Distribution:/);
  assert.match(reportElement.textContent, /High: 1/);
  assert.match(reportElement.textContent, /Dependencies: 0/);
});

test('prioritizes findings deterministically: Critical > High (direct) > High (transitive) > Medium > Low', async () => {
  const multiReport = JSON.parse(JSON.stringify(reportFixture));
  multiReport.issues = [
    {
      id: 'LUM-FIND-001',
      severity: 'Low',
      confidence: 'Medium',
      title: 'Low Severity Informational Notice',
      description: 'Minor configuration notice.'
    },
    {
      id: 'LUM-FIND-002',
      severity: 'High',
      confidence: 'High',
      cvssScore: 7.5,
      title: 'High Transitive Dependency Issue',
      description: 'Vulnerability in transitive library.',
      dependency: { package: 'transitive-pkg', installedVersion: '1.0.0', relationship: 'transitive' }
    },
    {
      id: 'LUM-FIND-003',
      severity: 'Critical',
      confidence: 'High',
      title: 'Critical Command Injection Flaw',
      description: 'Dynamic execution with shell metacharacters.'
    },
    {
      id: 'LUM-FIND-004',
      severity: 'High',
      confidence: 'High',
      cvssScore: 7.5,
      title: 'High Direct Dependency Issue',
      description: 'Vulnerability in direct library.',
      dependency: { package: 'direct-pkg', installedVersion: '2.0.0', relationship: 'direct' }
    },
    {
      id: 'LUM-FIND-005',
      severity: 'Medium',
      confidence: 'High',
      title: 'Medium Severity Permission Flaw',
      description: 'Excessive default file permissions.'
    }
  ];
  multiReport.scan.findingCount = 5;
  refreshFixtureRisk(multiReport);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: multiReport
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  const text = reportElement.textContent;

  const critIdx = text.indexOf('Critical Command Injection Flaw');
  const highDirectIdx = text.indexOf('High Direct Dependency Issue');
  const highTransIdx = text.indexOf('High Transitive Dependency Issue');
  const medIdx = text.indexOf('Medium Severity Permission Flaw');
  const lowIdx = text.indexOf('Low Severity Informational Notice');

  assert.ok(critIdx !== -1, 'Critical finding rendered');
  assert.ok(highDirectIdx !== -1, 'High direct finding rendered');
  assert.ok(highTransIdx !== -1, 'High transitive finding rendered');
  assert.ok(medIdx !== -1, 'Medium finding rendered');
  assert.ok(lowIdx !== -1, 'Low finding rendered');

  assert.ok(critIdx < highDirectIdx, 'Critical must appear before High (direct)');
  assert.ok(highDirectIdx < highTransIdx, 'High (direct) must appear before High (transitive)');
  assert.ok(highTransIdx < medIdx, 'High (transitive) must appear before Medium');
  assert.ok(medIdx < lowIdx, 'Medium must appear before Low');
});

test('renders expandable finding details and monospace evidence block', async () => {
  const detailReport = JSON.parse(JSON.stringify(reportFixture));
  detailReport.issues[0].origin = 'ast_analysis';
  detailReport.issues[0].cvssVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N';
  detailReport.issues[0].evidence = 'const tls = { rejectUnauthorized: false };';

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: detailReport
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.match(reportElement.textContent, /Technical Details & Evidence/);
  assert.match(reportElement.textContent, /Detection method: ast_analysis/);
  assert.match(reportElement.textContent, /CVSS Vector: CVSS:3\.1/);
  assert.match(reportElement.textContent, /Captured Evidence:/);
  assert.match(reportElement.textContent, /const tls = \{ rejectUnauthorized: false \};/);
  assert.match(reportElement.textContent, /Remediation guidance: Enable certificate verification\./);
});

test('dedicated dependency report distinguishes clean lookups from partial lookups and itemizes advisories', async () => {
  // Test clean lookup first
  const cleanReport = JSON.parse(JSON.stringify(reportFixture));
  cleanReport.issues = [];
  cleanReport.scan.findingsDetected = false;
  cleanReport.scan.findingCount = 0;
  refreshFixtureRisk(cleanReport);
  cleanReport.dependencyAnalysis = {
    source: 'OSV',
    status: 'completed',
    packageCount: 12,
    queriedPackageCount: 12,
    declarationsDiscoveredCount: 12,
    packageVersionsResolvedCount: 12,
    packagesSubmittedToOsvCount: 12,
    packagesSuccessfullyInspectedCount: 12,
    packagesUnresolvedCount: 0,
    packagesSkippedCount: 0,
    advisoriesFoundCount: 0
  };

  const dashboardClean = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: cleanReport
  });
  await submitAndWait(dashboardClean);

  const cleanText = dashboardClean.elements.get('report-section').textContent;
  assert.match(cleanText, /Dependency analysis/);
  assert.match(cleanText, /Clean lookup: All inspected packages were successfully queried/);
  assert.match(cleanText, /0 known vulnerabilities found/);
  assert.match(cleanText, /Packages submitted to OSV: 12/);

  // Test partial lookup with itemized vulnerable dependency
  const partialReport = JSON.parse(JSON.stringify(reportFixture));
  partialReport.dependencyAnalysis = {
    source: 'OSV',
    status: 'partial',
    packageCount: 5,
    queriedPackageCount: 3,
    declarationsDiscoveredCount: 5,
    packageVersionsResolvedCount: 4,
    packagesSubmittedToOsvCount: 3,
    packagesSuccessfullyInspectedCount: 2,
    packagesUnresolvedCount: 1,
    packagesSkippedCount: 2,
    advisoryCount: 1,
    reason: 'advisory_query_partial'
  };
  partialReport.issues = [{
    id: 'LUM-FIND-001',
    ruleId: 'LUM-DEP-OSV',
    category: 'dependency',
    severity: 'High',
    confidence: 'High',
    title: 'Dependency vulnerability: lodash (GHSA-35jh-r3h4-6jhm)',
    description: 'Prototype pollution in lodash',
    cveIds: ['CVE-2020-8203'],
    cvssScore: 7.4,
    fixedVersion: '4.17.19',
    affectedVersionRange: '< 4.17.19',
    dependency: {
      package: 'lodash',
      installedVersion: '4.17.15',
      ecosystem: 'npm',
      relationship: 'direct',
      advisoryId: 'GHSA-35jh-r3h4-6jhm'
    },
    remediation: 'Upgrade lodash to 4.17.19 or higher.'
  }];
  partialReport.scan.findingCount = 1;
  refreshFixtureRisk(partialReport);

  const dashboardPartial = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: partialReport
  });

  test('does not present absent dependency counts as zero or a failed lookup as clean', async () => {
    const report = JSON.parse(JSON.stringify(reportFixture));
    report.dependencyAnalysis = {
      source: 'OSV',
      status: 'failed',
      advisoryCount: null,
      reason: 'advisory_data_unavailable_or_invalid'
    };
    const dashboard = createDashboard({ success: true, sessionId: 'session-test', report });
    await submitAndWait(dashboard);

    const text = dashboard.elements.get('report-section').textContent;
    assert.match(text, /Dependency declarations discovered: Not reported/);
    assert.match(text, /Packages submitted to OSV: Not reported/);
    assert.match(text, /Packages successfully inspected: Not reported/);
    assert.match(text, /Advisories found: Not reported/);
    assert.match(text, /Failed lookup: Dependency security verification failed/);
    assert.doesNotMatch(text, /Clean lookup:/);
  });
  await submitAndWait(dashboardPartial);

  const partialText = dashboardPartial.elements.get('report-section').textContent;
  assert.match(partialText, /Partial lookup: Dependency vulnerability checks could not be fully completed/);
  assert.match(partialText, /Vulnerable Dependencies \(1\):/);
  assert.match(partialText, /lodash@4\.17\.15 \(npm\) \[direct\] — CVE-2020-8203/);
  assert.match(partialText, /CVSS: 7\.4/);
  assert.match(partialText, /Affected: < 4\.17\.19/);
  assert.match(partialText, /Fixed in: 4\.17\.19/);
  assert.match(partialText, /Remediation: Upgrade lodash to 4\.17\.19 or higher\./);
  assert.match(partialText, /Advisory lookup: Verified via OSV/);
});

test('XSS resistance and secret redaction: untrusted HTML tags are treated as plain text and secrets remain redacted', async () => {
  const xssReport = JSON.parse(JSON.stringify(reportFixture));
  xssReport.issues[0].title = '<script>alert("xss-title")</script>';
  xssReport.issues[0].description = '<img src=x onerror=alert("xss-desc")>';
  xssReport.issues[0].evidence = 'Authorization: Bearer [REDACTED_BEARER_TOKEN] <iframe src="evil.com">';
  xssReport.issues[0].file = 'src/<b onmouseover=alert(1)>app.js';

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: xssReport
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  assert.equal(reportElement.innerHTML, '', 'reportElement.innerHTML must be strictly empty (zero HTML injection)');
  const text = reportElement.textContent;
  assert.match(text, /<script>alert\("xss-title"\)<\/script>/);
  assert.match(text, /<img src=x onerror=alert\("xss-desc"\)>/);
  assert.match(text, /\[REDACTED_BEARER_TOKEN\]/);
  assert.match(text, /<iframe src="evil\.com">/);
  assert.doesNotMatch(text, /secret_cleartext_password/);
});

test('Phase 4.4: handles missing, null, malformed, and legacy finding fields gracefully', async () => {
  const legacyReport = JSON.parse(JSON.stringify(reportFixture));
  legacyReport.issues = [
    {
      id: 'LEGACY-001',
      severity: 'Medium',
      title: 'Legacy Finding Without V2 Fields',
      description: 'Finding that uses only legacy recommendation field and lacks CVSS/dependency.',
      recommendation: 'Update your configuration safely.',
      cwe: null,
      cvssScore: null,
      cvssVector: null,
      impactWeight: null,
      dependency: null,
      evidence: null,
      file: null,
      line: null
    }
  ];
  legacyReport.scan.findingCount = 1;
  refreshFixtureRisk(legacyReport);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: legacyReport
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  const text = reportElement.textContent;
  assert.match(text, /Legacy Finding Without V2 Fields/);
  assert.match(text, /Remediation: Update your configuration safely\./);
  assert.doesNotMatch(text, /CVSS: null/);
  assert.doesNotMatch(text, /Risk contribution: null/);
});

test('Phase 4.4: presentation order tie-breaking with identical severity and confidence', async () => {
  const tieReport = JSON.parse(JSON.stringify(reportFixture));
  tieReport.issues = [
    {
      id: 'TIE-003',
      severity: 'High',
      confidence: 'High',
      cvssScore: 7.5,
      title: 'Zeta High CVSS 7.5 Weight 1.5',
      description: 'Discrepancy in access controls.'
    },
    {
      id: 'TIE-001',
      severity: 'High',
      confidence: 'High',
      cvssScore: 8.5,
      title: 'Beta High CVSS 8.5',
      description: 'SQL injection detected.'
    },
    {
      id: 'TIE-002',
      severity: 'High',
      confidence: 'High',
      cvssScore: 7.5,
      title: 'Alpha High CVSS 7.5 Weight 2.0',
      description: 'Command injection pattern.'
    },
    {
      id: 'TIE-004',
      severity: 'High',
      confidence: 'High',
      cvssScore: null,
      impactWeight: 1.0,
      title: 'Gamma High Null CVSS',
      description: 'Hardcoded credentials in settings.'
    }
  ];
  tieReport.scan.findingCount = 4;
  refreshFixtureRisk(tieReport);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: tieReport
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  const text = reportElement.textContent;

  const idxBeta = text.indexOf('Beta High CVSS 8.5');
  const idxAlpha = text.indexOf('Alpha High CVSS 7.5 Weight 2.0');
  const idxZeta = text.indexOf('Zeta High CVSS 7.5 Weight 1.5');
  const idxGamma = text.indexOf('Gamma High Null CVSS');

  assert.ok(idxBeta !== -1 && idxAlpha !== -1 && idxZeta !== -1 && idxGamma !== -1);
  // Higher CVSS (8.5) comes first
  assert.ok(idxBeta < idxAlpha, 'Beta (CVSS 8.5) before Alpha (CVSS 7.5)');
  // Same CVSS (7.5), the authoritative contribution breaks the tie.
  assert.ok(idxAlpha < idxZeta, 'Alpha (weight 5.0) before Zeta (weight 3.5)');
  // Null CVSS comes last among High findings
  assert.ok(idxZeta < idxGamma, 'Zeta (valid CVSS) before Gamma (null CVSS)');
});

test('Phase 4.4: zero findings with partial coverage displays Indeterminate risk and Needs Review posture', async () => {
  const partialClean = JSON.parse(JSON.stringify(reportFixture));
  partialClean.scan.status = 'partial';
  partialClean.scan.coverage.status = 'partial';
  partialClean.scan.findingCount = 0;
  partialClean.scan.findingsDetected = false;
  partialClean.scan.coverage.categories[0].findingCount = 0;
  partialClean.scan.checks[0].findingCount = 0;
  partialClean.issues = [];
  refreshFixtureRisk(partialClean);

  const dashboard = createDashboard({
    success: true,
    sessionId: 'session-test',
    report: partialClean
  });
  await submitAndWait(dashboard);

  const reportElement = dashboard.elements.get('report-section');
  const text = reportElement.textContent;

  assert.match(text, /Risk: Indeterminate/);
  assert.match(text, /Posture: Needs Review/);
  assert.match(text, /Coverage Status: Partial/);
  assert.match(text, /No findings were reported by completed checks, but coverage is incomplete; this is not a clean result\./);
  assert.doesNotMatch(text, /Risk: Minimal/);
  assert.doesNotMatch(text, /Posture: Excellent/);
});
