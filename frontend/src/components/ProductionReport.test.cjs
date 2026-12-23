const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const { transformWithEsbuild } = require('vite');

const componentPath = path.join(__dirname, 'ProductionReport.jsx');
let componentPromise;

function loadProductionReport() {
  if (!componentPromise) {
    componentPromise = (async () => {
      const componentSource = fs.readFileSync(componentPath, 'utf8')
        .replace(/^import ['"]\.\/ProductionReport\.css['"];?\s*/m, '');
      const transformed = await transformWithEsbuild(componentSource, componentPath, {
        loader: 'jsx',
        format: 'cjs',
        jsx: 'transform',
        jsxFactory: 'React.createElement',
        jsxFragment: 'React.Fragment'
      });
      const componentModule = new Module(componentPath, module);
      componentModule.filename = componentPath;
      componentModule.paths = Module._nodeModulePaths(path.dirname(componentPath));
      componentModule._compile(`const React = require('react');\n${transformed.code}`, componentPath);
      return componentModule.exports.default;
    })();
  }
  return componentPromise;
}

const fullCheckDefinitions = [
  ['dockerfile_presence', 'Dockerfile presence', 'completed'],
  ['dockerfile_configuration', 'Dockerfile configuration', 'completed'],
  ['dockerignore_configuration', '.dockerignore configuration', 'completed'],
  ['environment_configuration', 'Environment configuration', 'completed'],
  ['image_metadata', 'Docker image metadata', 'skipped'],
  ['runtime_inspection', 'Runtime inspection', 'skipped'],
  ['secret_pattern_search', 'Hard-coded credential indicators', 'completed'],
  ['sql_injection_pattern_search', 'SQL injection patterns', 'partial'],
  ['os_command_injection_pattern_search', 'OS command injection patterns', 'completed'],
  ['unsafe_deserialization_pattern_search', 'Unsafe deserialization patterns', 'completed'],
  ['dynamic_code_execution_pattern_search', 'Dynamic code execution patterns', 'completed'],
  ['insecure_transport_configuration', 'Insecure transport configuration', 'completed'],
  ['dangerous_application_configuration', 'Dangerous application configuration', 'completed'],
  ['project_structure', 'Project structure', 'completed'],
  ['owasp_top_10', 'OWASP Top 10 assessment', 'unsupported'],
  ['dynamic_vulnerability_testing', 'Dynamic vulnerability testing', 'unsupported'],
  ['dependency_vulnerability_analysis', 'Dependency vulnerability analysis', 'failed'],
  ['exploit_verification', 'Exploit verification', 'unsupported']
];

function makeReport() {
  const checks = fullCheckDefinitions.map(([id, name, status]) => ({
    id,
    name,
    category: id,
    categoryName: name,
    status,
    scope: `${name} scope.`,
    explanation: `${name} explanation.`,
    ...(status !== 'completed'
      ? { reason: { code: 'check_not_completed', message: `${name} was ${status}.` } }
      : {}),
    evidence: {},
    findingCount: 0
  }));
  const counts = Object.fromEntries(
    ['completed', 'partial', 'skipped', 'unsupported', 'failed'].map((status) => [
      status,
      checks.filter((check) => check.status === status).length
    ])
  );
  const status = counts.completed === checks.length ? 'completed' : 'partial';
  return {
    schemaVersion: '2.0.0',
    score: 85,
    status: 'Good',
    issues: [],
    scan: {
      status,
      findingsDetected: false,
      findingCount: 0,
      assessment: 'Coverage is incomplete.',
      checks,
      coverage: {
        status,
        checkCount: checks.length,
        counts
      }
    }
  };
}

async function render(report) {
  const ProductionReport = await loadProductionReport();
  return renderToStaticMarkup(
    React.createElement(ProductionReport, { report })
  );
}

test('renders the complete 18-check inventory and preserves non-completed statuses', async () => {
  const markup = await render(makeReport());

  assert.equal((markup.match(/class="coverage-check /g) || []).length, 18);
  assert.match(markup, /Checks in inventory<\/dt><dd>18/);
  assert.match(markup, /Completed<\/dt><dd>11/);
  assert.match(markup, /Partial<\/dt><dd>1/);
  assert.match(markup, /Skipped<\/dt><dd>2/);
  assert.match(markup, /Unsupported<\/dt><dd>3/);
  assert.match(markup, /Failed<\/dt><dd>1/);
  assert.match(markup, /OWASP Top 10 assessment<\/strong><span class="coverage-check-status">Status: unsupported/);
  assert.match(markup, /Docker image metadata<\/strong><span class="coverage-check-status">Status: skipped/);
  assert.match(markup, /SQL injection patterns<\/strong><span class="coverage-check-status">Status: partial/);
  assert.doesNotMatch(markup, /OWASP Top 10 assessment<\/strong><span class="coverage-check-status">Status: completed/);
  assert.doesNotMatch(markup, /Docker image metadata<\/strong><span class="coverage-check-status">Status: completed/);
  assert.doesNotMatch(markup, /SQL injection patterns<\/strong><span class="coverage-check-status">Status: completed/);
});

test('renders an unknown but valid check and derives totals from the inventory', async () => {
  const report = makeReport();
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
  report.scan.coverage.checkCount = report.scan.checks.length;
  report.scan.coverage.counts.completed += 1;

  const markup = await render(report);
  assert.match(markup, /Checks in inventory<\/dt><dd>19/);
  assert.match(markup, /Future extension analysis<\/strong><span class="coverage-check-status">Status: completed/);
});

test('does not trust coverage aggregates that disagree with the listed checks', async () => {
  const report = makeReport();
  report.scan.coverage.counts.completed = 18;

  const markup = await render(report);
  assert.match(markup, /Coverage summary metadata disagrees with the listed checks/);
  assert.match(markup, /Completed<\/dt><dd>11/);
  assert.match(markup, /Checks in inventory<\/dt><dd>18/);
});

test('does not present a known unsupported check as completed', async () => {
  const report = makeReport();
  const unsupportedCheck = report.scan.checks.find((check) => check.id === 'owasp_top_10');
  unsupportedCheck.status = 'completed';
  delete unsupportedCheck.reason;
  report.scan.coverage.counts.completed += 1;
  report.scan.coverage.counts.unsupported -= 1;

  const markup = await render(report);
  assert.match(markup, /OWASP Top 10 assessment<\/strong><span class="coverage-check-status">Status: invalid/);
  assert.doesNotMatch(markup, /OWASP Top 10 assessment<\/strong><span class="coverage-check-status">Status: completed/);
});

test('renders a versionless report and derives coverage when optional summary metadata is absent', async () => {
  const report = makeReport();
  delete report.schemaVersion;
  delete report.scan.coverage;

  const markup = await render(report);
  assert.match(markup, /Coverage summary metadata is unavailable; totals are derived from the checks listed here/);
  assert.match(markup, /Checks in inventory<\/dt><dd>18/);
  assert.match(markup, /Completed<\/dt><dd>11/);
  assert.match(markup, /OWASP Top 10 assessment<\/strong><span class="coverage-check-status">Status: unsupported/);
});
