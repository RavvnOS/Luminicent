import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { analyzePythonSource } from '../../utils/ast/pythonAstAnalyzer.js';

const corpusDirectory = path.dirname(fileURLToPath(import.meta.url));
const benchmarkRoot = path.resolve(corpusDirectory, '..');
const manifest = JSON.parse(fs.readFileSync(path.join(corpusDirectory, 'manifest.json'), 'utf8'));
const legacyAudit = JSON.parse(fs.readFileSync(path.join(corpusDirectory, 'legacy-audit.json'), 'utf8'));
const unsupported = JSON.parse(fs.readFileSync(path.join(corpusDirectory, 'unsupported-scope.json'), 'utf8'));
const legacyManifest = JSON.parse(fs.readFileSync(
  path.join(benchmarkRoot, legacyAudit.sourceManifest),
  'utf8'
));
const casesById = new Map(manifest.cases.map((benchmarkCase) => [benchmarkCase.id, benchmarkCase]));
const legacyCasesById = new Map(legacyManifest.cases.map((benchmarkCase) => [benchmarkCase.id, benchmarkCase]));
const EXPECTED_LEGACY_CATEGORY_MAPPINGS = {
  sql_injection: 'sql_injection',
  command_injection: 'command_injection',
  cross_site_scripting: 'cross_site_scripting',
  argument_injection: 'argument_injection',
  dynamic_code_execution: 'dynamic_code_execution',
  unsafe_deserialization: 'unsafe_deserialization',
  template_injection: 'template_injection',
  ssrf: 'ssrf',
  credential_indicators: 'hardcoded_credentials',
  tls_and_configuration: 'insecure_configuration',
  weak_cryptography: 'weak_cryptography',
  prototype_pollution: 'prototype_pollution'
};
const EXPECTED_NORMALIZED_CASE_IDS = [
  'python-sql-request-fstring',
  'python-sql-parameterized',
  'python-command-shell-request',
  'python-command-fixed-arguments',
  'python-deserialization-pickle-request',
  'python-deserialization-safe-yaml',
  'python-xss-mark-safe-request',
  'python-xss-mark-safe-escaped',
  'python-weak-hash-ast',
  'python-weak-cipher-pycryptodome',
  'python-credential-synthetic-indicator',
  'python-credential-environment-reference',
  'yaml-tls-verification-disabled',
  'yaml-tls-verification-enabled',
  'npm-lodash-cve-2021-23337',
  'npm-lodash-cve-2021-23337-patched',
  'npm-manifest-without-lock',
  'pypi-urllib3-cve-2024-37891',
  'pypi-urllib3-cve-2024-37891-patched',
  'pypi-manifest-without-lock'
];
const EXPECTED_NORMALIZED_CASE_OUTCOMES = {
  'python-sql-request-fstring': 'vulnerable',
  'python-sql-parameterized': 'safe',
  'python-command-shell-request': 'vulnerable',
  'python-command-fixed-arguments': 'safe',
  'python-deserialization-pickle-request': 'vulnerable',
  'python-deserialization-safe-yaml': 'safe',
  'python-xss-mark-safe-request': 'vulnerable',
  'python-xss-mark-safe-escaped': 'safe',
  'python-weak-hash-ast': 'partial',
  'python-weak-cipher-pycryptodome': 'partial',
  'python-credential-synthetic-indicator': 'partial',
  'python-credential-environment-reference': 'safe',
  'yaml-tls-verification-disabled': 'vulnerable',
  'yaml-tls-verification-enabled': 'safe',
  'npm-lodash-cve-2021-23337': 'vulnerable',
  'npm-lodash-cve-2021-23337-patched': 'safe',
  'npm-manifest-without-lock': 'partial',
  'pypi-urllib3-cve-2024-37891': 'vulnerable',
  'pypi-urllib3-cve-2024-37891-patched': 'safe',
  'pypi-manifest-without-lock': 'partial'
};
const EXPECTED_REGRESSION_PROTECTION_CASES = {
  sql_injection: [
    'sql-unknown-escape-preserves-taint',
    'sql-custom-query-method',
    'sql-parameterized-query'
  ],
  command_injection: [
    'command-conditional-helper-return',
    'command-static-safe',
    'command-custom-exec-method'
  ],
  dynamic_code_execution: [
    'dynamic-eval-static-expression',
    'dynamic-timer-string',
    'dynamic-custom-eval-method'
  ],
  template_injection: [],
  ssrf: [],
  unsafe_deserialization: ['deserialization-unrelated-method'],
  hardcoded_credentials: ['credential-placeholder-doc-example'],
  insecure_configuration: ['tls-verification-enabled', 'config-wildcard-cors'],
  cross_site_scripting: [],
  weak_cryptography: [],
  prototype_pollution: [],
  npm_dependency_vulnerabilities: [],
  python_dependency_vulnerabilities: []
};

function countBy(items, getKey) {
  return Object.fromEntries([...new Set(items.map(getKey))].sort().map((key) => [
    key,
    items.filter((item) => getKey(item) === key).length
  ]));
}

function assertUniqueIds(ids, description) {
  assert.equal(new Set(ids).size, ids.length, `${description} contains duplicate IDs`);
}

function compareNumericVersions(left, right) {
  const leftParts = left.split('.').map(Number);
  const rightParts = right.split('.').map(Number);
  for (let index = 0; index < Math.max(leftParts.length, rightParts.length); index += 1) {
    const difference = (leftParts[index] || 0) - (rightParts[index] || 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

function resolveBenchmarkPath(relativePath) {
  assert.equal(typeof relativePath, 'string');
  assert.ok(relativePath.length > 0);
  assert.equal(path.isAbsolute(relativePath), false, `absolute fixture path: ${relativePath}`);
  const resolved = path.resolve(benchmarkRoot, relativePath);
  const relative = path.relative(benchmarkRoot, resolved);
  assert.ok(
    relative !== '..' &&
      !relative.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(relative),
    `fixture path escapes benchmark root: ${relativePath}`
  );
  return resolved;
}

function readFixture(relativePath) {
  return fs.readFileSync(resolveBenchmarkPath(relativePath), 'utf8');
}

test('corpus records have stable IDs, complete metadata, allowed outcomes, and contained fixtures', () => {
  assert.equal(manifest.schemaVersion, '1.0.0');
  assert.equal(manifest.fixtureRoot, 'corpus/fixtures');
  assert.ok(manifest.cases.length > 0);
  assert.equal(new Set(manifest.cases.map((benchmarkCase) => benchmarkCase.id)).size, manifest.cases.length);
  assert.deepEqual([...manifest.cases.map((benchmarkCase) => benchmarkCase.id)].sort(),
    [...EXPECTED_NORMALIZED_CASE_IDS].sort());
  assert.deepEqual(
    Object.fromEntries(manifest.cases.map(({ id, expectedOutcome }) => [id, expectedOutcome])),
    EXPECTED_NORMALIZED_CASE_OUTCOMES
  );
  assert.deepEqual(
    Object.fromEntries(['partial', 'safe', 'unsupported', 'vulnerable'].map((outcome) => [
      outcome,
      manifest.cases.filter((benchmarkCase) => benchmarkCase.expectedOutcome === outcome).length
    ])),
    { partial: 5, safe: 8, unsupported: 0, vulnerable: 7 }
  );
  assert.equal(manifest.cases.reduce((count, benchmarkCase) =>
    count + benchmarkCase.expectedFindingCount, 0), 16);
  assert.ok(manifest.cases.every((benchmarkCase) => benchmarkCase.regression.isRegression === false));
  assert.equal(
    new Set([...legacyCasesById.keys(), ...casesById.keys()]).size,
    legacyCasesById.size + casesById.size,
    'normalized IDs must not collide with legacy case IDs'
  );

  for (const benchmarkCase of manifest.cases) {
    assert.ok(benchmarkCase.id);
    assert.ok(benchmarkCase.language);
    assert.ok(benchmarkCase.languageVersion);
    assert.ok(benchmarkCase.analysisMode);
    assert.ok(benchmarkCase.category);
    assert.ok(Array.isArray(benchmarkCase.cwe));
    assert.ok(['vulnerable', 'safe', 'partial', 'unsupported'].includes(benchmarkCase.expectedOutcome));
    assert.ok(Array.isArray(benchmarkCase.fixtureFiles) && benchmarkCase.fixtureFiles.length > 0);
    assert.ok(benchmarkCase.expectedRuleFamily);
    assert.equal(benchmarkCase.expectedFindingCount, benchmarkCase.expectedFindings.length);
    assert.ok(benchmarkCase.rationale);
    assert.ok(benchmarkCase.groundTruthReviewer);
    assert.equal(benchmarkCase.groundTruthReviewer.status, 'pending_independent_review');
    assert.equal(benchmarkCase.groundTruthReviewer.reviewer, null);
    assert.ok(benchmarkCase.provenance?.kind);
    assert.ok(Array.isArray(benchmarkCase.provenance.references));
    assert.ok(benchmarkCase.framework === null || typeof benchmarkCase.framework === 'string');
    assert.ok(benchmarkCase.edgeCase);
    assert.equal(typeof benchmarkCase.regression?.isRegression, 'boolean');
    assert.ok(Array.isArray(benchmarkCase.regression?.relatedCaseIds));

    for (const fixturePath of benchmarkCase.fixtureFiles) {
      assert.ok(
        fixturePath.split(/[\\/]/).includes('fixtures'),
        `${benchmarkCase.id}: fixture must remain in an analyzer-excluded directory`
      );
      assert.ok(
        !/(?:^|[\\/])(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|requirements(?:-[^\\/]+|\.[^\\/]+)?\.txt|Pipfile|Pipfile\.lock|pyproject\.toml)$/.test(fixturePath),
        `${benchmarkCase.id}: dependency templates must not be discoverable as live project manifests`
      );
      assert.ok(fs.statSync(resolveBenchmarkPath(fixturePath)).isFile(), `${benchmarkCase.id}: missing ${fixturePath}`);
    }

    if (benchmarkCase.expectedOutcome === 'safe') {
      assert.equal(benchmarkCase.expectedFindingCount, 0, `${benchmarkCase.id}: safe cases cannot expect findings`);
    }
    if (benchmarkCase.expectedOutcome === 'vulnerable') {
      assert.ok(benchmarkCase.expectedFindingCount > 0, `${benchmarkCase.id}: vulnerable case needs expected findings`);
    }

    for (const expected of benchmarkCase.expectedFindings) {
      assert.ok(Array.isArray(expected.ruleIds) && expected.ruleIds.length > 0);
      assert.ok(['verified', 'unverified'].includes(expected.identity?.status));
      const identity = expected.identity;
      if (identity.status === 'verified') {
        assert.ok(benchmarkCase.fixtureFiles.includes(identity.file), `${benchmarkCase.id}: identity file is not a fixture`);
        if (identity.kind === 'dependency-advisory') {
          assert.ok(identity.package);
          assert.ok(identity.version);
          assert.ok(identity.advisoryId);
          assert.ok(identity.pointer || Number.isInteger(identity.line));
          continue;
        }
        assert.ok(Number.isInteger(identity.line) && identity.line > 0);
        const lines = readFixture(identity.file).split(/\r?\n/);
        assert.ok(identity.line <= lines.length, `${benchmarkCase.id}: identity line is out of range`);
        if (identity.anchor) {
          assert.ok(lines[identity.line - 1].includes(identity.anchor), `${benchmarkCase.id}: anchor missing at expected line`);
        }
        if (identity.column !== undefined) {
          assert.ok(Number.isInteger(identity.column) && identity.column > 0);
          assert.equal(
            lines[identity.line - 1].indexOf(identity.anchor) + 1,
            identity.column,
            `${benchmarkCase.id}: identity column does not match anchor`
          );
        }
      } else {
        assert.ok(expected.identity.reason, `${benchmarkCase.id}: unverified identity needs a reason`);
      }
    }
  }
});

test('Python XSS corpus fixtures match the bounded analyzer results', () => {
  for (const id of ['python-xss-mark-safe-request', 'python-xss-mark-safe-escaped']) {
    const benchmarkCase = casesById.get(id);
    const source = readFixture(benchmarkCase.fixtureFiles[0]);
    const result = analyzePythonSource(source);

    assert.equal(result.parseStatus, 'complete', `${id}: fixture analysis must complete`);
    assert.equal(result.findings.length, benchmarkCase.expectedFindingCount, `${id}: finding count`);
    assert.deepEqual(
      result.findings.map(({ ruleId, line }) => ({ ruleId, line })),
      benchmarkCase.expectedFindings.map((finding) => ({
        ruleId: finding.ruleIds[0],
        line: finding.sink?.line
      }))
    );
  }
});

test('all supported categories link valid legacy and corpus cases with positive, safe, and edge examples', () => {
  assert.equal(legacyManifest.cases.length, manifest.legacyManifest.caseCount);
  for (const category of manifest.coverage) {
    for (const field of ['legacyCaseIds', 'legacyEdgeCaseIds', 'regressionCaseIds', 'caseIds']) {
      assertUniqueIds(category[field], `${category.category}.${field}`);
    }
    const linkedLegacyIds = [
      ...category.legacyCaseIds,
      ...category.legacyEdgeCaseIds,
      ...category.regressionCaseIds
    ];
    const relatedLegacyIds = (category.relatedLegacyCases || []).map((reference) => reference.caseId);
    assertUniqueIds(relatedLegacyIds, `${category.category}.relatedLegacyCases`);
    for (const id of linkedLegacyIds) {
      assert.ok(legacyCasesById.has(id), `${category.category}: missing legacy case ${id}`);
    }
    for (const id of relatedLegacyIds) {
      assert.ok(legacyCasesById.has(id), `${category.category}: missing related legacy case ${id}`);
    }
    for (const id of category.caseIds) {
      assert.ok(casesById.has(id), `${category.category}: missing corpus case ${id}`);
      assert.equal(casesById.get(id).category, category.category);
    }
    const allCases = [
      ...category.legacyCaseIds.map((id) => legacyCasesById.get(id)),
      ...category.caseIds.map((id) => casesById.get(id))
    ];
    assert.ok(
      allCases.some((benchmarkCase) => benchmarkCase.expectedOutcome === 'vulnerable' ||
        benchmarkCase.expectedOutcome === 'partial'),
      `${category.category}: no positive or explicitly partial example`
    );
    assert.ok(
      allCases.some((benchmarkCase) =>
        benchmarkCase.expectedOutcome === 'safe' ||
        (benchmarkCase.expectedOutcome === 'partial' &&
          benchmarkCase.expectedFindings.length === 0) ||
        (benchmarkCase.safeNegativeExamples?.length > 0 &&
          benchmarkCase.safeNegativeExamples.every((example) =>
            typeof example.source === 'string' &&
            typeof example.rationale === 'string' &&
            (typeof example.file === 'string' &&
              benchmarkCase.files?.[example.file]?.includes(example.source)) ||
            (typeof example.fixture === 'string' &&
              readFixture(example.fixture).includes(example.source))
          ))
      ),
      `${category.category}: no safe or explicitly partial no-finding example`
    );
    assert.ok(
      category.legacyEdgeCaseIds.length > 0 ||
        category.caseIds.some((id) => casesById.get(id).edgeCase) ||
        allCases.some((benchmarkCase) =>
          benchmarkCase.expectedOutcome === 'partial' &&
          benchmarkCase.safeNegativeExamples?.length > 0
        ),
      `${category.category}: no edge-case classification`
    );
  }
});

test('legacy category mapping reconciles every case and outcome without counting related edge references', () => {
  const mappings = manifest.legacyCategoryMappings;
  assert.ok(Array.isArray(mappings));
  assertUniqueIds(mappings.map((mapping) => mapping.legacyCategory), 'legacy category mappings');
  assertUniqueIds(mappings.map((mapping) => mapping.canonicalCategory), 'canonical category mappings');
  assert.deepEqual(
    Object.fromEntries(mappings.map((mapping) => [mapping.legacyCategory, mapping.canonicalCategory])),
    EXPECTED_LEGACY_CATEGORY_MAPPINGS
  );
  assert.deepEqual(
    [...new Set(legacyManifest.cases.map((benchmarkCase) => benchmarkCase.category))].sort(),
    Object.keys(EXPECTED_LEGACY_CATEGORY_MAPPINGS).sort()
  );

  const mappingByLegacyCategory = new Map(mappings.map((mapping) =>
    [mapping.legacyCategory, mapping]
  ));
  for (const benchmarkCase of legacyManifest.cases) {
    const mapping = mappingByLegacyCategory.get(benchmarkCase.category);
    assert.ok(mapping, `${benchmarkCase.id}: legacy category has no mapping`);
    assert.ok(mapping.canonicalCategory);
  }

  const coverageByCategory = new Map(manifest.coverage.map((category) =>
    [category.category, category]
  ));
  for (const mapping of mappings) {
    const matchingCases = legacyManifest.cases.filter((benchmarkCase) =>
      mappingByLegacyCategory.get(benchmarkCase.category).canonicalCategory === mapping.canonicalCategory
    );
    assert.equal(matchingCases.length, mapping.legacyCaseCount, `${mapping.legacyCategory}: case count mismatch`);

    const coverageCategory = coverageByCategory.get(mapping.canonicalCategory);
    if (!coverageCategory) {
      assert.equal(mapping.canonicalCategory, 'argument_injection');
      assert.equal(matchingCases.length, 1);
      assert.equal(matchingCases[0].id, 'command-argument-array-tainted');
      assert.equal(matchingCases[0].expectedOutcome, 'partial');
      assert.equal(matchingCases[0].category, 'argument_injection');
      continue;
    }
    assert.deepEqual(
      [...coverageCategory.legacyCaseIds].sort(),
      matchingCases.map((benchmarkCase) => benchmarkCase.id).sort(),
      `${mapping.canonicalCategory}: primary legacy membership must match the mapping`
    );
    for (const id of coverageCategory.legacyEdgeCaseIds) {
      const edgeCase = legacyCasesById.get(id);
      assert.equal(
        mappingByLegacyCategory.get(edgeCase.category).canonicalCategory,
        mapping.canonicalCategory,
        `${id}: related edge reference is not in the primary category`
      );
    }
  }

  assert.equal(
    mappings.reduce((total, mapping) => total + mapping.legacyCaseCount, 0),
    legacyManifest.cases.length
  );
  const allPrimaryLegacyIds = manifest.coverage.flatMap((category) => category.legacyCaseIds);
  assertUniqueIds(allPrimaryLegacyIds, 'primary legacy category membership');
  const mappedCoverageCaseCount = legacyManifest.cases.filter((benchmarkCase) => {
    const canonicalCategory = mappingByLegacyCategory.get(benchmarkCase.category).canonicalCategory;
    return coverageByCategory.has(canonicalCategory);
  }).length;
  assert.equal(allPrimaryLegacyIds.length, mappedCoverageCaseCount);
  assert.equal(manifest.legacyReconciliation.caseCount, legacyManifest.cases.length);
  assert.deepEqual(
    countBy(legacyManifest.cases, (benchmarkCase) => benchmarkCase.expectedOutcome),
    manifest.legacyReconciliation.expectedOutcomeCounts
  );
  assert.equal(
    Object.values(manifest.legacyReconciliation.expectedOutcomeCounts)
      .reduce((total, count) => total + count, 0),
    manifest.legacyReconciliation.caseCount
  );

  const argumentCase = legacyCasesById.get('command-argument-array-tainted');
  const commandCoverage = coverageByCategory.get('command_injection');
  assert.equal(commandCoverage.legacyCaseIds.includes(argumentCase.id), false);
  assert.equal(commandCoverage.legacyEdgeCaseIds.includes(argumentCase.id), false);
  assert.deepEqual(commandCoverage.relatedLegacyCases, [{
    caseId: argumentCase.id,
    relation: 'argument-array command-adjacent edge case',
    primaryCategory: 'argument_injection',
    expectedOutcome: 'partial',
    countsAsCategoryMember: false
  }]);
  assert.equal(
    mappingByLegacyCategory.get(argumentCase.category).canonicalCategory,
    'argument_injection'
  );
});

test('regressionCaseIds remain unique baseline guards, not claims of historical regressions', () => {
  assert.match(manifest.coverageReferenceSemantics.regressionCaseIds, /baseline[- ]guard/i);
  assert.match(manifest.coverageReferenceSemantics.regressionCaseIds, /does not establish a historical defect/i);
  const mappingByLegacyCategory = new Map(manifest.legacyCategoryMappings.map((mapping) =>
    [mapping.legacyCategory, mapping.canonicalCategory]
  ));

  const actual = Object.fromEntries(manifest.coverage.map((category) =>
    [category.category, category.regressionCaseIds]
  ));
  assert.deepEqual(actual, EXPECTED_REGRESSION_PROTECTION_CASES);
  const regressionIds = manifest.coverage.flatMap((category) => category.regressionCaseIds);
  assertUniqueIds(regressionIds, 'regression-protection references');
  for (const category of manifest.coverage) {
    for (const id of category.regressionCaseIds) {
      const benchmarkCase = legacyCasesById.get(id);
      assert.ok(benchmarkCase, `${category.category}: missing regression-protection case ${id}`);
      assert.equal(
        mappingByLegacyCategory.get(benchmarkCase.category),
        category.category,
        `${id}: regression-protection reference is in the wrong category`
      );
    }
  }
});

test('legacy IDs are preserved and audited label changes match the current manifest', () => {
  const currentIds = [...legacyCasesById.keys()].sort();
  assertUniqueIds(legacyManifest.cases.map((benchmarkCase) => benchmarkCase.id), 'legacy case IDs');
  const baselineIds = new Set(legacyAudit.preservedCaseIds);
  assert.equal(baselineIds.size, legacyAudit.originalCaseCount);
  assert.ok(legacyAudit.preservedCaseIds.every((id) => legacyCasesById.has(id)));
  const addedIds = manifest.legacyManifest.addedCaseIds;
  assert.deepEqual(
    currentIds.filter((id) => !baselineIds.has(id)).sort(),
    [...addedIds].sort()
  );
  assert.equal(currentIds.length, baselineIds.size + addedIds.length);
  assert.equal(legacyManifest.labelReview.status, 'not_independently_reviewed');

  for (const benchmarkCase of legacyManifest.cases) {
    assert.ok(benchmarkCase.category);
    assert.ok(['vulnerable', 'safe', 'partial', 'unsupported'].includes(benchmarkCase.expectedOutcome));
    assert.ok(benchmarkCase.checkId);
    assert.ok(benchmarkCase.rationale);
    assert.ok(benchmarkCase.files && typeof benchmarkCase.files === 'object');
    assert.ok(Array.isArray(benchmarkCase.expectedFindings));
    for (const [fixturePath, content] of Object.entries(benchmarkCase.files)) {
      assert.equal(path.isAbsolute(fixturePath), false, `${benchmarkCase.id}: absolute legacy fixture path`);
      assert.ok(!fixturePath.split(/[\\/]/).includes('..'), `${benchmarkCase.id}: escaping legacy fixture path`);
      assert.equal(typeof content, 'string', `${benchmarkCase.id}: fixture content must be text`);
    }
    for (const expected of benchmarkCase.expectedFindings) {
      assert.ok(['verified', 'unverified'].includes(expected.identityStatus));
      if (expected.identityStatus === 'verified') {
        assert.ok(expected.sourceSpan || expected.sinkIdentity);
        assert.ok(benchmarkCase.files[expected.file]);
      } else {
        assert.ok(expected.identityUnverifiedReason);
      }
    }
  }

  for (const correction of legacyAudit.labelCorrections) {
    const benchmarkCase = legacyCasesById.get(correction.caseId);
    assert.ok(benchmarkCase, `missing corrected legacy case ${correction.caseId}`);
    for (const [field, value] of Object.entries(correction.to)) {
      assert.equal(benchmarkCase[field], value, `${correction.caseId}: ${field} correction not applied`);
    }
  }

  const expectedFindings = legacyAudit.preservedCaseIds.flatMap((id) =>
    legacyCasesById.get(id).expectedFindings || []
  );
  assert.equal(expectedFindings.length, legacyAudit.expectedFindingIdentityAudit.expectedFindingCount);
  assert.equal(
    expectedFindings.filter((expected) => expected.identityStatus === 'verified').length,
    legacyAudit.expectedFindingIdentityAudit.verifiedAstSpans
  );
  assert.equal(
    expectedFindings.filter((expected) => expected.identityStatus === 'unverified').length,
    legacyAudit.expectedFindingIdentityAudit.unverifiedTextOrConfigurationIdentities
  );
});

test('dependency cases agree with pinned manifests and cited OSV advisory snapshots', () => {
  const dependencyCases = manifest.cases.filter((benchmarkCase) =>
    benchmarkCase.category.endsWith('_dependency_vulnerabilities')
  );
  for (const benchmarkCase of dependencyCases) {
    if (benchmarkCase.provenance.kind !== 'public_advisory') continue;
    const snapshotPath = benchmarkCase.provenance.snapshot;
    assert.ok(snapshotPath);
    const snapshot = JSON.parse(readFixture(snapshotPath));
    assert.ok(benchmarkCase.provenance.references.includes(snapshot.source));

    for (const expected of benchmarkCase.expectedFindings) {
      assert.equal(expected.identity.advisoryId, snapshot.id);
      const affected = snapshot.affected.find((record) =>
        record.package.name === expected.identity.package &&
        record.package.ecosystem.toLowerCase() ===
          (benchmarkCase.category.startsWith('npm_') ? 'npm' : 'pypi')
      );
      assert.ok(affected, `${benchmarkCase.id}: advisory does not name expected package`);
      const fixedVersions = affected.ranges.flatMap((range) =>
        range.events.map((event) => event.fixed).filter(Boolean)
      );
      const versionBranch = expected.identity.version.split('.').slice(0, 2).join('.');
      const branchFix = fixedVersions.find((version) =>
        version.split('.').slice(0, 2).join('.') === versionBranch
      );
      assert.ok(branchFix, `${benchmarkCase.id}: no cited fixed version for the package branch`);
      assert.ok(compareNumericVersions(expected.identity.version, branchFix) < 0);
      assert.ok(benchmarkCase.fixtureFiles.includes(expected.identity.file));
    }
  }

  const npmVulnerable = casesById.get('npm-lodash-cve-2021-23337');
  const npmLock = JSON.parse(readFixture(npmVulnerable.fixtureFiles.find((file) => file.endsWith('package-lock.json.fixture'))));
  assert.equal(npmLock.packages['node_modules/lodash'].version, '4.17.20');
  const npmPatched = casesById.get('npm-lodash-cve-2021-23337-patched');
  const patchedLock = JSON.parse(readFixture(npmPatched.fixtureFiles.find((file) => file.endsWith('package-lock.json.fixture'))));
  assert.equal(patchedLock.packages['node_modules/lodash'].version, '4.17.21');

  assert.match(readFixture('corpus/fixtures/pypi/urllib3-vulnerable/requirements.txt.fixture'), /^urllib3==1\.26\.18$/m);
  assert.match(readFixture('corpus/fixtures/pypi/urllib3-patched/requirements.txt.fixture'), /^urllib3==1\.26\.19$/m);
  assert.ok(casesById.get('npm-manifest-without-lock').expectedOutcome === 'partial');
  assert.ok(casesById.get('pypi-manifest-without-lock').expectedOutcome === 'partial');
});

test('unsupported categories are excluded from supported benchmark coverage', () => {
  const supported = new Set(manifest.coverage.map((category) => category.category));
  for (const entry of unsupported.categories) {
    assert.ok(entry.category);
    assert.ok(['not_benchmarked', 'not_supported'].includes(entry.status));
    assert.ok(entry.reason);
    assert.equal(supported.has(entry.category), false);
  }
});
