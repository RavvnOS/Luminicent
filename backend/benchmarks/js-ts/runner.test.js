import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  BENCHMARK_REPORT_SCHEMA_VERSION,
  BENCHMARK_VERSION,
  calculateMetrics,
  evaluateCase,
  runBenchmark,
  summarizeOutcomes,
  validateBenchmarkReport
} from './runner.js';
import { parseSource } from '../../utils/ast/parser.js';
import { createSinkIdentity } from '../../utils/findingIdentity.js';

const manifestPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'cases.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const corpusManifestPath = path.resolve(path.dirname(manifestPath), '../corpus/manifest.json');
const corpusManifest = JSON.parse(fs.readFileSync(corpusManifestPath, 'utf8'));
const TEST_CHECK_ID = 'sql_injection_pattern_search';

function makeExpectedSink(start, options = {}) {
  return {
    ruleId: options.ruleId || 'LUM-INJ-001',
    ...(options.acceptedRuleIds ? { acceptedRuleIds: options.acceptedRuleIds } : {}),
    file: options.file || 'src/app.js',
    line: options.line || 4,
    identityStatus: 'verified',
    sourceSpan: { start, end: start + 10 },
    ...(options.expectedFields || {})
  };
}

function makeExpectedSinkIdentity(start, options = {}) {
  const expected = makeExpectedSink(start, options);
  const sinkIdentity = createSinkIdentity({
    ruleId: expected.ruleId,
    checkId: TEST_CHECK_ID,
    file: expected.file,
    sourceSpan: expected.sourceSpan
  });
  const { sourceSpan, ...identityExpected } = expected;
  return { ...identityExpected, sinkIdentity };
}

function makeUnverifiedExpectedSink(options = {}) {
  return {
    ruleId: options.ruleId || 'LUM-INJ-001',
    file: options.file || 'src/app.js',
    line: options.line || 4,
    identityStatus: 'unverified',
    identityUnverifiedReason:
      options.identityUnverifiedReason || 'No stable finding identity is available'
  };
}

function makeActualSink(start, options = {}) {
  return {
    ruleId: options.ruleId || 'LUM-INJ-001',
    checkId: options.checkId || TEST_CHECK_ID,
    file: options.file || 'src/app.js',
    line: options.line || 4,
    sourceSpan: { start, end: start + 10 },
    evidence: options.evidence || 'SQL sink',
    ...(options.findingFields || {})
  };
}

function evaluateFindingCase({
  id = 'finding-accounting',
  expectedOutcome = 'vulnerable',
  expectedFindings = [],
  issues = [],
  checkId = TEST_CHECK_ID,
  analysisStatus = 'completed',
  category = 'sql_injection',
  language = null,
  repositoryId = null,
  files = {}
} = {}) {
  return evaluateCase({
    id,
    category,
    expectedOutcome,
    checkId,
    rationale: 'Synthetic finding-accounting test case',
    language,
    repositoryId,
    files,
    expectedFindings
  }, {
    issues,
    scan: { checks: [{ id: checkId, status: analysisStatus }] }
  });
}

function assertFindingCountInvariants(result, eligibleExpected, eligibleActual) {
  assert.equal(
    result.findingOutcomes.truePositives + result.findingOutcomes.falseNegatives,
    eligibleExpected
  );
  assert.equal(
    result.findingOutcomes.truePositives + result.findingOutcomes.falsePositives,
    eligibleActual
  );
}

function breakdownTotals(breakdown) {
  return [ ...breakdown.groups, breakdown.unattributed ].reduce((totals, group) => ({
    truePositives: totals.truePositives + group.truePositives,
    falsePositives: totals.falsePositives + group.falsePositives,
    falseNegatives: totals.falseNegatives + group.falseNegatives
  }), {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  });
}

test('benchmark manifest has unique, categorized, explicitly labeled cases', () => {
  const ids = manifest.cases.map((benchmarkCase) => benchmarkCase.id);
  assert.equal(manifest.cases.length, 41);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(manifest.cases.every((benchmarkCase) =>
    benchmarkCase.category &&
    ['vulnerable', 'safe', 'partial', 'unsupported'].includes(benchmarkCase.expectedOutcome) &&
    benchmarkCase.files &&
    benchmarkCase.rationale
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'sql-two-sinks-one-line' &&
    benchmarkCase.expectedFindings.length === 2
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.expectedOutcome === 'partial'
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'sql-dynamic-import-partial-multi-sink' &&
    benchmarkCase.expectedOutcome === 'partial' &&
    benchmarkCase.expectedFindings.length === 2
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'command-argument-array-tainted' &&
    benchmarkCase.category === 'argument_injection' &&
    benchmarkCase.expectedOutcome === 'partial'
  ));
  for (const id of ['dynamic-eval-static-expression', 'dynamic-timer-string']) {
    const benchmarkCase = manifest.cases.find((item) => item.id === id);
    assert.equal(benchmarkCase.expectedOutcome, 'safe');
    assert.deepEqual(benchmarkCase.expectedFindings, []);
  }
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'credential-synthetic-provider-token' &&
    benchmarkCase.expectedOutcome === 'partial'
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'config-wildcard-cors' &&
    benchmarkCase.expectedOutcome === 'partial'
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'command-promise-rejection-callback' &&
    benchmarkCase.expectedOutcome === 'vulnerable' &&
    benchmarkCase.checkId === 'os_command_injection_pattern_search'
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'template-ejs-request-source' &&
    benchmarkCase.expectedOutcome === 'partial' &&
    benchmarkCase.checkId === 'server_side_template_injection_pattern_search'
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'template-ejs-static-source-partial' &&
    benchmarkCase.expectedOutcome === 'partial' &&
    benchmarkCase.expectedFindings.length === 0
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.id === 'prototype-pollution-define-property-partial' &&
    benchmarkCase.expectedOutcome === 'partial' &&
    benchmarkCase.expectedFindings.length === 1
  ));
  assert.ok(manifest.cases.some((benchmarkCase) =>
    benchmarkCase.expectedOutcome === 'unsupported'
  ));
  const expectedFindings = manifest.cases.flatMap((benchmarkCase) =>
    benchmarkCase.expectedFindings || []
  );
  assert.equal(expectedFindings.length, 31);
  assert.ok(expectedFindings.every((expected) =>
    (expected.identityStatus === 'verified' &&
      Number.isInteger(expected.sourceSpan?.start) &&
      Number.isInteger(expected.sourceSpan?.end) &&
      expected.sourceSpan.end > expected.sourceSpan.start) ||
    (expected.identityStatus === 'unverified' &&
      typeof expected.identityUnverifiedReason === 'string')
  ));

  const verified = expectedFindings.filter((expected) =>
    expected.identityStatus === 'verified'
  );
  const unverified = expectedFindings.filter((expected) =>
    expected.identityStatus === 'unverified'
  );
  assert.equal(verified.length, 27);
  assert.equal(unverified.length, 4);
  for (const benchmarkCase of manifest.cases) {
    for (const expected of benchmarkCase.expectedFindings || []) {
      if (expected.identityStatus !== 'verified') continue;
      const source = benchmarkCase.files[expected.file];
      const ast = parseSource(source, { filePath: expected.file }).ast;
      const calls = [];
      const walk = (node) => {
        if (!node || typeof node !== 'object' || typeof node.type !== 'string') return;
        if (['CallExpression', 'NewExpression'].includes(node.type)) calls.push(node);
        for (const [key, value] of Object.entries(node)) {
          if (['loc', 'range', 'tokens', 'comments'].includes(key)) continue;
          if (Array.isArray(value)) value.forEach(walk);
          else if (value && typeof value === 'object' && typeof value.type === 'string') {
            walk(value);
          }
        }
      };
      walk(ast);
      assert.equal(calls.filter((call) =>
        call.start === expected.sourceSpan.start &&
        call.end === expected.sourceSpan.end &&
        call.loc.start.line === expected.line &&
        (!expected.sinkContains ||
          source.slice(call.start, call.end).includes(expected.sinkContains))
      ).length, 1, `${benchmarkCase.id} expected span must identify exactly one sink call`);
    }
  }
});

test('finding-level TP, FP, and FN counts satisfy eligible-scope invariants', () => {
  const expected = makeExpectedSink(20);
  const matched = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(20)]
  });
  assert.deepEqual(matched.findingOutcomes, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0
  });
  assert.equal(matched.excludedFromAccuracy, false);
  assertFindingCountInvariants(matched, 1, 1);

  const missing = evaluateFindingCase({ expectedFindings: [expected] });
  assert.deepEqual(missing.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 1
  });
  assert.equal(missing.excludedFromAccuracy, false);
  assertFindingCountInvariants(missing, 1, 0);

  const safeFinding = evaluateFindingCase({
    expectedOutcome: 'safe',
    issues: [makeActualSink(20)]
  });
  assert.deepEqual(safeFinding.findingOutcomes, {
    truePositives: 0,
    falsePositives: 1,
    falseNegatives: 0
  });
  assert.equal(calculateMetrics([safeFinding]).findingLevel.falsePositives, 1);
  assertFindingCountInvariants(safeFinding, 0, 1);

  const unrelated = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(60)]
  });
  assert.deepEqual(unrelated.findingOutcomes, {
    truePositives: 0,
    falsePositives: 1,
    falseNegatives: 1
  });
  assertFindingCountInvariants(unrelated, 1, 1);
});

test('one-to-one matching counts distinct expected and actual sinks exactly once', () => {
  const firstExpected = makeExpectedSink(20);
  const secondExpected = makeExpectedSink(60);

  const twoExpectedOneActual = evaluateFindingCase({
    expectedFindings: [firstExpected, secondExpected],
    issues: [makeActualSink(20)]
  });
  assert.deepEqual(twoExpectedOneActual.findingOutcomes, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 1
  });
  assertFindingCountInvariants(twoExpectedOneActual, 2, 1);

  const oneExpectedTwoActual = evaluateFindingCase({
    expectedFindings: [firstExpected],
    issues: [makeActualSink(20), makeActualSink(60)]
  });
  assert.deepEqual(oneExpectedTwoActual.findingOutcomes, {
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 0
  });
  assertFindingCountInvariants(oneExpectedTwoActual, 1, 2);

  const twoExpectedTwoActual = evaluateFindingCase({
    expectedFindings: [firstExpected, secondExpected],
    issues: [makeActualSink(20), makeActualSink(60)]
  });
  assert.deepEqual(twoExpectedTwoActual.findingOutcomes, {
    truePositives: 2,
    falsePositives: 0,
    falseNegatives: 0
  });
  assertFindingCountInvariants(twoExpectedTwoActual, 2, 2);
});

test('category similarity cannot match a different sink, file, or incompatible rule', () => {
  const expected = makeExpectedSink(20);
  const differentSink = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(60)]
  });
  const differentFile = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(20, {
      file: 'src/other.js',
      findingFields: { locations: [{ file: 'src/app.js', line: 4 }] }
    })]
  });
  const differentRule = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(20, { ruleId: 'LUM-INJ-999' })]
  });

  for (const result of [differentSink, differentFile, differentRule]) {
    assert.deepEqual(result.findingOutcomes, {
      truePositives: 0,
      falsePositives: 1,
      falseNegatives: 1
    });
    assertFindingCountInvariants(result, 1, 1);
  }
});

test('maximum matching is deterministic across overlapping-rule input permutations', () => {
  const broadExpected = makeExpectedSink(20, {
    ruleId: 'RULE-B',
    acceptedRuleIds: ['RULE-A', 'RULE-B']
  });
  const specificExpected = makeExpectedSink(20, { ruleId: 'RULE-A' });
  const ruleAFinding = makeActualSink(20, { ruleId: 'RULE-A' });
  const ruleBFinding = makeActualSink(20, { ruleId: 'RULE-B' });
  const evaluate = (expectedFindings, issues) => evaluateFindingCase({
    expectedFindings,
    issues
  });
  const summarize = (result) => ({
    findingOutcomes: result.findingOutcomes,
    matchedPairs: result.evidenceFindings.map(({ expectedFinding, findingIndex }) => [
      expectedFinding.ruleId,
      result.findings[findingIndex].ruleId
    ]),
    missing: result.missingExpectedFindings.map((expected) => expected.ruleId),
    unexpected: result.unexpectedFindings.map((finding) => finding.ruleId)
  });
  const permutations = [
    evaluate([broadExpected, specificExpected], [ruleAFinding, ruleBFinding]),
    evaluate([broadExpected, specificExpected], [ruleBFinding, ruleAFinding]),
    evaluate([specificExpected, broadExpected], [ruleAFinding, ruleBFinding]),
    evaluate([specificExpected, broadExpected], [ruleBFinding, ruleAFinding])
  ];
  const first = permutations[0];

  assert.deepEqual(first.findingOutcomes, {
    truePositives: 2,
    falsePositives: 0,
    falseNegatives: 0
  });
  for (const result of permutations) {
    assert.deepEqual(result.findingOutcomes, {
      truePositives: 2,
      falsePositives: 0,
      falseNegatives: 0
    });
    assert.deepEqual(summarize(first), summarize(result));
    assertFindingCountInvariants(result, 2, 2);
  }
  assert.deepEqual(summarize(first).matchedPairs, [
    ['RULE-B', 'RULE-B'],
    ['RULE-A', 'RULE-A']
  ]);
});

test('duplicate expected identities are rejected instead of inflating expected counts', () => {
  const expected = makeExpectedSink(20);
  assert.throws(() => evaluateFindingCase({
    expectedFindings: [expected, { ...expected, sourceSpan: { ...expected.sourceSpan } }],
    issues: [makeActualSink(20)]
  }), /Duplicate expected finding identity/);
});

test('equivalent source-span and scanner sink identities are duplicate expectations', () => {
  const bySpan = makeExpectedSink(20);
  const bySinkIdentity = makeExpectedSinkIdentity(20);
  const issues = [makeActualSink(20)];

  for (const expectedFindings of [
    [bySpan, bySinkIdentity],
    [bySinkIdentity, bySpan]
  ]) {
    assert.throws(() => evaluateFindingCase({
      expectedFindings,
      issues
    }), /Duplicate expected finding identity/);
  }
});

test('canonical expected identities respect sink rules, spans, and scanner path normalization', () => {
  const differentSpans = evaluateFindingCase({
    expectedFindings: [makeExpectedSink(20), makeExpectedSink(60)],
    issues: [makeActualSink(20), makeActualSink(60)]
  });
  assert.deepEqual(differentSpans.findingOutcomes, {
    truePositives: 2,
    falsePositives: 0,
    falseNegatives: 0
  });
  assertFindingCountInvariants(differentSpans, 2, 2);

  const differentRules = evaluateFindingCase({
    expectedFindings: [
      makeExpectedSink(20, { ruleId: 'RULE-A' }),
      makeExpectedSink(20, { ruleId: 'RULE-B' })
    ],
    issues: [
      makeActualSink(20, { ruleId: 'RULE-A' }),
      makeActualSink(20, { ruleId: 'RULE-B' })
    ]
  });
  assert.deepEqual(differentRules.findingOutcomes, {
    truePositives: 2,
    falsePositives: 0,
    falseNegatives: 0
  });
  assertFindingCountInvariants(differentRules, 2, 2);

  assert.throws(() => evaluateFindingCase({
    expectedFindings: [
      makeExpectedSink(20, { file: 'src\\app.js' }),
      makeExpectedSinkIdentity(20, { file: 'src/app.js' })
    ]
  }), /Duplicate expected finding identity/);

  assert.doesNotThrow(() => evaluateFindingCase({
    expectedFindings: [
      makeExpectedSink(20, { file: 'src/./app.js' }),
      makeExpectedSinkIdentity(20, { file: 'src/app.js' })
    ]
  }));
});

test('unverified duplicate expectations retain their explicit unresolved status', () => {
  const expected = {
    ...makeExpectedSinkIdentity(20),
    identityStatus: 'unverified',
    identityUnverifiedReason: 'Synthetic expectation is not identity-verified'
  };
  const result = evaluateFindingCase({
    expectedFindings: [expected, { ...expected }]
  });

  assert.equal(result.identityUnverifiedExpectationCount, 2);
  assert.equal(result.excludedFromAccuracy, true);
  assert.equal(result.expectationStatus, 'identity_unverified');
});

test('source trace mismatch affects evidence completeness, not sink identity', () => {
  const expected = makeExpectedSink(20, {
    expectedFields: {
      requireTaintTrace: true,
      sourceContains: 'req.query.expected'
    }
  });
  const result = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(20, {
      findingFields: {
        taintTrace: {
          source: { expression: 'req.query.different' },
          sink: { expression: 'db.query(sql)' },
          steps: []
        }
      }
    })]
  });

  assert.equal(result.findingOutcomes.truePositives, 1);
  assert.equal(result.incompleteEvidence.length, 1);
  assert.equal(result.findingOutcomes.falseNegatives, 0);
  assertFindingCountInvariants(result, 1, 1);
});

test('exact resolved duplicates reconcile while distinct sinks remain separate', () => {
  const expected = makeExpectedSink(20);
  const duplicate = makeActualSink(20, {
    findingFields: { producerOrigins: ['pattern'] }
  });
  const secondProducer = {
    ...duplicate,
    producerOrigins: ['ast_taint'],
    isTaintConfirmed: true
  };
  const duplicateResult = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [duplicate, secondProducer]
  });
  const reversedDuplicateResult = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [secondProducer, duplicate]
  });
  assert.deepEqual(duplicateResult, reversedDuplicateResult);
  assert.equal(duplicateResult.findingCount, 1);
  assert.deepEqual(duplicateResult.findingOutcomes, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0
  });
  assertFindingCountInvariants(duplicateResult, 1, 1);

  const distinctSinks = evaluateFindingCase({
    expectedFindings: [expected],
    issues: [makeActualSink(20), makeActualSink(60)]
  });
  assert.equal(distinctSinks.findingCount, 2);
  assert.deepEqual(distinctSinks.findingOutcomes, {
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 0
  });
  assertFindingCountInvariants(distinctSinks, 1, 2);
});

test('unresolved findings remain explicit and exclude safe cases from clean accuracy', () => {
  const result = evaluateFindingCase({
    expectedOutcome: 'safe',
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: TEST_CHECK_ID,
      file: 'src/app.js',
      line: 4,
      evidence: 'Finding without a stable sink span'
    }]
  });
  const metrics = calculateMetrics([result]);

  assert.equal(result.identityUnverifiedFindingCount, 1);
  assert.equal(result.excludedFromAccuracy, true);
  assert.equal(result.expectationStatus, 'identity_unverified');
  assert.equal(metrics.caseLevel.trueNegatives, 0);
  assert.equal(metrics.caseLevel.excluded, 1);
  assert.equal(metrics.findingLevel.precision, null);
});

test('benchmark matches separate expected sinks on the same line independently', () => {
  const benchmarkCase = {
    id: 'two-sinks',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Two independent sinks',
    expectedFindings: [
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 4,
        identityStatus: 'verified',
        sourceSpan: { start: 20, end: 48 },
        requireTaintTrace: true,
        sourceContains: 'req',
        sinkContains: 'first'
      },
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 4,
        identityStatus: 'verified',
        sourceSpan: { start: 60, end: 90 },
        requireTaintTrace: true,
        sourceContains: 'req',
        sinkContains: 'second'
      }
    ]
  };
  const makeFinding = (sinkExpression) => ({
    ruleId: 'LUM-INJ-001',
    checkId: 'sql_injection_pattern_search',
    file: 'src/app.js',
    line: 4,
    sourceSpan: sinkExpression.includes('first')
      ? { start: 20, end: 48 }
      : { start: 60, end: 90 },
    evidence: `Source: req.query.value | Sink: ${sinkExpression}`,
    taintTrace: {
      source: { expression: 'req.query.value', file: 'src/app.js' },
      sink: { expression: sinkExpression, file: 'src/app.js' },
      steps: []
    }
  });
  const result = evaluateCase(benchmarkCase, {
    issues: [
      makeFinding("db.query('SELECT ' + first)"),
      makeFinding("db.query('SELECT ' + second)")
    ],
    scan: {
      checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }]
    }
  });

  assert.equal(result.expectationStatus, 'as_expected');
  assert.equal(result.matchedExpectedFindings.length, 2);
  assert.equal(result.missingExpectedFindings.length, 0);
  assert.equal(result.incompleteEvidence.length, 0);
});

test('detection matching does not require complete taint evidence', () => {
  const result = evaluateCase({
    id: 'detected-without-trace',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Detection identity exists while required trace evidence is absent',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 },
      requireTaintTrace: true
    }]
  }, {
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: 'sql_injection_pattern_search',
      file: 'src/app.js',
      line: 4,
      sourceSpan: { start: 20, end: 48 },
      evidence: 'SQL sink detected'
    }],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });
  const metrics = calculateMetrics([result]);

  assert.equal(result.matchedExpectedFindings.length, 1);
  assert.equal(result.missingExpectedFindings.length, 0);
  assert.equal(result.incompleteEvidence.length, 1);
  assert.deepEqual(result.findingOutcomes, { truePositives: 1, falsePositives: 0, falseNegatives: 0 });
  assert.equal(metrics.findingLevel.falseNegatives, 0);
  assert.deepEqual(metrics.evidenceCompleteness, {
    complete: 0,
    expected: 1,
    rate: 0,
    denominator: 1,
    scope: 'matched detections in cases included in supported accuracy'
  });
});

test('benchmark requires exact sink identity for verified detection', () => {
  const result = evaluateCase({
    id: 'identity-required',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Line coordinates alone do not establish which sink was detected',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 }
    }]
  }, {
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: 'sql_injection_pattern_search',
      file: 'src/app.js',
      line: 4,
      evidence: 'Same line, but sink identity is unavailable'
    }],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });
  const metrics = calculateMetrics([result]);

  assert.equal(result.matchedExpectedFindings.length, 0);
  assert.equal(result.missingExpectedFindings.length, 1);
  assert.equal(result.identityUnverifiedFindingCount, 1);
  assert.deepEqual(result.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 1
  });
  assert.equal(metrics.detectionEvidence.matchedDetections, 0);
  assert.equal(metrics.detectionEvidence.missingDetections, 1);
});

test('identity-unverified expectations and findings never count as verified detection', () => {
  const result = evaluateCase({
    id: 'unverified-identity',
    category: 'credential_indicators',
    expectedOutcome: 'vulnerable',
    checkId: 'secret_pattern_search',
    rationale: 'Text finding has no stable sink span',
    expectedFindings: [{
      ruleId: 'LUM-SEC-002',
      file: 'src/credentials.js',
      line: 1,
      identityStatus: 'unverified',
      identityUnverifiedReason: 'The credential analyzer does not report a stable span.'
    }]
  }, {
    issues: [{
      ruleId: 'LUM-SEC-002',
      checkId: 'secret_pattern_search',
      file: 'src/credentials.js',
      line: 1,
      evidence: 'Redacted credential finding'
    }],
    scan: { checks: [{ id: 'secret_pattern_search', status: 'completed' }] }
  });
  const metrics = calculateMetrics([result]);

  assert.equal(result.expectationStatus, 'identity_unverified');
  assert.equal(result.excludedFromAccuracy, true);
  assert.equal(result.matchedExpectedFindings.length, 0);
  assert.equal(result.identityUnverifiedExpectationCount, 1);
  assert.equal(result.identityUnverifiedFindingCount, 1);
  assert.deepEqual(result.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  });
  assert.equal(metrics.detectionEvidence.verifiedExpectedSinks, 0);
  assert.equal(metrics.detectionEvidence.identityUnverifiedExpectations, 1);
  assert.equal(metrics.findingLevel.precision, null);
  assert.equal(metrics.findingLevel.recall, null);
});

test('provenance expectations are evaluated independently from sink detection', () => {
  const expectedProvenance = {
    status: 'supported_external_api',
    resolution: 'verified_module_specifier',
    api: 'exec',
    callee: 'exec',
    confidence: 'high'
  };
  const benchmarkCase = (id) => ({
    id,
    category: 'command_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'os_command_injection_pattern_search',
    rationale: 'Provenance is evidence independent of exact sink detection',
    expectedFindings: [{
      ruleId: 'LUM-INJ-002',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 },
      sinkProvenance: expectedProvenance,
      requireTaintTrace: true
    }]
  });
  const finding = (sinkProvenance, taintTrace = {
    source: { expression: 'req.query.command', file: 'src/app.js' },
    sink: { expression: 'exec(command)', file: 'src/app.js' },
    steps: []
  }) => ({
    ruleId: 'LUM-INJ-002',
    checkId: 'os_command_injection_pattern_search',
    file: 'src/app.js',
    line: 4,
    sourceSpan: { start: 20, end: 48 },
    sinkIdentity: 'sink-v1:src/app.js:os_command_injection_pattern_search:LUM-INJ-002:20:48',
    sinkExpression: 'exec',
    sinkProvenance,
    taintTrace,
    evidence: 'Tainted child process execution'
  });
  const evaluate = (id, reportFinding) => evaluateCase(benchmarkCase(id), {
    issues: [reportFinding],
    scan: { checks: [{ id: 'os_command_injection_pattern_search', status: 'completed' }] }
  });
  const missingProvenance = evaluate('missing-provenance', finding(undefined));
  const wrongProvenance = evaluate('wrong-provenance-status', finding({
    ...expectedProvenance,
    status: 'external_unresolved'
  }));
  const wrongResolution = evaluate('wrong-provenance-resolution', finding({
    ...expectedProvenance,
    resolution: 'module_specifier_only'
  }));
  const wrongApi = evaluate('wrong-provenance-api', finding({
    ...expectedProvenance,
    api: 'spawn'
  }));
  const wrongConfidence = evaluate('wrong-provenance-confidence', finding({
    ...expectedProvenance,
    confidence: 'low'
  }));
  const correctProvenance = evaluate('correct-provenance', finding(expectedProvenance));
  const missingTrace = evaluate('missing-trace-valid-provenance',
    finding(expectedProvenance, null));
  const metrics = calculateMetrics([
    missingProvenance,
    wrongProvenance,
    wrongResolution,
    wrongApi,
    wrongConfidence,
    correctProvenance,
    missingTrace
  ]);

  for (const result of [
    missingProvenance,
    wrongProvenance,
    wrongResolution,
    wrongApi,
    wrongConfidence,
    correctProvenance,
    missingTrace
  ]) {
    assert.equal(result.matchedExpectedFindings.length, 1);
    assert.equal(result.missingExpectedFindings.length, 0);
    assert.equal(result.findingOutcomes.falseNegatives, 0);
  }
  assert.equal(missingProvenance.incompleteEvidence.length, 1);
  assert.equal(wrongProvenance.incompleteEvidence.length, 1);
  assert.equal(wrongResolution.incompleteEvidence.length, 1);
  assert.equal(wrongApi.incompleteEvidence.length, 1);
  assert.equal(wrongConfidence.incompleteEvidence.length, 1);
  assert.equal(correctProvenance.incompleteEvidence.length, 0);
  assert.equal(missingTrace.incompleteEvidence.length, 1);
  assert.deepEqual(metrics.detectionEvidence, {
    verifiedExpectedSinks: 7,
    identityUnverifiedExpectations: 0,
    matchedDetections: 7,
    missingDetections: 0,
    evidenceCompleteDetections: 1,
    evidenceIncompleteDetections: 6,
    identityUnverifiedFindings: 0,
    evidenceCompletenessDenominator: 7
  });
});

test('benchmark sink matching uses source span and does not count producer duplicates twice', () => {
  const benchmarkCase = {
    id: 'one-sink-two-producers',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Pattern and taint producers refer to one sink',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 },
      requireTaintTrace: true,
      sourceContains: 'req',
      sinkContains: 'db.query'
    }]
  };
  const shared = {
    ruleId: 'LUM-INJ-001',
    checkId: 'sql_injection_pattern_search',
    file: 'src/app.js',
    line: 4,
    sourceSpan: { start: 20, end: 48 },
    sinkIdentity: 'sink-v1:src/app.js:sql_injection_pattern_search:LUM-INJ-001:20:48',
    sinkExpression: 'db.query(sql)',
    evidence: 'SQL injection sink'
  };
  const result = evaluateCase(benchmarkCase, {
    issues: [
      { ...shared, producerOrigins: ['pattern'] },
      {
        ...shared,
        isTaintConfirmed: true,
        producerOrigins: ['ast_taint'],
        taintTrace: {
          source: { expression: 'req.query.value' },
          sink: { expression: 'db.query(sql)' },
          steps: []
        }
      }
    ],
    scan: {
      checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }]
    }
  });

  assert.equal(result.findingCount, 1);
  assert.equal(result.findings[0].caseId, benchmarkCase.id);
  assert.deepEqual(result.findings[0].producerOrigins, ['ast_taint', 'pattern']);
  assert.equal(result.expectationStatus, 'as_expected');
  assert.equal(result.missingExpectedFindings.length, 0);
});

test('benchmark retains alternate evidence for duplicate producer identities', () => {
  const expectedSink = {
    ruleId: 'LUM-INJ-001',
    file: 'src/app.js',
    line: 4,
    identityStatus: 'verified',
    sourceSpan: { start: 20, end: 48 },
    requireTaintTrace: true,
    sourceContains: 'second',
    sinkContains: 'second'
  };
  const makeFinding = (source, sink) => ({
    ruleId: 'LUM-INJ-001',
    checkId: 'sql_injection_pattern_search',
    file: 'src/app.js',
    line: 4,
    sourceSpan: { start: 20, end: 48 },
    isTaintConfirmed: true,
    producerOrigins: ['ast_taint'],
    evidence: 'SQL injection sink',
    taintTrace: {
      source: { expression: source, file: 'src/app.js' },
      sink: { expression: sink, file: 'src/app.js' },
      steps: []
    }
  });
  const result = evaluateCase({
    id: 'alternate-producer-evidence',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Either source trace may satisfy evidence for one identified sink',
    expectedFindings: [expectedSink]
  }, {
    issues: [
      makeFinding('req.query.first', 'db.query(first)'),
      makeFinding('req.query.second', 'db.query(second)')
    ],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });

  assert.equal(result.findingCount, 1);
  assert.equal(result.findings[0].alternateTraces.length, 1);
  assert.equal(result.incompleteEvidence.length, 0);
});

test('benchmark rejects a same-line finding whose sink span identifies another call', () => {
  const result = evaluateCase({
    id: 'wrong-sink-span',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Expected one exact call',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 }
    }]
  }, {
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: 'sql_injection_pattern_search',
      file: 'src/app.js',
      line: 4,
      sourceSpan: { start: 60, end: 90 },
      evidence: 'Different SQL sink'
    }],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });

  assert.equal(result.expectationStatus, 'mismatch');
  assert.equal(result.missingExpectedFindings.length, 1);
  assert.equal(result.unexpectedFindings.length, 1);
});

test('partial and unsupported labels never count as clean accuracy cases', () => {
  const partialResult = evaluateCase({
    id: 'partial',
    category: 'sql_injection',
    expectedOutcome: 'partial',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Incomplete graph',
    expectedFindings: []
  }, {
    issues: [],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'partial' }] }
  });
  const unsupportedResult = evaluateCase({
    id: 'unsupported',
    category: 'sql_injection',
    expectedOutcome: 'unsupported',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Unmodeled source',
    expectedFindings: []
  }, {
    issues: [],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });

  assert.equal(partialResult.excludedFromAccuracy, true);
  assert.equal(partialResult.expectationStatus, 'partial_as_expected');
  assert.equal(unsupportedResult.excludedFromAccuracy, true);
  assert.equal(unsupportedResult.expectationStatus, 'excluded_unsupported');
  const metrics = calculateMetrics([partialResult, unsupportedResult]);
  assert.equal(metrics.caseLevel.excluded, 2);
  assert.equal(metrics.caseLevel.trueNegatives, 0);
  assert.equal(metrics.analysis.unsupportedCaseCount, 1);
});

test('partial multi-sink case reports a missed sink outside supported accuracy totals', () => {
  const result = evaluateCase({
    id: 'partial-two-sinks-one-detected',
    category: 'sql_injection',
    expectedOutcome: 'partial',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Partial graph reports only one of two expected sinks',
    expectedFindings: [
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 4,
        identityStatus: 'verified',
        sourceSpan: { start: 20, end: 48 },
        sinkContains: 'first'
      },
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 4,
        identityStatus: 'verified',
        sourceSpan: { start: 60, end: 90 },
        sinkContains: 'second'
      }
    ]
  }, {
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: 'sql_injection_pattern_search',
      file: 'src/app.js',
      line: 4,
      sourceSpan: { start: 20, end: 48 },
      evidence: 'SQL sink',
      sinkExpression: 'db.query(first)',
      taintTrace: {
        source: { expression: 'req.query.first' },
        sink: { expression: 'db.query(first)' },
        steps: []
      }
    }],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'partial' }] }
  });
  const metrics = calculateMetrics([result]);

  assert.equal(result.analysisStatus, 'partial');
  assert.equal(result.expectationStatus, 'partial_incomplete');
  assert.equal(result.excludedFromAccuracy, true);
  assert.equal(result.matchedExpectedFindings.length, 1);
  assert.equal(result.missingExpectedFindings.length, 1);
  assert.deepEqual(result.findingOutcomes, { truePositives: 1, falsePositives: 0, falseNegatives: 1 });
  assert.deepEqual(metrics.findingLevel, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    aggregation: 'micro',
    precision: null,
    recall: null,
    f1: null,
    denominators: { precision: 0, recall: 0, f1: 0 },
    perCase: [{
      caseId: 'partial-two-sinks-one-detected',
      includedInAccuracy: false,
      exclusionReasons: ['partial_outcome'],
      truePositives: 1,
      falsePositives: 0,
      falseNegatives: 1,
      precision: null,
      recall: null,
      f1: null,
      denominators: { precision: 1, recall: 2, f1: 3 }
    }]
  });
  assert.deepEqual(metrics.analysis.partialFindingLevel, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 1
  });
  assert.equal(metrics.analysis.partialCases, 1);
  assert.equal(metrics.analysis.unsupportedCaseCount, 0);
});

test('failed and skipped checks remain visible and are excluded from clean accuracy', () => {
  const makeCase = (id) => ({
    id,
    category: 'sql_injection',
    expectedOutcome: 'safe',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Check did not complete',
    expectedFindings: []
  });
  const failed = evaluateCase(makeCase('failed-case'), {
    issues: [],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'failed' }] }
  });
  const skipped = evaluateCase(makeCase('skipped-case'), {
    issues: [],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'skipped' }] }
  });
  const metrics = calculateMetrics([failed, skipped]);

  assert.equal(failed.excludedFromAccuracy, true);
  assert.equal(failed.expectationStatus, 'analysis_incomplete');
  assert.equal(skipped.excludedFromAccuracy, true);
  assert.equal(skipped.expectationStatus, 'analysis_incomplete');
  assert.equal(metrics.caseLevel.trueNegatives, 0);
  assert.equal(metrics.caseLevel.excluded, 2);
  assert.equal(metrics.analysis.statusCounts.failed, 1);
  assert.equal(metrics.analysis.statusCounts.skipped, 1);
});

test('metrics separate case and sink-level outcomes and expose undefined ratios', () => {
  const result = evaluateCase({
    id: 'one-missed-sink',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'Two sinks',
    expectedFindings: [
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 3,
        identityStatus: 'verified',
        sourceSpan: { start: 20, end: 48 }
      },
      {
        ruleId: 'LUM-INJ-001',
        file: 'src/app.js',
        line: 3,
        identityStatus: 'verified',
        sourceSpan: { start: 60, end: 90 }
      }
    ]
  }, {
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: 'sql_injection_pattern_search',
      file: 'src/app.js',
      line: 3,
      sourceSpan: { start: 20, end: 48 },
      evidence: 'SQL sink (<redacted>)'
    }],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });
  const metrics = calculateMetrics([result]);
  assert.equal(metrics.findingLevel.truePositives, 1);
  assert.equal(metrics.findingLevel.falseNegatives, 1);
  assert.equal(metrics.caseLevel.truePositives, 1);
  assert.equal(metrics.caseLevel.falseNegatives, 0);
  assert.equal(metrics.evidenceCompleteness.complete, 1);
  assert.equal(metrics.evidenceCompleteness.expected, 1);
  assert.equal(metrics.evidenceCompleteness.rate, 1);
  assert.equal(metrics.findingLevel.denominators.precision, 1);
  assert.equal(metrics.findingLevel.denominators.recall, 2);
  assert.equal(calculateMetrics([]).findingLevel.precision, null);
  assert.equal(calculateMetrics([]).findingLevel.recall, null);
  assert.equal(calculateMetrics([]).evidenceCompleteness.rate, null);
  assert.equal(calculateMetrics([]).caseLevel.precision, null);
  assert.equal(calculateMetrics([]).caseLevel.recall, null);
  assert.equal(calculateMetrics([]).analysis.completionRate, null);
});

test('per-case precision, recall, and F1 handle perfect, error-only, mixed, and empty cases', () => {
  const perfect = evaluateFindingCase({
    id: 'perfect',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20)]
  });
  const falsePositiveOnly = evaluateFindingCase({
    id: 'false-positive-only',
    expectedOutcome: 'safe',
    issues: [makeActualSink(20)]
  });
  const falseNegativeOnly = evaluateFindingCase({
    id: 'false-negative-only',
    expectedFindings: [makeExpectedSink(20)]
  });
  const mixed = evaluateFindingCase({
    id: 'mixed',
    expectedFindings: [makeExpectedSink(20), makeExpectedSink(60)],
    issues: [makeActualSink(20), makeActualSink(100)]
  });
  const emptySafe = evaluateFindingCase({
    id: 'empty-safe',
    expectedOutcome: 'safe'
  });
  const perCase = (result) => calculateMetrics([result]).findingLevel.perCase[0];
  const scores = (result) => {
    const { precision, recall, f1 } = perCase(result);
    return { precision, recall, f1 };
  };

  assert.deepEqual(scores(perfect), { precision: 1, recall: 1, f1: 1 });
  assert.deepEqual(falsePositiveOnly.findingOutcomes, {
    truePositives: 0,
    falsePositives: 1,
    falseNegatives: 0
  });
  assert.deepEqual(scores(falsePositiveOnly), {
    precision: 0,
    recall: null,
    f1: 0
  });
  assert.deepEqual(falseNegativeOnly.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 1
  });
  assert.deepEqual(scores(falseNegativeOnly), {
    precision: null,
    recall: 0,
    f1: 0
  });
  assert.deepEqual(mixed.findingOutcomes, {
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 1
  });
  assert.deepEqual(scores(mixed), {
    precision: 0.5,
    recall: 0.5,
    f1: 0.5
  });
  assert.deepEqual(emptySafe.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  });
  assert.deepEqual(scores(emptySafe), {
    precision: null,
    recall: null,
    f1: null
  });
  assert.deepEqual(calculateMetrics([]).findingLevel.perCase, []);
});

test('micro metrics aggregate counts across unequal case sizes without averaging case scores', () => {
  const perfectSmallCase = evaluateFindingCase({
    id: 'a-perfect-small-case',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20)]
  });
  const missedLargeCase = evaluateFindingCase({
    id: 'b-nine-missed-sinks',
    expectedFindings: Array.from({ length: 9 }, (_unused, index) =>
      makeExpectedSink(20 + (index * 20))
    )
  });
  const metrics = calculateMetrics([perfectSmallCase, missedLargeCase]);
  const reversedMetrics = calculateMetrics([missedLargeCase, perfectSmallCase]);

  assert.equal(metrics.findingLevel.aggregation, 'micro');
  assert.deepEqual({
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives
  }, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 9
  });
  assert.equal(metrics.findingLevel.precision, 1);
  assert.equal(metrics.findingLevel.recall, 1 / 10);
  assert.equal(metrics.findingLevel.f1, 2 / 11);
  assert.deepEqual(metrics.findingLevel.perCase, reversedMetrics.findingLevel.perCase);
  assert.equal(metrics.findingLevel.perCase[0].f1, 1);
  assert.equal(metrics.findingLevel.perCase[1].f1, 0);
  assert.equal(Object.hasOwn(metrics.findingLevel, 'macro'), false);
});

test('finding breakdowns aggregate deterministically by category, language, file, and repository', () => {
  const firstActual = makeActualSink(20, { file: 'src/a.js' });
  const javascriptCase = evaluateFindingCase({
    id: 'group-js-a',
    category: 'sql_injection',
    repositoryId: 'repo-A',
    files: { 'src/a.js': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'src/a.js' })],
    issues: [firstActual, { ...firstActual, evidence: 'duplicate producer metadata' }]
  });
  const pythonExpected = Array.from({ length: 10 }, (_unused, index) =>
    makeExpectedSink(20 + (index * 20), { file: 'src/b.py' })
  );
  const pythonCase = evaluateFindingCase({
    id: 'group-py-b',
    category: 'command_injection',
    repositoryId: 'repo-B',
    files: { 'src/b.py': '' },
    expectedFindings: pythonExpected,
    issues: [
      makeActualSink(20, { file: 'src/b.py' }),
      ...Array.from({ length: 9 }, (_unused, index) =>
        makeActualSink(300 + (index * 20), { file: 'src/b.py' })
      )
    ]
  });
  const secondJavaScriptCase = evaluateFindingCase({
    id: 'group-js-c',
    category: 'sql_injection',
    repositoryId: 'repo-A',
    files: { 'src/c.js': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'src/c.js' })],
    issues: [
      makeActualSink(20, { file: 'src/c.js' }),
      makeActualSink(60, { file: 'src/c.js' })
    ]
  });
  const emptyYamlCase = evaluateFindingCase({
    id: 'group-empty-yaml',
    expectedOutcome: 'safe',
    category: 'tls_and_configuration',
    repositoryId: 'repo-empty',
    files: { 'config/empty.yml': '' }
  });
  const excludedPartialCase = evaluateFindingCase({
    id: 'group-excluded-partial',
    expectedOutcome: 'partial',
    analysisStatus: 'partial',
    category: 'sql_injection',
    repositoryId: 'repo-A',
    files: { 'src/excluded.js': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'src/excluded.js' })],
    issues: [
      makeActualSink(20, { file: 'src/excluded.js' }),
      makeActualSink(60, { file: 'src/excluded.js' })
    ]
  });
  const cases = [
    javascriptCase,
    pythonCase,
    secondJavaScriptCase,
    emptyYamlCase,
    excludedPartialCase
  ];
  const metrics = calculateMetrics(cases);
  const reversedMetrics = calculateMetrics([...cases].reverse());
  const { breakdowns } = metrics;

  assert.equal(javascriptCase.findingCount, 1);
  assert.deepEqual({
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives,
    precision: metrics.findingLevel.precision,
    recall: metrics.findingLevel.recall,
    f1: metrics.findingLevel.f1
  }, {
    truePositives: 3,
    falsePositives: 10,
    falseNegatives: 9,
    precision: 3 / 13,
    recall: 1 / 4,
    f1: 6 / 25
  });
  for (const dimension of ['category', 'language', 'file', 'repository']) {
    assert.equal(breakdowns[dimension].aggregation, 'micro');
    assert.equal(breakdowns[dimension].attributionComplete, true);
    assert.deepEqual(breakdownTotals(breakdowns[dimension]), {
      truePositives: metrics.findingLevel.truePositives,
      falsePositives: metrics.findingLevel.falsePositives,
      falseNegatives: metrics.findingLevel.falseNegatives
    });
    assert.equal(breakdowns[dimension].excludedCaseCount, 1);
    assert.deepEqual(breakdowns[dimension], reversedMetrics.breakdowns[dimension]);
  }

  const categoryGroups = Object.fromEntries(breakdowns.category.groups.map((group) =>
    [group.id, group]
  ));
  assert.deepEqual({
    truePositives: categoryGroups.command_injection.truePositives,
    falsePositives: categoryGroups.command_injection.falsePositives,
    falseNegatives: categoryGroups.command_injection.falseNegatives,
    precision: categoryGroups.command_injection.precision,
    recall: categoryGroups.command_injection.recall,
    f1: categoryGroups.command_injection.f1
  }, {
    truePositives: 1,
    falsePositives: 9,
    falseNegatives: 9,
    precision: 0.1,
    recall: 0.1,
    f1: 0.1
  });
  assert.deepEqual({
    truePositives: categoryGroups.sql_injection.truePositives,
    falsePositives: categoryGroups.sql_injection.falsePositives,
    falseNegatives: categoryGroups.sql_injection.falseNegatives,
    precision: categoryGroups.sql_injection.precision,
    recall: categoryGroups.sql_injection.recall,
    f1: categoryGroups.sql_injection.f1
  }, {
    truePositives: 2,
    falsePositives: 1,
    falseNegatives: 0,
    precision: 2 / 3,
    recall: 1,
    f1: 0.8
  });
  assert.deepEqual({
    truePositives: categoryGroups.insecure_configuration.truePositives,
    falsePositives: categoryGroups.insecure_configuration.falsePositives,
    falseNegatives: categoryGroups.insecure_configuration.falseNegatives,
    precision: categoryGroups.insecure_configuration.precision,
    recall: categoryGroups.insecure_configuration.recall,
    f1: categoryGroups.insecure_configuration.f1
  }, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    precision: null,
    recall: null,
    f1: null
  });

  const languageGroups = Object.fromEntries(breakdowns.language.groups.map((group) =>
    [group.id, group]
  ));
  assert.deepEqual({
    truePositives: languageGroups.javascript.truePositives,
    falsePositives: languageGroups.javascript.falsePositives,
    falseNegatives: languageGroups.javascript.falseNegatives
  }, {
    truePositives: 2,
    falsePositives: 1,
    falseNegatives: 0
  });
  assert.deepEqual({
    truePositives: languageGroups.python.truePositives,
    falsePositives: languageGroups.python.falsePositives,
    falseNegatives: languageGroups.python.falseNegatives
  }, {
    truePositives: 1,
    falsePositives: 9,
    falseNegatives: 9
  });
  assert.deepEqual({
    truePositives: languageGroups.yaml.truePositives,
    falsePositives: languageGroups.yaml.falsePositives,
    falseNegatives: languageGroups.yaml.falseNegatives,
    precision: languageGroups.yaml.precision,
    recall: languageGroups.yaml.recall,
    f1: languageGroups.yaml.f1
  }, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    precision: null,
    recall: null,
    f1: null
  });

  const fileGroups = Object.fromEntries(breakdowns.file.groups.map((group) =>
    [group.id, group]
  ));
  assert.equal(fileGroups['src/a.js'].truePositives, 1);
  assert.equal(fileGroups['src/b.py'].falsePositives, 9);
  assert.equal(fileGroups['src/b.py'].falseNegatives, 9);
  assert.equal(fileGroups['src/c.js'].falsePositives, 1);
  assert.equal(fileGroups['config/empty.yml'].f1, null);
  assert.equal(Object.hasOwn(fileGroups, 'src/excluded.js'), false);
  assert.equal(categoryGroups.sql_injection.caseCount, 2);

  const repositoryGroups = Object.fromEntries(breakdowns.repository.groups.map((group) =>
    [group.id, group]
  ));
  assert.deepEqual({
    truePositives: repositoryGroups['repo-A'].truePositives,
    falsePositives: repositoryGroups['repo-A'].falsePositives,
    falseNegatives: repositoryGroups['repo-A'].falseNegatives
  }, {
    truePositives: 2,
    falsePositives: 1,
    falseNegatives: 0
  });
  assert.deepEqual({
    truePositives: repositoryGroups['repo-B'].truePositives,
    falsePositives: repositoryGroups['repo-B'].falsePositives,
    falseNegatives: repositoryGroups['repo-B'].falseNegatives
  }, {
    truePositives: 1,
    falsePositives: 9,
    falseNegatives: 9
  });
  assert.deepEqual({
    truePositives: repositoryGroups['repo-empty'].truePositives,
    falsePositives: repositoryGroups['repo-empty'].falsePositives,
    falseNegatives: repositoryGroups['repo-empty'].falseNegatives,
    precision: repositoryGroups['repo-empty'].precision,
    recall: repositoryGroups['repo-empty'].recall,
    f1: repositoryGroups['repo-empty'].f1
  }, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    precision: null,
    recall: null,
    f1: null
  });
  assert.deepEqual(breakdowns.excludedCaseDiagnostics, [{
    caseId: 'group-excluded-partial',
    reasons: ['partial_outcome'],
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 0
  }]);
});

test('breakdown attribution keeps ambiguous metadata and locations explicitly unattributed', () => {
  const ambiguousMetadata = evaluateFindingCase({
    id: 'ambiguous-attribution',
    category: ['sql_injection', 'command_injection'],
    language: ['javascript', 'python'],
    repositoryId: ['repo-A', 'repo-B'],
    files: { 'src/ambiguous.js': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'src/ambiguous.js' })],
    issues: [makeActualSink(20, { file: 'src/ambiguous.js' })]
  });
  const missingMetadata = evaluateFindingCase({
    id: 'missing-attribution',
    category: null,
    files: { 'config/cors.json': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'config/cors.json' })],
    issues: [makeActualSink(20, { file: 'config/cors.json' })]
  });
  const emptyCategoryMetadata = evaluateFindingCase({
    id: 'empty-category-attribution',
    category: [],
    files: { 'src/empty-category.js': '' },
    expectedFindings: [makeExpectedSink(20, { file: 'src/empty-category.js' })],
    issues: [makeActualSink(20, { file: 'src/empty-category.js' })]
  });
  const ambiguousFileOutcome = {
    id: 'ambiguous-file-outcome',
    category: 'sql_injection',
    language: null,
    repositoryId: 'repo-file',
    files: ['src/known.js'],
    expectedOutcome: 'vulnerable',
    analysisStatus: 'completed',
    excludedFromAccuracy: false,
    exclusionReasons: [],
    findingCount: 2,
    verifiedExpectedFindingCount: 1,
    identityUnverifiedExpectationCount: 0,
    identityUnverifiedFindingCount: 0,
    matchedExpectedFindings: [{ file: 'src/known.js' }],
    missingExpectedFindings: [],
    unexpectedFindings: [{
      file: null,
      locations: [{ file: 'src/one.js' }, { file: 'src/two.py' }]
    }],
    incompleteEvidence: [],
    findingOutcomes: { truePositives: 1, falsePositives: 1, falseNegatives: 0 }
  };
  const metrics = calculateMetrics([
    ambiguousMetadata,
    missingMetadata,
    emptyCategoryMetadata,
    ambiguousFileOutcome
  ]);
  const { breakdowns } = metrics;

  assert.equal(breakdowns.category.attributionComplete, false);
  assert.deepEqual(breakdowns.category.unattributed.reasonCounts, {
    ambiguous_category_metadata: 1,
    missing_category: 2
  });
  assert.deepEqual(breakdowns.language.unattributed.reasonCounts, {
    ambiguous_file_locations: 1,
    ambiguous_language_metadata: 1,
    non_programming_file_extension: 1
  });
  assert.deepEqual(breakdowns.file.unattributed.reasonCounts, {
    ambiguous_file_locations: 1
  });
  assert.deepEqual(breakdowns.repository.unattributed.reasonCounts, {
    ambiguous_repository_id: 1,
    missing_repository_id: 2
  });
  for (const dimension of ['category', 'language', 'file', 'repository']) {
    assert.deepEqual(breakdownTotals(breakdowns[dimension]), {
      truePositives: metrics.findingLevel.truePositives,
      falsePositives: metrics.findingLevel.falsePositives,
      falseNegatives: metrics.findingLevel.falseNegatives
    });
  }
  assert.equal(breakdowns.file.unattributed.falsePositives, 1);
  assert.equal(breakdowns.file.unattributed.caseCount, 1);
});

test('duplicate dimension labels and file references do not duplicate finding outcomes', () => {
  const duplicateMetadata = evaluateFindingCase({
    id: 'duplicate-dimension-metadata',
    category: ['credential_indicators', 'hardcoded_credentials'],
    language: ['javascript', 'javascript'],
    repositoryId: ['repo-A', 'repo-A'],
    files: {
      './src/duplicate.js': '',
      'src/duplicate.js': ''
    },
    expectedFindings: [makeExpectedSink(20, { file: './src/duplicate.js' })],
    issues: [makeActualSink(20, { file: './src/duplicate.js' })]
  });
  const metrics = calculateMetrics([duplicateMetadata]);

  for (const dimension of ['category', 'language', 'file', 'repository']) {
    assert.equal(metrics.breakdowns[dimension].groups.length, 1);
    assert.deepEqual(breakdownTotals(metrics.breakdowns[dimension]), {
      truePositives: 1,
      falsePositives: 0,
      falseNegatives: 0
    });
    assert.equal(metrics.breakdowns[dimension].unattributed.outcomeCount, 0);
    assert.equal(metrics.breakdowns[dimension].groups[0].truePositives, 1);
  }
  assert.equal(metrics.breakdowns.file.groups[0].id, 'src/duplicate.js');
  assert.equal(metrics.breakdowns.category.groups[0].id, 'hardcoded_credentials');
});

test('explicit language metadata is canonical and checked against each finding extension', () => {
  const makeCase = ({ id, file, language }) => {
    const benchmarkCase = {
      id,
      files: { [file]: '' },
      expectedFindings: [makeExpectedSink(20, { file })],
      issues: [makeActualSink(20, { file })]
    };
    if (language !== undefined) benchmarkCase.language = language;
    return evaluateFindingCase(benchmarkCase);
  };
  const results = [
    makeCase({ id: 'explicit-js-match', file: 'src/app.js', language: 'javascript' }),
    makeCase({ id: 'explicit-py-match', file: 'src/app.py', language: 'python' }),
    makeCase({ id: 'explicit-js-conflicts-py', file: 'src/app.py', language: 'javascript' }),
    makeCase({ id: 'explicit-py-conflicts-js', file: 'src/app.js', language: 'python' }),
    makeCase({ id: 'unsupported-rust', file: 'src/app.js', language: 'rust' }),
    makeCase({ id: 'empty-language', file: 'src/app.js', language: '' }),
    makeCase({ id: 'blank-language', file: 'src/app.js', language: '   ' }),
    makeCase({ id: 'missing-language-js', file: 'src/app.js' }),
    makeCase({ id: 'empty-language-list', file: 'src/app.js', language: [] }),
    makeCase({ id: 'unknown-json-extension', file: 'config/app.json' }),
    makeCase({
      id: 'explicit-language-json-extension',
      file: 'config/app.json',
      language: 'javascript'
    })
  ];
  const metrics = calculateMetrics(results);
  const language = metrics.breakdowns.language;
  const perCase = new Map(results.map((result) => [
    result.id,
    calculateMetrics([result]).breakdowns.language
  ]));

  assert.deepEqual(language.groups.map((group) => group.id), ['javascript', 'python']);
  assert.deepEqual({
    truePositives: language.groups.find((group) => group.id === 'javascript').truePositives,
    falsePositives: language.groups.find((group) => group.id === 'javascript').falsePositives,
    falseNegatives: language.groups.find((group) => group.id === 'javascript').falseNegatives
  }, {
    truePositives: 3,
    falsePositives: 0,
    falseNegatives: 0
  });
  assert.equal(language.groups.find((group) => group.id === 'python').truePositives, 1);
  assert.deepEqual(language.unattributed.reasonCounts, {
    invalid_language_metadata: 2,
    language_metadata_extension_conflict: 2,
    non_programming_file_extension: 2,
    unsupported_language_metadata: 1
  });
  assert.deepEqual(breakdownTotals(language), {
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives
  });
  assert.equal(language.attributionComplete, false);
  assert.deepEqual(perCase.get('explicit-js-conflicts-py').unattributed.reasonCounts, {
    language_metadata_extension_conflict: 1
  });
  assert.deepEqual(perCase.get('explicit-py-conflicts-js').unattributed.reasonCounts, {
    language_metadata_extension_conflict: 1
  });
  assert.deepEqual(perCase.get('unsupported-rust').unattributed.reasonCounts, {
    unsupported_language_metadata: 1
  });
  assert.deepEqual(perCase.get('empty-language').unattributed.reasonCounts, {
    invalid_language_metadata: 1
  });
  assert.deepEqual(perCase.get('blank-language').unattributed.reasonCounts, {
    invalid_language_metadata: 1
  });
  assert.deepEqual(perCase.get('unknown-json-extension').unattributed.reasonCounts, {
    non_programming_file_extension: 1
  });
  assert.deepEqual(perCase.get('explicit-language-json-extension').unattributed.reasonCounts, {
    non_programming_file_extension: 1
  });
  assert.equal(perCase.get('explicit-language-json-extension').groups
    .find((group) => group.id === 'javascript').truePositives, 0);
  assert.deepEqual(perCase.get('missing-language-js').groups.map((group) => group.id), [
    'javascript'
  ]);
  assert.deepEqual(perCase.get('empty-language-list').groups.map((group) => group.id), [
    'javascript'
  ]);
  assert.deepEqual(language, calculateMetrics([...results].reverse()).breakdowns.language);
});

test('language attribution distinguishes missing, unsupported, non-programming, and absent file paths', () => {
  const makeOutcomeCase = ({ id, file, outcome }) => {
    const finding = { file: file ?? null };
    const outcomeCounts = {
      truePositives: outcome === 'truePositives' ? 1 : 0,
      falsePositives: outcome === 'falsePositives' ? 1 : 0,
      falseNegatives: outcome === 'falseNegatives' ? 1 : 0
    };
    return {
      id,
      category: 'sql_injection',
      language: null,
      repositoryId: null,
      files: file ? [file] : [],
      expectedOutcome: 'vulnerable',
      analysisStatus: 'completed',
      excludedFromAccuracy: false,
      exclusionReasons: [],
      findingCount: 1,
      verifiedExpectedFindingCount:
        outcome === 'truePositives' || outcome === 'falseNegatives' ? 1 : 0,
      identityUnverifiedExpectationCount: 0,
      identityUnverifiedFindingCount: 0,
      matchedExpectedFindings: outcome === 'truePositives' ? [finding] : [],
      unexpectedFindings: outcome === 'falsePositives' ? [finding] : [],
      missingExpectedFindings: outcome === 'falseNegatives' ? [finding] : [],
      incompleteEvidence: [],
      findingOutcomes: outcomeCounts
    };
  };
  const results = [
    makeOutcomeCase({
      id: 'missing-extension',
      file: 'src/no-extension',
      outcome: 'truePositives'
    }),
    makeOutcomeCase({
      id: 'unsupported-extension',
      file: 'src/module.wasm',
      outcome: 'falsePositives'
    }),
    makeOutcomeCase({
      id: 'non-programming-extension',
      file: 'config/settings.json',
      outcome: 'falseNegatives'
    }),
    makeOutcomeCase({
      id: 'missing-finding-path',
      file: null,
      outcome: 'truePositives'
    })
  ];
  const metrics = calculateMetrics(results);
  const language = metrics.breakdowns.language;

  assert.deepEqual(language.groups, []);
  assert.deepEqual(language.unattributed.reasonCounts, {
    file_extension_missing: 1,
    missing_finding_file: 1,
    non_programming_file_extension: 1,
    unsupported_file_extension: 1
  });
  assert.equal(language.unattributed.truePositives, 2);
  assert.equal(language.unattributed.falsePositives, 1);
  assert.equal(language.unattributed.falseNegatives, 1);
  assert.equal(language.unattributed.outcomeCount, 4);
  assert.deepEqual(language.unattributed.metadataReasonCounts, {
    file_extension_missing: 1,
    missing_language_metadata: 1,
    non_programming_file_extension: 1,
    unsupported_file_extension: 1
  });
  assert.equal(language.unattributed.metadataUnavailableCaseCount, 4);
  assert.deepEqual(breakdownTotals(language), {
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives
  });
  assert.deepEqual(language, calculateMetrics([...results].reverse()).breakdowns.language);
});

test('mixed-language cases attribute known extensions independently and keep conflicts unattributed', () => {
  const mixedWithoutMetadata = evaluateFindingCase({
    id: 'mixed-language-without-metadata',
    files: {
      'src/app.js': '',
      'src/app.py': ''
    },
    expectedFindings: [makeExpectedSink(20, { file: 'src/app.js' })],
    issues: [
      makeActualSink(20, { file: 'src/app.js' }),
      makeActualSink(60, { file: 'src/app.py' })
    ]
  });
  const mixedWithConflict = evaluateFindingCase({
    id: 'mixed-language-with-conflict',
    language: 'javascript',
    files: {
      'src/app.js': '',
      'src/app.py': ''
    },
    expectedFindings: [
      makeExpectedSink(20, { file: 'src/app.js' }),
      makeExpectedSink(60, { file: 'src/app.py' })
    ],
    issues: [
      makeActualSink(20, { file: 'src/app.js' }),
      makeActualSink(60, { file: 'src/app.py' })
    ]
  });
  const mixedMetrics = calculateMetrics([mixedWithoutMetadata]);
  const conflictMetrics = calculateMetrics([mixedWithConflict]);
  const mixedLanguage = mixedMetrics.breakdowns.language;
  const conflictLanguage = conflictMetrics.breakdowns.language;

  assert.deepEqual(mixedLanguage.groups.map((group) => [
    group.id,
    group.truePositives,
    group.falsePositives,
    group.falseNegatives
  ]), [
    ['javascript', 1, 0, 0],
    ['python', 0, 1, 0]
  ]);
  assert.equal(mixedLanguage.unattributed.outcomeCount, 0);
  assert.equal(mixedLanguage.attributionComplete, true);
  assert.equal(mixedWithConflict.findingOutcomes.truePositives, 2);
  assert.deepEqual(conflictLanguage.groups.map((group) => [
    group.id,
    group.truePositives
  ]), [['javascript', 1]]);
  assert.deepEqual(conflictLanguage.unattributed.reasonCounts, {
    language_metadata_extension_conflict: 1
  });
  assert.equal(conflictLanguage.unattributed.truePositives, 1);
  assert.equal(conflictLanguage.attributionComplete, false);
  assert.deepEqual(breakdownTotals(conflictLanguage), {
    truePositives: conflictMetrics.findingLevel.truePositives,
    falsePositives: conflictMetrics.findingLevel.falsePositives,
    falseNegatives: conflictMetrics.findingLevel.falseNegatives
  });
});

test('micro metrics exclude partial, unsupported, failed, skipped, and unresolved cases', () => {
  const clean = evaluateFindingCase({
    id: 'clean-case',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20)]
  });
  const partial = evaluateFindingCase({
    id: 'partial-case',
    expectedOutcome: 'partial',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20)],
    analysisStatus: 'partial'
  });
  const unsupported = evaluateFindingCase({
    id: 'unsupported-case',
    expectedOutcome: 'unsupported',
    issues: [makeActualSink(20)]
  });
  const failed = evaluateFindingCase({
    id: 'failed-case',
    expectedOutcome: 'safe',
    issues: [makeActualSink(20)],
    analysisStatus: 'failed'
  });
  const skipped = evaluateFindingCase({
    id: 'skipped-case',
    expectedOutcome: 'safe',
    issues: [makeActualSink(20)],
    analysisStatus: 'skipped'
  });
  const unresolved = evaluateFindingCase({
    id: 'unresolved-case',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 4,
      identityStatus: 'unverified',
      identityUnverifiedReason: 'No stable finding identity is available'
    }],
    issues: [{
      ruleId: 'LUM-INJ-001',
      checkId: TEST_CHECK_ID,
      file: 'src/app.js',
      line: 4,
      evidence: 'Finding without a stable span'
    }]
  });
  const metrics = calculateMetrics([
    clean,
    partial,
    unsupported,
    failed,
    skipped,
    unresolved
  ]);
  const excludedRows = metrics.findingLevel.perCase.filter((item) =>
    !item.includedInAccuracy
  );

  assert.equal(excludedRows.length, 5);
  assert.ok(excludedRows.every((item) =>
    item.precision === null && item.recall === null && item.f1 === null
  ));
  assert.deepEqual({
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives,
    precision: metrics.findingLevel.precision,
    recall: metrics.findingLevel.recall,
    f1: metrics.findingLevel.f1
  }, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0,
    precision: 1,
    recall: 1,
    f1: 1
  });
  assert.equal(metrics.caseLevel.excluded, 5);
  assert.deepEqual(metrics.analysis.partialFindingLevel, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0
  });
  for (const dimension of ['category', 'language', 'file', 'repository']) {
    assert.equal(metrics.breakdowns[dimension].excludedCaseCount, 5);
    assert.ok(metrics.breakdowns[dimension].groups.every((group) =>
      group.caseCount === 1
    ));
  }
  assert.deepEqual(breakdownTotals(metrics.breakdowns.language), {
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives
  });
  assert.deepEqual(metrics.breakdowns.excludedCaseDiagnostics.map((item) => item.caseId), [
    'failed-case',
    'partial-case',
    'skipped-case',
    'unresolved-case',
    'unsupported-case'
  ]);
});

test('mixed unresolved expected identities retain diagnostics but are excluded from clean metrics', () => {
  const verified = makeExpectedSink(20);
  const unverified = makeUnverifiedExpectedSink();
  const detectedMixed = evaluateFindingCase({
    id: 'mixed-detected',
    expectedFindings: [verified, unverified],
    issues: [makeActualSink(20)]
  });
  const missedMixed = evaluateFindingCase({
    id: 'mixed-missed',
    expectedFindings: [verified, unverified]
  });
  const mixedWithFalsePositive = evaluateFindingCase({
    id: 'mixed-with-false-positive',
    expectedFindings: [verified, unverified],
    issues: [makeActualSink(20), makeActualSink(60)]
  });
  const fullyVerified = evaluateFindingCase({
    id: 'fully-verified',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20)]
  });
  const fullyUnverified = evaluateFindingCase({
    id: 'fully-unverified',
    expectedFindings: [unverified]
  });
  const mixedCases = [detectedMixed, missedMixed, mixedWithFalsePositive];
  const metrics = calculateMetrics([
    ...mixedCases,
    fullyVerified,
    fullyUnverified
  ]);
  const mixedOnlyMetrics = calculateMetrics(mixedCases);
  const mixedRows = metrics.findingLevel.perCase.filter((item) =>
    item.caseId.startsWith('mixed-')
  );

  assert.deepEqual(detectedMixed.findingOutcomes, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0
  });
  assert.equal(detectedMixed.expectationStatus, 'as_expected_with_identity_unverified');
  assert.equal(detectedMixed.identityUnverifiedExpectationCount, 1);
  assert.deepEqual(missedMixed.findingOutcomes, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 1
  });
  assert.equal(missedMixed.identityUnverifiedExpectationCount, 1);
  assert.deepEqual(mixedWithFalsePositive.findingOutcomes, {
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 0
  });
  assert.equal(mixedWithFalsePositive.identityUnverifiedExpectationCount, 1);

  assert.ok([...mixedCases, fullyUnverified].every((result) =>
    result.excludedFromAccuracy &&
    result.exclusionReasons.includes('identity_unverified_expectations')
  ));
  assert.ok(mixedRows.every((row) =>
    !row.includedInAccuracy &&
    row.exclusionReasons.includes('identity_unverified_expectations') &&
    row.precision === null &&
    row.recall === null &&
    row.f1 === null
  ));
  assert.deepEqual(mixedRows.map(({ truePositives, falsePositives, falseNegatives }) => ({
    truePositives,
    falsePositives,
    falseNegatives
  })), [
    { truePositives: 1, falsePositives: 0, falseNegatives: 0 },
    { truePositives: 0, falsePositives: 0, falseNegatives: 1 },
    { truePositives: 1, falsePositives: 1, falseNegatives: 0 }
  ]);
  assert.deepEqual({
    truePositives: mixedOnlyMetrics.findingLevel.truePositives,
    falsePositives: mixedOnlyMetrics.findingLevel.falsePositives,
    falseNegatives: mixedOnlyMetrics.findingLevel.falseNegatives,
    precision: mixedOnlyMetrics.findingLevel.precision,
    recall: mixedOnlyMetrics.findingLevel.recall,
    f1: mixedOnlyMetrics.findingLevel.f1
  }, {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    precision: null,
    recall: null,
    f1: null
  });
  assert.equal(fullyVerified.excludedFromAccuracy, false);
  assert.deepEqual({
    truePositives: metrics.findingLevel.truePositives,
    falsePositives: metrics.findingLevel.falsePositives,
    falseNegatives: metrics.findingLevel.falseNegatives,
    precision: metrics.findingLevel.precision,
    recall: metrics.findingLevel.recall,
    f1: metrics.findingLevel.f1
  }, {
    truePositives: 1,
    falsePositives: 0,
    falseNegatives: 0,
    precision: 1,
    recall: 1,
    f1: 1
  });
  assert.equal(metrics.caseLevel.excluded, 4);
  assert.equal(metrics.detectionEvidence.identityUnverifiedExpectations, 4);
  assert.equal(metrics.detectionEvidence.matchedDetections, 3);
  assert.equal(metrics.detectionEvidence.missingDetections, 1);
});

test('mixed unresolved identity exclusion is deterministic across expected-finding order', () => {
  const verified = makeExpectedSink(20);
  const unverified = makeUnverifiedExpectedSink();
  const evaluate = (expectedFindings) => evaluateFindingCase({
    id: 'mixed-ordering',
    expectedFindings,
    issues: [makeActualSink(20)]
  });
  const forward = evaluate([verified, unverified]);
  const reversed = evaluate([unverified, verified]);

  assert.deepEqual(forward.findingOutcomes, reversed.findingOutcomes);
  assert.deepEqual(forward.identityUnverifiedExpectations, reversed.identityUnverifiedExpectations);
  assert.deepEqual(forward.exclusionReasons, reversed.exclusionReasons);
  assert.deepEqual(calculateMetrics([forward]).findingLevel.perCase,
    calculateMetrics([reversed]).findingLevel.perCase);
});

test('metric ratios retain full numeric precision without premature rounding', () => {
  const result = evaluateFindingCase({
    id: 'fractional-ratios',
    expectedFindings: [makeExpectedSink(20)],
    issues: [makeActualSink(20), makeActualSink(60), makeActualSink(100)]
  });
  const metric = calculateMetrics([result]).findingLevel;
  const perCase = metric.perCase[0];

  assert.equal(metric.precision, 1 / 3);
  assert.equal(metric.recall, 1);
  assert.equal(metric.f1, 0.5);
  assert.equal(perCase.precision, 1 / 3);
  assert.equal(perCase.f1, 0.5);
  assert.notEqual(metric.precision, 0.3333);
});

test('extra findings do not turn a vulnerable case into a case-level false positive', () => {
  const result = evaluateCase({
    id: 'one-expected-one-extra',
    category: 'sql_injection',
    expectedOutcome: 'vulnerable',
    checkId: 'sql_injection_pattern_search',
    rationale: 'One real sink and one unexpected report',
    expectedFindings: [{
      ruleId: 'LUM-INJ-001',
      file: 'src/app.js',
      line: 3,
      identityStatus: 'verified',
      sourceSpan: { start: 20, end: 48 }
    }]
  }, {
    issues: [
      {
        ruleId: 'LUM-INJ-001',
        checkId: 'sql_injection_pattern_search',
        file: 'src/app.js',
        line: 3,
        sourceSpan: { start: 20, end: 48 },
        evidence: 'Expected SQL sink'
      },
      {
        ruleId: 'LUM-INJ-001',
        checkId: 'sql_injection_pattern_search',
        file: 'src/app.js',
        line: 4,
        sourceSpan: { start: 60, end: 90 },
        evidence: 'Unexpected SQL report'
      }
    ],
    scan: { checks: [{ id: 'sql_injection_pattern_search', status: 'completed' }] }
  });
  const metrics = calculateMetrics([result]);

  assert.equal(metrics.caseLevel.truePositives, 1);
  assert.equal(metrics.caseLevel.falsePositives, 0);
  assert.equal(metrics.findingLevel.falsePositives, 1);
});

test('category outcome summaries are deterministic and retain every outcome label', () => {
  assert.deepEqual(summarizeOutcomes([
    { category: 'sql_injection', expectedOutcome: 'safe' },
    { category: 'sql_injection', expectedOutcome: 'vulnerable' },
    { category: 'dynamic_code_execution', expectedOutcome: 'partial' }
  ]), {
    dynamic_code_execution: { partial: 1 },
    sql_injection: { safe: 1, vulnerable: 1 }
  });
});

function makeReportCase({
  id,
  expectedOutcome,
  expectedFindings = [],
  category = 'sql_injection',
  language = 'javascript',
  repositoryId = 'repo-validation'
}) {
  return {
    id,
    category,
    expectedOutcome,
    checkId: TEST_CHECK_ID,
    rationale: 'Synthetic report-validator test case',
    language,
    repositoryId,
    files: { 'src/app.js': 'const query = "select";\n' },
    expectedFindings
  };
}

function makeReportExpectedFinding(identityStatus = 'verified') {
  return {
    ruleId: 'LUM-TEST-001',
    file: 'src/app.js',
    line: 1,
    identityStatus,
    ...(identityStatus === 'verified'
      ? { sourceSpan: { start: 0, end: 5 } }
      : { identityUnverifiedReason: 'Synthetic expectation has no stable span' })
  };
}

async function makeGeneratedReport({
  cases = [
    makeReportCase({
      id: 'vulnerable-case',
      expectedOutcome: 'vulnerable',
      expectedFindings: [makeReportExpectedFinding()]
    }),
    makeReportCase({ id: 'safe-case', expectedOutcome: 'safe' })
  ],
  issues = [{
    ruleId: 'LUM-TEST-001',
    checkId: TEST_CHECK_ID,
    file: 'src/app.js',
    line: 1,
    sourceSpan: { start: 0, end: 5 },
    evidence: 'Synthetic SQL sink'
  }],
  analysisStatus = 'completed'
} = {}) {
  return runBenchmark({
    manifest: { benchmarkVersion: BENCHMARK_VERSION, cases },
    analyzeProduction: async () => ({
      issues,
      scan: { checks: [{ id: TEST_CHECK_ID, status: analysisStatus }] }
    })
  });
}

function cloneReport(report) {
  return JSON.parse(JSON.stringify(report));
}

function findValidationError(report, code, fieldPath) {
  const result = validateBenchmarkReport(report);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) =>
    error.code === code && (!fieldPath || error.path === fieldPath)
  ), JSON.stringify(result.errors));
  return result;
}

test('generated benchmark reports satisfy the versioned schema and retain micro metric semantics', async () => {
  const report = await makeGeneratedReport();

  assert.equal(BENCHMARK_REPORT_SCHEMA_VERSION, '2.0.0');
  assert.equal(report.schemaVersion, BENCHMARK_REPORT_SCHEMA_VERSION);
  assert.equal(report.benchmark.version, BENCHMARK_VERSION);
  assert.equal(BENCHMARK_VERSION, '1.9.0');
  assert.equal(corpusManifest.schemaVersion, '1.0.0');
  assert.equal(corpusManifest.legacyManifest.benchmarkVersion, BENCHMARK_VERSION);
  assert.notEqual(report.schemaVersion, report.benchmark.version);
  assert.notEqual(report.schemaVersion, corpusManifest.schemaVersion);
  assert.equal(report.mismatchCount, 1);
  assert.deepEqual(report.mismatchIds, ['safe-case']);
  assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  assert.deepEqual({
    truePositives: report.metrics.findingLevel.truePositives,
    falsePositives: report.metrics.findingLevel.falsePositives,
    falseNegatives: report.metrics.findingLevel.falseNegatives,
    precision: report.metrics.findingLevel.precision,
    recall: report.metrics.findingLevel.recall,
    f1: report.metrics.findingLevel.f1
  }, {
    truePositives: 1,
    falsePositives: 1,
    falseNegatives: 0,
    precision: 0.5,
    recall: 1,
    f1: 2 / 3
  });
  assert.equal(report.metrics.findingLevel.aggregation, 'micro');
  assert.ok(report.metrics.breakdowns.category.groups.every((group) =>
    group.precision === group.truePositives /
      (group.truePositives + group.falsePositives) ||
      group.truePositives + group.falsePositives === 0
  ));
});

test('runBenchmark fails explicitly when its constructed report is invalid', async () => {
  const cases = [makeReportCase({ id: 'safe-case', expectedOutcome: 'safe' })];
  const issues = [{
    ruleId: 'LUM-TEST-001',
    checkId: TEST_CHECK_ID,
    file: 'src/app.js',
    line: 1,
    sourceSpan: { start: 0, end: 5 },
    evidence: 'Synthetic SQL sink',
    producerOrigins: 42
  }];

  await assert.rejects(
    makeGeneratedReport({ cases, issues }),
    (error) => {
      assert.equal(error.code, 'BENCHMARK_REPORT_INVALID');
      assert.ok(error.validationErrors.some((validationError) =>
        validationError.code === 'invalid_type' &&
        validationError.path === 'cases[0].findings[0].producerOrigins'
      ), JSON.stringify(error.validationErrors));
      assert.match(error.message, /invalid_type at cases\[0\]\.findings\[0\]\.producerOrigins/);
      return true;
    }
  );
});

test('benchmark report validator rejects structural and semantic mutations', async (t) => {
  const valid = await makeGeneratedReport();
  const mutations = [
    ['missing top-level field', (report) => { delete report.schemaVersion; },
      'required_field_missing', 'schemaVersion'],
    ['missing nested field', (report) => {
      delete report.metrics.findingLevel.denominators.f1;
    }, 'required_field_missing', 'metrics.findingLevel.denominators.f1'],
    ['wrong primitive type', (report) => {
      report.metrics.findingLevel.truePositives = '1';
    }, 'invalid_count', 'metrics.findingLevel.truePositives'],
    ['wrong collection type', (report) => { report.cases = {}; },
      'invalid_type', 'cases'],
    ['unsupported schema version', (report) => { report.schemaVersion = '3.0.0'; },
      'unsupported_schema_version', 'schemaVersion'],
    ['unsupported previous report schema version', (report) => {
      report.schemaVersion = '1.0.0';
    }, 'unsupported_schema_version', 'schemaVersion'],
    ['malformed report schema version', (report) => { report.schemaVersion = '2.0'; },
      'unsupported_schema_version', 'schemaVersion'],
    ['non-string report schema version', (report) => { report.schemaVersion = null; },
      'invalid_type', 'schemaVersion'],
    ['negative count', (report) => { report.caseCount = -1; },
      'invalid_count', 'caseCount'],
    ['fractional count', (report) => { report.caseCount = 1.5; },
      'invalid_count', 'caseCount'],
    ['infinite count', (report) => { report.caseCount = Number.POSITIVE_INFINITY; },
      'invalid_count', 'caseCount'],
    ['malformed count', (report) => { report.caseCount = 'two'; },
      'invalid_count', 'caseCount'],
    ['precision inconsistent with counts', (report) => {
      report.metrics.findingLevel.precision = 0.25;
    }, 'ratio_mismatch', 'metrics.findingLevel.precision'],
    ['recall inconsistent with counts', (report) => {
      report.metrics.findingLevel.recall = 0.5;
    }, 'ratio_mismatch', 'metrics.findingLevel.recall'],
    ['F1 inconsistent with counts', (report) => {
      report.metrics.findingLevel.f1 = 0.25;
    }, 'ratio_mismatch', 'metrics.findingLevel.f1'],
    ['case count differs from case collection', (report) => { report.caseCount += 1; },
      'case_count_mismatch', 'caseCount'],
    ['global count differs from eligible case outcomes', (report) => {
      report.metrics.findingLevel.truePositives += 1;
    }, 'global_outcome_count_mismatch', 'metrics.findingLevel.truePositives'],
    ['category breakdown does not reconcile', (report) => {
      report.metrics.breakdowns.category.groups[0].truePositives += 1;
    }, 'breakdown_reconciliation_mismatch', 'metrics.breakdowns.category'],
    ['language breakdown does not reconcile', (report) => {
      report.metrics.breakdowns.language.groups[0].truePositives += 1;
    }, 'breakdown_reconciliation_mismatch', 'metrics.breakdowns.language'],
    ['file breakdown does not reconcile', (report) => {
      report.metrics.breakdowns.file.groups[0].truePositives += 1;
    }, 'breakdown_reconciliation_mismatch', 'metrics.breakdowns.file'],
    ['repository breakdown does not reconcile', (report) => {
      report.metrics.breakdowns.repository.groups[0].truePositives += 1;
    }, 'breakdown_reconciliation_mismatch', 'metrics.breakdowns.repository'],
    ['unattributed outcome total is incorrect', (report) => {
      report.metrics.breakdowns.language.unattributed.falsePositives = 1;
    }, 'breakdown_reconciliation_mismatch', 'metrics.breakdowns.language'],
    ['incorrect attribution-completeness flag', (report) => {
      report.metrics.breakdowns.language.attributionComplete = false;
    }, 'attribution_completeness_mismatch', 'metrics.breakdowns.language.attributionComplete'],
    ['incorrect mismatch count', (report) => { report.mismatchCount = 0; },
      'mismatch_count_mismatch', 'mismatchCount'],
    ['incorrect mismatch-ID membership', (report) => {
      report.mismatchIds = ['vulnerable-case'];
    }, 'mismatch_ids_mismatch', 'mismatchIds'],
    ['duplicate group identifier', (report) => {
      report.metrics.breakdowns.language.groups.push({
        ...report.metrics.breakdowns.language.groups[0]
      });
    }, 'duplicate_group_id', 'metrics.breakdowns.language.groups[1].id'],
    ['invalid group identifier', (report) => {
      report.metrics.breakdowns.language.groups[0].id = '';
    }, 'invalid_group_id', 'metrics.breakdowns.language.groups[0].id'],
    ['duplicate verified expectation identity', (report) => {
      report.cases[0].expectedFindings.push(cloneReport(report.cases[0].expectedFindings[0]));
    }, 'duplicate_expected_identity', 'cases[0].expectedFindings'],
    ['duplicate resolved finding identity', (report) => {
      report.cases[1].findings.push(cloneReport(report.cases[1].findings[0]));
      report.cases[1].findingCount += 1;
    }, 'duplicate_resolved_finding_identity', 'cases[1].findings']
  ];

  for (const [name, mutate, code, fieldPath] of mutations) {
    await t.test(name, () => {
      const report = cloneReport(valid);
      mutate(report);
      findValidationError(report, code, fieldPath);
    });
  }
});

test('benchmark report validator rejects forged matches and derived-status mutations', async (t) => {
  const valid = await makeGeneratedReport();
  const truePositiveCase = valid.cases.find((item) =>
    item.findingOutcomes.truePositives > 0
  );
  const mismatchCase = valid.cases.find((item) =>
    item.expectationStatus === 'mismatch'
  );
  assert.ok(truePositiveCase);
  assert.ok(mismatchCase);
  assert.deepEqual(validateBenchmarkReport(valid), { valid: true, errors: [] });

  const mutations = [
    ['TP with no actual findings', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.findings = [];
      item.findingCount = 0;
    }, 'matched_expectation_mismatch'],
    ['changed matched actual rule identity', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.findings[0].ruleId = 'LUM-OTHER-999';
      item.findings[0].ruleIds = ['LUM-OTHER-999'];
    }, 'finding_identity_mismatch'],
    ['altered matched expected identity', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.matchedExpectedFindings[0].sourceSpan.end += 1;
    }, 'matched_expectation_mismatch'],
    ['mismatch status changed while diagnostics are reconciled', (report) => {
      const item = report.cases.find((candidate) => candidate.id === mismatchCase.id);
      item.expectationStatus = 'as_expected';
      report.mismatchIds = report.mismatchIds.filter((id) => id !== item.id);
      report.mismatchCount -= 1;
    }, 'expectation_status_mismatch'],
    ['unsupported identity status in source and matched records', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.expectedFindings[0].identityStatus = 'bogus';
      item.matchedExpectedFindings[0].identityStatus = 'bogus';
    }, 'invalid_expected_identity_status'],
    ['missing required expected sink span', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      delete item.expectedFindings[0].sourceSpan;
    }, 'invalid_expected_identity'],
    ['wrong type for required expected sink span', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.expectedFindings[0].sourceSpan.start = '0';
    }, 'invalid_count'],
    ['inconsistent source and matched expected representations', (report) => {
      const item = report.cases.find((candidate) => candidate.id === truePositiveCase.id);
      item.matchedExpectedFindings[0].file = 'src/forged.js';
    }, 'matched_expectation_mismatch']
  ];

  for (const [name, mutate, code] of mutations) {
    await t.test(name, () => {
      const report = cloneReport(valid);
      mutate(report);
      findValidationError(report, code);
    });
  }
});

test('benchmark report validator derives evidence completeness from finding evidence', async (t) => {
  const expected = {
    ...makeReportExpectedFinding(),
    requireTaintTrace: true,
    sourceContains: 'request.query.value',
    sinkContains: 'database.query(value)',
    requireCrossFileStep: true
  };
  const matchingIssue = {
    ruleId: expected.ruleId,
    checkId: TEST_CHECK_ID,
    file: expected.file,
    line: expected.line,
    sourceSpan: { ...expected.sourceSpan },
    evidence: 'Synthetic SQL sink'
  };
  const completeIssue = {
    ...matchingIssue,
    taintTrace: {
      source: {
        expression: 'request.query.value',
        file: 'src/route.js'
      },
      sink: {
        expression: 'database.query(value)',
        file: 'src/database.js'
      },
      steps: [{ fromModule: 'src/route.js', toModule: 'src/database.js' }]
    }
  };
  const makeEvidenceReport = (issues, expectedFindings = [expected]) =>
    makeGeneratedReport({
      cases: [makeReportCase({
        id: 'evidence-case',
        expectedOutcome: 'vulnerable',
        expectedFindings
      })],
      issues
    });
  const presenceOnlyExpected = {
    ...makeReportExpectedFinding(),
    requireTaintTrace: true
  };
  const makePresenceReport = (taintTrace) => makeEvidenceReport([{
    ...matchingIssue,
    taintTrace
  }], [presenceOnlyExpected]);
  const incomplete = await makeEvidenceReport([matchingIssue]);
  assert.equal(incomplete.cases[0].evidenceFindings[0].status, 'incomplete');
  assert.equal(incomplete.cases[0].incompleteEvidence.length, 1);
  assert.equal(incomplete.cases[0].findings[0].trace, null);
  assert.deepEqual(validateBenchmarkReport(incomplete), { valid: true, errors: [] });

  const complete = await makeEvidenceReport([completeIssue]);
  assert.equal(complete.cases[0].evidenceFindings[0].status, 'complete');
  assert.equal(complete.cases[0].incompleteEvidence.length, 0);
  assert.deepEqual(complete.cases[0].findings[0].trace.evidence, {
    source: {
      expression: 'request.query.value',
      file: 'src/route.js'
    },
    sink: {
      expression: 'database.query(value)',
      file: 'src/database.js'
    },
    steps: [{ fromModule: 'src/route.js', toModule: 'src/database.js' }]
  });
  assert.deepEqual(validateBenchmarkReport(complete), { valid: true, errors: [] });

  await t.test('empty source and sink endpoint objects are incomplete', async () => {
    const report = await makePresenceReport({ source: {}, sink: {}, steps: [] });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, false);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('empty source with valid sink is incomplete', async () => {
    const report = await makePresenceReport({
      source: {},
      sink: { expression: 'database.query(value)', file: 'src/database.js' },
      steps: []
    });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, false);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, true);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('valid source with empty sink is incomplete', async () => {
    const report = await makePresenceReport({
      source: { expression: 'request.query.value', file: 'src/route.js' },
      sink: {},
      steps: []
    });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, true);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('missing endpoint expression or file is incomplete', async () => {
    const report = await makePresenceReport({
      source: { file: 'src/route.js' },
      sink: { expression: 'database.query(value)' },
      steps: []
    });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, false);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].findings[0].trace.evidence.source.expression, null);
    assert.equal(report.cases[0].findings[0].trace.evidence.sink.file, null);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('whitespace-only endpoint fields are incomplete', async () => {
    const report = await makePresenceReport({
      source: { expression: ' \t', file: ' ' },
      sink: { expression: '\n', file: '\t' },
      steps: []
    });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, false);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('redaction-placeholder endpoint fields are incomplete', async () => {
    const report = await makePresenceReport({
      source: { expression: '<literal>', file: 'src/route.js' },
      sink: { expression: '<redacted>', file: 'src/database.js' },
      steps: []
    });
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, false);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('same-file source and sink endpoints remain complete', async () => {
    const report = await makePresenceReport({
      source: { expression: 'request.query.value', file: 'src/app.js' },
      sink: { expression: 'database.query(value)', file: 'src/app.js' },
      steps: []
    });
    assert.equal(report.cases[0].evidenceFindings[0].status, 'complete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  const crossFileCases = [
    ['whitespace-only fromModule', { fromModule: ' \t', toModule: 'src/database.js' }],
    ['whitespace-only toModule', { fromModule: 'src/route.js', toModule: '\n' }],
    ['both module fields whitespace-only', { fromModule: ' ', toModule: '\t' }],
    ['empty module fields', { fromModule: '', toModule: '' }],
    ['null module fields', { fromModule: null, toModule: null }],
    ['missing fromModule', { toModule: 'src/database.js' }],
    ['missing toModule', { fromModule: 'src/route.js' }],
    ['placeholder module fields', { fromModule: '<redacted>', toModule: '<literal>' }],
    ['identical meaningful modules', { fromModule: 'src/app.js', toModule: 'src/app.js' }]
  ];
  for (const [name, step] of crossFileCases) {
    await t.test(`meaningful cross-file step rejects ${name}`, async () => {
      const report = await makeEvidenceReport([{
        ...matchingIssue,
        taintTrace: {
          source: { expression: 'request.query.value', file: 'src/route.js' },
          sink: { expression: 'database.query(value)', file: 'src/database.js' },
          steps: [step]
        }
      }]);
      assert.equal(report.cases[0].findings[0].trace.crossFile, false);
      assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
      assert.equal(report.cases[0].incompleteEvidence.length, 1);
      assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
    });
  }

  await t.test('malformed cross-file module types are rejected structurally', () => {
    const report = cloneReport(complete);
    report.cases[0].findings[0].trace.evidence.steps =
      [{ fromModule: 42, toModule: 'src/database.js' }];
    report.cases[0].findings[0].trace.crossFile = false;
    findValidationError(
      report,
      'invalid_string',
      'cases[0].findings[0].trace.evidence.steps[0].fromModule'
    );
  });

  await t.test('distinct meaningful modules remain legitimate cross-file evidence', async () => {
    const report = await makeEvidenceReport([completeIssue]);
    assert.equal(report.cases[0].findings[0].trace.crossFile, true);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'complete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('same-file step cannot satisfy cross-file evidence', async () => {
    const report = await makeEvidenceReport([{
      ...matchingIssue,
      taintTrace: {
        source: { expression: 'request.query.value', file: 'src/app.js' },
        sink: { expression: 'database.query(value)', file: 'src/app.js' },
        steps: [{ fromModule: 'src/app.js', toModule: 'src/app.js' }]
      }
    }]);
    assert.equal(report.cases[0].findings[0].trace.crossFile, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('forged cross-file summary disagrees with serialized evidence', async () => {
    const report = await makeEvidenceReport([{
      ...matchingIssue,
      taintTrace: {
        source: { expression: 'request.query.value', file: 'src/route.js' },
        sink: { expression: 'database.query(value)', file: 'src/database.js' },
        steps: [{ fromModule: '   ', toModule: 'src/database.js' }]
      }
    }]);
    report.cases[0].findings[0].trace.crossFile = true;
    findValidationError(
      report,
      'trace_evidence_summary_mismatch',
      'cases[0].findings[0].trace.crossFile'
    );
  });

  await t.test('meaningful alternate trace can satisfy evidence requirements', async () => {
    const report = await makeEvidenceReport([{
      ...matchingIssue,
      taintTrace: {
        source: { expression: 'request.query.value', file: 'src/route.js' },
        sink: null,
        steps: []
      },
      alternateTaintTraces: [{
        source: { expression: 'request.query.value', file: 'src/route.js' },
        sink: { expression: 'database.query(value)', file: 'src/database.js' },
        steps: [{ fromModule: 'src/route.js', toModule: 'src/database.js' }]
      }]
    }]);
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, true);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].findings[0].alternateTraces[0].sourcePresent, true);
    assert.equal(report.cases[0].findings[0].alternateTraces[0].sinkPresent, true);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'complete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('empty endpoints cannot be promoted by coordinated report claims', async () => {
    const report = await makePresenceReport({ source: {}, sink: {}, steps: [] });
    const item = report.cases[0];
    const trace = item.findings[0].trace;
    trace.evidence = {
      source: { expression: '', file: '' },
      sink: { expression: '', file: '' },
      steps: []
    };
    Object.assign(trace, {
      sourcePresent: false,
      sinkPresent: false,
      sourceExpression: '',
      sourceFile: '',
      sinkExpression: '',
      sinkFile: '',
      crossFile: false,
      stepCount: 0
    });
    item.evidenceFindings[0].status = 'complete';
    item.incompleteEvidence = [];
    report.metrics.evidenceCompleteness.complete += 1;
    report.metrics.evidenceCompleteness.rate = 1;
    report.metrics.detectionEvidence.evidenceCompleteDetections += 1;
    report.metrics.detectionEvidence.evidenceIncompleteDetections -= 1;
    findValidationError(
      report,
      'evidence_match_mismatch',
      'cases[0].evidenceFindings'
    );
  });

  await t.test('endpoint payloads missing required fields or with malformed types fail structurally', () => {
    const missingField = cloneReport(complete);
    delete missingField.cases[0].findings[0].trace.evidence.source.expression;
    findValidationError(
      missingField,
      'required_field_missing',
      'cases[0].findings[0].trace.evidence.source.expression'
    );

    const malformedType = cloneReport(complete);
    malformedType.cases[0].findings[0].trace.evidence.sink = 'not-an-endpoint';
    findValidationError(
      malformedType,
      'invalid_type',
      'cases[0].findings[0].trace.evidence.sink'
    );
  });

  const forgeReportedTraceSummary = (report, overrides = {}) => {
    report.cases[0].findings[0].trace = {
      sourcePresent: true,
      sinkPresent: true,
      sourceExpression: null,
      sourceFile: null,
      sinkExpression: null,
      sinkFile: null,
      crossFile: false,
      stepCount: 0,
      ...overrides
    };
  };
  const forgedMetricReport = (report) => {
    const item = report.cases[0];
    item.evidenceFindings[0].status = 'complete';
    item.incompleteEvidence = [];
    report.metrics.evidenceCompleteness.complete += 1;
    report.metrics.evidenceCompleteness.rate = 1;
    report.metrics.detectionEvidence.evidenceCompleteDetections += 1;
    report.metrics.detectionEvidence.evidenceIncompleteDetections -= 1;
  };
  const forgedSummaryAndMetrics = (report, overrides = {}) => {
    forgeReportedTraceSummary(report, overrides);
    forgedMetricReport(report);
  };
  const mutations = [
    ['forged complete evidence status', (report) => {
      report.cases[0].evidenceFindings[0].status = 'complete';
    }, 'evidence_match_mismatch', 'cases[0].evidenceFindings'],
    ['forged complete status and removed incomplete record', (report) => {
      report.cases[0].evidenceFindings[0].status = 'complete';
      report.cases[0].incompleteEvidence = [];
    }, 'evidence_match_mismatch', 'cases[0].evidenceFindings'],
    ['forged evidence with reconciled aggregate metrics', forgedMetricReport,
      'evidence_match_mismatch', 'cases[0].evidenceFindings'],
    ['presence booleans without trace payload', (report) => {
      forgeReportedTraceSummary(report);
    }, 'required_field_missing', 'cases[0].findings[0].trace.evidence'],
    ['positive step count without trace payload', (report) => {
      forgeReportedTraceSummary(report, { stepCount: 1 });
    }, 'required_field_missing', 'cases[0].findings[0].trace.evidence'],
    ['fabricated expressions and files without trace payload', (report) => {
      forgeReportedTraceSummary(report, {
        sourceExpression: 'request.query.value',
        sourceFile: 'src/route.js',
        sinkExpression: 'database.query(value)',
        sinkFile: 'src/database.js'
      });
    }, 'required_field_missing', 'cases[0].findings[0].trace.evidence'],
    ['fabricated summary and coordinated metrics', (report) => {
      forgedSummaryAndMetrics(report, {
        sourceExpression: 'request.query.value',
        sourceFile: 'src/route.js',
        sinkExpression: 'database.query(value)',
        sinkFile: 'src/database.js'
      });
    }, 'required_field_missing', 'cases[0].findings[0].trace.evidence'],
    ['summary claims details absent from evidence payload', (report) => {
      forgeReportedTraceSummary(report, {
        sourceExpression: 'request.query.value',
        sourceFile: 'src/route.js',
        sinkExpression: 'database.query(value)',
        sinkFile: 'src/database.js',
        evidence: {
          source: null,
          sink: null,
          steps: []
        }
      });
    }, 'trace_evidence_summary_mismatch',
      'cases[0].findings[0].trace.sourcePresent']
  ];
  for (const [name, mutate, code, fieldPath] of mutations) {
    await t.test(name, () => {
      const report = cloneReport(incomplete);
      mutate(report);
      findValidationError(report, code, fieldPath);
    });
  }

  await t.test('missing evidence payload on genuine trace is rejected', () => {
    const report = cloneReport(complete);
    delete report.cases[0].findings[0].trace.evidence;
    findValidationError(
      report,
      'required_field_missing',
      'cases[0].findings[0].trace.evidence'
    );
  });

  await t.test('previous report shape is not accepted under the current schema', () => {
    const report = cloneReport(complete);
    report.schemaVersion = BENCHMARK_REPORT_SCHEMA_VERSION;
    delete report.cases[0].findings[0].trace.evidence;
    findValidationError(
      report,
      'required_field_missing',
      'cases[0].findings[0].trace.evidence'
    );

    const oldSchema = cloneReport(complete);
    oldSchema.schemaVersion = '1.0.0';
    findValidationError(oldSchema, 'unsupported_schema_version', 'schemaVersion');
  });

  await t.test('falsified summary presence flags are rejected', () => {
    const report = cloneReport(complete);
    report.cases[0].findings[0].trace.sourcePresent = false;
    findValidationError(
      report,
      'trace_evidence_summary_mismatch',
      'cases[0].findings[0].trace.sourcePresent'
    );
  });

  await t.test('malformed evidence endpoint fields use structured errors', () => {
    const report = cloneReport(complete);
    report.cases[0].findings[0].trace.evidence.source.expression = undefined;
    findValidationError(
      report,
      'invalid_string',
      'cases[0].findings[0].trace.evidence.source.expression'
    );
  });

  await t.test('findings without a taint-trace requirement remain complete', async () => {
    const report = await makeEvidenceReport([matchingIssue], [
      makeReportExpectedFinding()
    ]);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'complete');
    assert.equal(report.cases[0].findings[0].trace, null);
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('genuine partial trace remains accepted as incomplete', async () => {
    const report = await makeEvidenceReport([{
      ...matchingIssue,
      taintTrace: {
        source: { expression: 'request.query.value', file: 'src/route.js' },
        sink: null,
        steps: []
      }
    }]);
    assert.equal(report.cases[0].findings[0].trace.sourcePresent, true);
    assert.equal(report.cases[0].findings[0].trace.sinkPresent, false);
    assert.equal(report.cases[0].evidenceFindings[0].status, 'incomplete');
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('incomplete evidence and match collections may be reordered', async () => {
    const secondExpected = {
      ...presenceOnlyExpected,
      sourceSpan: { start: 10, end: 15 }
    };
    const report = await makeEvidenceReport([
      matchingIssue,
      {
        ...matchingIssue,
        sourceSpan: { ...secondExpected.sourceSpan }
      }
    ], [presenceOnlyExpected, secondExpected]);
    assert.equal(report.cases[0].incompleteEvidence.length, 2);
    const reordered = cloneReport(report);
    reordered.cases[0].incompleteEvidence.reverse();
    reordered.cases[0].evidenceFindings.reverse();
    reordered.cases[0].matchedExpectedFindings.reverse();
    reordered.cases[0].expectedFindings.reverse();
    assert.deepEqual(validateBenchmarkReport(reordered), { valid: true, errors: [] });
  });

  await t.test('mixed complete and incomplete findings retain per-finding evidence', async () => {
    const secondExpected = {
      ...makeReportExpectedFinding(),
      sourceSpan: { start: 10, end: 15 },
      requireTaintTrace: true
    };
    const report = await makeEvidenceReport([
      completeIssue,
      {
        ...matchingIssue,
        sourceSpan: { ...secondExpected.sourceSpan }
      }
    ], [expected, secondExpected]);
    assert.deepEqual(report.cases[0].evidenceFindings
      .map((item) => item.status).sort(), ['complete', 'incomplete']);
    assert.equal(report.metrics.evidenceCompleteness.complete, 1);
    assert.equal(report.metrics.evidenceCompleteness.expected, 2);
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });
  });

  await t.test('duplicate producers and evidence variants are counted once', async () => {
    const alternateIssue = {
      ...completeIssue,
      evidence: 'Alternate SQL producer evidence',
      taintTrace: {
        source: { expression: 'other.source' },
        sink: { expression: 'other.sink' },
        steps: []
      },
      producerOrigins: ['secondary']
    };
    const thirdAlternateIssue = {
      ...completeIssue,
      evidence: 'Third SQL producer evidence',
      taintTrace: {
        source: { expression: 'third.source' },
        sink: { expression: 'third.sink' },
        steps: []
      },
      producerOrigins: ['tertiary']
    };
    const report = await makeEvidenceReport([
      { ...alternateIssue, producerOrigins: ['primary'] },
      thirdAlternateIssue,
      completeIssue
    ]);
    assert.equal(report.cases[0].findingCount, 1);
    assert.equal(report.metrics.evidenceCompleteness.expected, 1);
    assert.equal(report.cases[0].evidenceFindings.length, 1);
    assert.equal(report.cases[0].findings[0].alternateTraces.length, 2);
    assert.equal(report.cases[0].findings[0].evidenceVariants.length, 3);
    assert.deepEqual(validateBenchmarkReport(report), { valid: true, errors: [] });

    const reorderedEvidence = cloneReport(report);
    reorderedEvidence.cases[0].findings[0].alternateTraces.reverse();
    reorderedEvidence.cases[0].findings[0].evidenceVariants?.reverse();
    assert.deepEqual(validateBenchmarkReport(reorderedEvidence), { valid: true, errors: [] });
  });
});

test('benchmark report validator accepts semantically equivalent array reorderings', async () => {
  const expectedFindings = [
    makeReportExpectedFinding(),
    {
      ...makeReportExpectedFinding(),
      sourceSpan: { start: 10, end: 15 }
    }
  ];
  const report = await makeGeneratedReport({
    cases: [makeReportCase({
      id: 'ordered-match-case',
      expectedOutcome: 'vulnerable',
      expectedFindings
    })],
    issues: expectedFindings.map((expected) => ({
      ruleId: expected.ruleId,
      checkId: TEST_CHECK_ID,
      file: expected.file,
      line: expected.line,
      sourceSpan: { ...expected.sourceSpan },
      evidence: 'Synthetic SQL sink'
    }))
  });
  assert.equal(validateBenchmarkReport(report).valid, true);

  for (const [name, mutate] of [
    ['matched expectations only', (item) => {
      item.matchedExpectedFindings.reverse();
    }],
    ['evidence pairs only', (item) => {
      item.evidenceFindings.reverse();
    }],
    ['matched expectations and evidence pairs', (item) => {
      item.matchedExpectedFindings.reverse();
      item.evidenceFindings.reverse();
    }],
    ['actual findings with updated indexes and references', (item) => {
      item.findings.reverse();
      item.findings.forEach((finding, index) => { finding.index = index; });
      item.evidenceFindings.forEach((pair) => {
        pair.findingIndex = item.findings.findIndex((finding) =>
          finding.sourceSpan.start === pair.expectedFinding.sourceSpan.start
        );
      });
    }],
    ['source expectations and their matched partition', (item) => {
      item.expectedFindings.reverse();
      item.matchedExpectedFindings.reverse();
    }]
  ]) {
    const reordered = cloneReport(report);
    mutate(reordered.cases[0]);
    assert.deepEqual(validateBenchmarkReport(reordered), { valid: true, errors: [] }, name);
  }

  const tampered = cloneReport(report);
  tampered.cases[0].findings.reverse();
  tampered.cases[0].findings.forEach((finding, index) => { finding.index = index; });
  tampered.cases[0].evidenceFindings.reverse();
  tampered.cases[0].evidenceFindings[0].findingIndex =
    (tampered.cases[0].evidenceFindings[0].findingIndex + 1) %
    tampered.cases[0].findings.length;
  findValidationError(tampered, 'evidence_match_mismatch');
});

test('benchmark report validator converts throwing property access to stable errors', async () => {
  const throwingReport = new Proxy({}, {
    get(target, property, receiver) {
      if (property === 'schemaVersion') throw new Error('machine-specific detail');
      return Reflect.get(target, property, receiver);
    }
  });

  const first = validateBenchmarkReport(throwingReport);
  const second = validateBenchmarkReport(throwingReport);
  assert.deepEqual(first, {
    valid: false,
    errors: [{ code: 'validation_exception', path: '$' }]
  });
  assert.deepEqual(second, first);
});

test('benchmark report validator enforces null ratios and rejects a missing schema version', async () => {
  const report = await makeGeneratedReport({
    cases: [makeReportCase({ id: 'empty-safe-case', expectedOutcome: 'safe' })],
    issues: []
  });
  assert.equal(report.metrics.findingLevel.precision, null);
  assert.equal(report.metrics.findingLevel.recall, null);
  assert.equal(report.metrics.findingLevel.f1, null);

  const invalidNull = cloneReport(report);
  invalidNull.metrics.findingLevel.precision = 0;
  findValidationError(
    invalidNull,
    'undefined_ratio_must_be_null',
    'metrics.findingLevel.precision'
  );
  const missingSchema = cloneReport(report);
  delete missingSchema.schemaVersion;
  findValidationError(missingSchema, 'required_field_missing', 'schemaVersion');
});

test('excluded and unresolved-identity outcomes cannot enter clean accuracy totals', async (t) => {
  const partialReport = await makeGeneratedReport({
    cases: [makeReportCase({ id: 'partial-case', expectedOutcome: 'partial' })],
    issues: [],
    analysisStatus: 'partial'
  });
  assert.equal(partialReport.cases[0].excludedFromAccuracy, true);
  assert.equal(partialReport.metrics.findingLevel.falseNegatives, 0);

  const unresolvedReport = await makeGeneratedReport({
    cases: [makeReportCase({
      id: 'unresolved-case',
      expectedOutcome: 'vulnerable',
      expectedFindings: [makeReportExpectedFinding('unverified')]
    })],
    issues: []
  });
  assert.equal(unresolvedReport.cases[0].excludedFromAccuracy, true);
  assert.equal(unresolvedReport.metrics.findingLevel.falseNegatives, 0);

  await t.test('partial case outcomes remain excluded', () => {
    const report = cloneReport(partialReport);
    report.metrics.findingLevel.falseNegatives = 1;
    report.metrics.findingLevel.denominators.recall = 1;
    report.metrics.findingLevel.denominators.f1 = 1;
    report.metrics.findingLevel.recall = 0;
    report.metrics.findingLevel.f1 = 0;
    findValidationError(report, 'global_outcome_count_mismatch',
      'metrics.findingLevel.falseNegatives');
  });
  await t.test('unresolved expected identities remain excluded', () => {
    const report = cloneReport(unresolvedReport);
    report.metrics.findingLevel.falseNegatives = 1;
    report.metrics.findingLevel.denominators.recall = 1;
    report.metrics.findingLevel.denominators.f1 = 1;
    report.metrics.findingLevel.recall = 0;
    report.metrics.findingLevel.f1 = 0;
    findValidationError(report, 'global_outcome_count_mismatch',
      'metrics.findingLevel.falseNegatives');
  });
});

test('benchmark report validation is deterministic and does not mutate its input', async () => {
  const report = await makeGeneratedReport();
  const before = cloneReport(report);

  const first = validateBenchmarkReport(report);
  const second = validateBenchmarkReport(report);

  assert.deepEqual(first, { valid: true, errors: [] });
  assert.deepEqual(second, first);
  assert.deepEqual(report, before);

  const invalid = cloneReport(report);
  invalid.caseCount = -3;
  assert.deepEqual(validateBenchmarkReport(invalid), validateBenchmarkReport(invalid));
});

test('benchmark report validator reports non-JSON data without throwing', async () => {
  const report = await makeGeneratedReport();
  report.cases[0].expectedFindings[0].nonJsonValue = 1n;
  assert.ok(validateBenchmarkReport(report).errors.some((error) =>
    error.code === 'report_not_json_serializable' && error.path === '$'
  ));
});
