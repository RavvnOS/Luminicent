import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeProduction } from '../../utils/productionAnalyzer.js';
import {
  createSinkIdentity,
  reconcileFindingsBySinkIdentity
} from '../../utils/findingIdentity.js';

export const BENCHMARK_VERSION = '1.9.0';
export const BENCHMARK_REPORT_SCHEMA_VERSION = '2.0.0';
export const EXPECTED_OUTCOMES = new Set([
  'vulnerable',
  'safe',
  'partial',
  'unsupported'
]);
const NON_MISMATCH_EXPECTATION_STATUSES = new Set([
  'as_expected',
  'as_expected_with_identity_unverified',
  'identity_unverified',
  'partial_as_expected',
  'partial_identity_unverified',
  'excluded_unsupported'
]);
const EXPECTATION_STATUSES = new Set([
  ...NON_MISMATCH_EXPECTATION_STATUSES,
  'execution_failed',
  'outcome_not_reproduced',
  'partial_incomplete',
  'analysis_incomplete',
  'mismatch'
]);

const manifestPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'cases.json');
const corpusManifestPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '../corpus/manifest.json');
const corpusManifest = JSON.parse(fs.readFileSync(corpusManifestPath, 'utf8'));
const LEGACY_CATEGORY_MAPPINGS = new Map(
  (corpusManifest.legacyCategoryMappings || []).map(({ legacyCategory, canonicalCategory }) =>
    [legacyCategory, canonicalCategory]
  )
);
const CANONICAL_CATEGORIES = new Set(
  [...LEGACY_CATEGORY_MAPPINGS.values()]
);
const BASE_PROJECT_FILES = Object.freeze({
  Dockerfile: 'FROM node:22-alpine\nUSER node\nHEALTHCHECK CMD true\n',
  '.dockerignore': 'node_modules\n',
  'README.md': 'Benchmark fixture project\n',
  'package.json': JSON.stringify({ name: 'luminicent-js-ts-benchmark', version: '1.0.0' }),
  'package-lock.json': JSON.stringify({
    name: 'luminicent-js-ts-benchmark',
    lockfileVersion: 3,
    packages: { '': { name: 'luminicent-js-ts-benchmark', version: '1.0.0' } }
  })
});
const QUIET_LOGGER = Object.freeze({ info() {}, warn() {}, error() {} });
const FIXED_NOW = () => new Date('2026-01-01T00:00:00.000Z');
const ANALYZER_OUTCOMES = new Set([
  'completed',
  'partial',
  'failed',
  'unsupported',
  'skipped'
]);
const LANGUAGE_BY_EXTENSION = new Map([
  ['.cjs', 'javascript'],
  ['.js', 'javascript'],
  ['.mjs', 'javascript'],
  ['.jsx', 'javascript'],
  ['.cts', 'typescript'],
  ['.mts', 'typescript'],
  ['.ts', 'typescript'],
  ['.tsx', 'typescript'],
  ['.py', 'python'],
  ['.pyi', 'python'],
  ['.yaml', 'yaml'],
  ['.yml', 'yaml']
]);
const SUPPORTED_LANGUAGES = new Set(LANGUAGE_BY_EXTENSION.values());
const NON_PROGRAMMING_FILE_EXTENSIONS = new Set(['.json']);

function stableSerialize(value) {
  if (Array.isArray(value)) {
    return `[${value.map(stableSerialize).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) =>
      `${JSON.stringify(key)}:${stableSerialize(value[key])}`
    ).join(',')}}`;
  }
  return JSON.stringify(value);
}

function stableReportSerialize(value, ancestors = new Set()) {
  if (value === null) return 'null';
  if (typeof value === 'undefined') return '"[undefined]"';
  if (typeof value === 'bigint') return JSON.stringify(`[bigint:${value}]`);
  if (typeof value === 'symbol') return JSON.stringify(`[symbol:${value.description || ''}]`);
  if (typeof value === 'function') return '"[function]"';
  if (typeof value === 'number' && !Number.isFinite(value)) {
    return JSON.stringify(`[number:${String(value)}]`);
  }
  if (typeof value !== 'object') return JSON.stringify(value);
  if (ancestors.has(value)) return '"[circular]"';
  ancestors.add(value);
  const serialized = Array.isArray(value)
    ? `[${value.map((item) => stableReportSerialize(item, ancestors)).join(',')}]`
    : `{${Object.keys(value).sort().map((key) =>
      `${JSON.stringify(key)}:${stableReportSerialize(value[key], ancestors)}`
    ).join(',')}}`;
  ancestors.delete(value);
  return serialized;
}

function expectedFindingIdentityKey(benchmarkCase, expected) {
  const ruleIdentity = expected.ruleId ||
    [...(expected.acceptedRuleIds || [])].sort();
  if (expected.sinkIdentity) {
    const canonicalSinkIdentity = canonicalExpectedSinkIdentity(benchmarkCase, expected);
    return canonicalSinkIdentity
      ? stableSerialize(['sink', canonicalSinkIdentity])
      : stableSerialize([
        benchmarkCase.checkId || '',
        ruleIdentity,
        ['opaque-sink', expected.sinkIdentity]
      ]);
  }

  const canonicalSinkIdentity = createSinkIdentity({
    ruleId: expected.ruleId,
    checkId: benchmarkCase.checkId,
    file: expected.file,
    sourceSpan: expected.sourceSpan
  });
  return canonicalSinkIdentity
    ? stableSerialize(['sink', canonicalSinkIdentity])
    : stableSerialize([
      benchmarkCase.checkId || '',
      ruleIdentity,
      ['span', expected.file || '', expected.sourceSpan?.start, expected.sourceSpan?.end]
    ]);
}

function canonicalExpectedSinkIdentity(benchmarkCase, expected) {
  const sinkIdentity = expected.sinkIdentity;
  if (typeof sinkIdentity !== 'string' || !sinkIdentity.startsWith('sink-v1:')) {
    return null;
  }

  const parts = sinkIdentity.split(':');
  if (parts.length !== 6) {
    throw new Error(`Invalid expected sink identity in ${benchmarkCase.id}`);
  }
  const [, file, checkId, ruleId, startText, endText] = parts;
  const start = Number(startText);
  const end = Number(endText);
  if (!file || !checkId || !ruleId ||
      !/^-?\d+$/.test(startText) || !/^-?\d+$/.test(endText) ||
      !Number.isInteger(start) || !Number.isInteger(end) || end <= start ||
      String(start) !== startText || String(end) !== endText) {
    throw new Error(`Invalid expected sink identity in ${benchmarkCase.id}`);
  }

  const sourceSpan = { start, end };
  const canonicalSinkIdentity = createSinkIdentity({
    file,
    checkId,
    ruleId,
    sourceSpan
  });
  if (canonicalSinkIdentity !== sinkIdentity ||
      checkId !== benchmarkCase.checkId ||
      (expected.ruleId && expected.ruleId !== ruleId)) {
    throw new Error(`Inconsistent expected sink identity in ${benchmarkCase.id}`);
  }

  if (expected.file && createSinkIdentity({
    file: expected.file,
    checkId,
    ruleId,
    sourceSpan
  }) !== canonicalSinkIdentity) {
    throw new Error(`Inconsistent expected sink identity in ${benchmarkCase.id}`);
  }
  if (Number.isInteger(expected.sourceSpan?.start) &&
      Number.isInteger(expected.sourceSpan?.end) &&
      (expected.sourceSpan.start !== start || expected.sourceSpan.end !== end)) {
    throw new Error(`Inconsistent expected sink identity in ${benchmarkCase.id}`);
  }
  if (expected.acceptedRuleIds?.length &&
      !expected.acceptedRuleIds.includes(ruleId)) {
    throw new Error(`Inconsistent expected sink identity in ${benchmarkCase.id}`);
  }

  return canonicalSinkIdentity;
}

function expectedFindingSortKey(expected) {
  return stableSerialize({
    ...expected,
    ...(Array.isArray(expected.acceptedRuleIds)
      ? { acceptedRuleIds: [...expected.acceptedRuleIds].sort() }
      : {})
  });
}

function assertUniqueExpectedFindingIdentities(benchmarkCase) {
  const seen = new Set();
  for (const expected of benchmarkCase.expectedFindings || []) {
    const hasVerifiedIdentity = expected.identityStatus === 'verified' ||
      (expected.identityStatus === undefined &&
        (expected.sinkIdentity || expected.sourceSpan));
    if (!hasVerifiedIdentity) continue;

    const identity = expectedFindingIdentityKey(benchmarkCase, expected);
    if (seen.has(identity)) {
      throw new Error(`Duplicate expected finding identity in ${benchmarkCase.id}`);
    }
    seen.add(identity);
  }
}

function assertManifest(manifest) {
  if (manifest?.benchmarkVersion !== BENCHMARK_VERSION || !Array.isArray(manifest.cases)) {
    throw new Error(`Invalid benchmark manifest or unsupported benchmark version: ${manifest?.benchmarkVersion}`);
  }
  const ids = new Set();
  for (const benchmarkCase of manifest.cases) {
    if (!benchmarkCase?.id || ids.has(benchmarkCase.id)) {
      throw new Error(`Missing or duplicate benchmark case id: ${benchmarkCase?.id || '<empty>'}`);
    }
    ids.add(benchmarkCase.id);
    if (!EXPECTED_OUTCOMES.has(benchmarkCase.expectedOutcome)) {
      throw new Error(`Invalid expected outcome for ${benchmarkCase.id}`);
    }
    if (!benchmarkCase.category || !benchmarkCase.checkId || !benchmarkCase.rationale ||
        !benchmarkCase.files || typeof benchmarkCase.files !== 'object') {
      throw new Error(`Incomplete benchmark case metadata: ${benchmarkCase.id}`);
    }
    if (benchmarkCase.expectedOutcome === 'vulnerable' &&
        !benchmarkCase.expectedFindings?.length) {
      throw new Error(`Vulnerable case has no expected findings: ${benchmarkCase.id}`);
    }
    if (benchmarkCase.expectedOutcome === 'safe' &&
        (benchmarkCase.expectedFindings?.length || 0) > 0) {
      throw new Error(`Safe case must not declare expected findings: ${benchmarkCase.id}`);
    }
    for (const expected of benchmarkCase.expectedFindings || []) {
      const hasSpan = Number.isInteger(expected.sourceSpan?.start) &&
        Number.isInteger(expected.sourceSpan?.end) &&
        expected.sourceSpan.end > expected.sourceSpan.start;
      if (expected.identityStatus === 'verified' && !hasSpan && !expected.sinkIdentity) {
        throw new Error(`Verified expected finding has no stable sink identity: ${benchmarkCase.id}`);
      }
      if (expected.identityStatus === 'unverified' &&
          !expected.identityUnverifiedReason) {
        throw new Error(`Unverified expected finding needs a reason: ${benchmarkCase.id}`);
      }
      if (!['verified', 'unverified'].includes(expected.identityStatus)) {
        throw new Error(`Expected finding identity status is missing or invalid: ${benchmarkCase.id}`);
      }
    }
    assertUniqueExpectedFindingIdentities(benchmarkCase);
  }
}

function writeCaseFiles(projectRoot, files) {
  for (const [relativePath, content] of Object.entries(files)) {
    if (typeof content !== 'string' || path.isAbsolute(relativePath)) {
      throw new Error(`Invalid benchmark fixture path or content: ${relativePath}`);
    }
    const destination = path.resolve(projectRoot, relativePath);
    const rel = path.relative(projectRoot, destination);
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      throw new Error(`Benchmark fixture path escapes its temporary project: ${relativePath}`);
    }
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.writeFileSync(destination, content, 'utf8');
  }
}

function reportedRuleIds(finding) {
  return new Set([finding.ruleId, ...(finding.ruleIds || [])].filter(Boolean));
}

function findingLocations(finding) {
  const locations = Array.isArray(finding.locations) ? finding.locations : [];
  return locations.length
    ? locations
    : [{ file: finding.file, line: finding.line }];
}

function findingHasExpectedRule(finding, expected) {
  const allowedRules = expected.acceptedRuleIds || [expected.ruleId];
  const actualRules = reportedRuleIds(finding);
  return allowedRules.some((ruleId) => actualRules.has(ruleId));
}

const TRACE_ENDPOINT_PLACEHOLDERS = new Set(['<literal>', '<redacted>']);

function isMeaningfulTraceValue(value) {
  if (typeof value !== 'string' || value.trim().length === 0) return false;
  return !TRACE_ENDPOINT_PLACEHOLDERS.has(value.trim().toLowerCase());
}

function hasMeaningfulTraceEndpoint(endpoint) {
  return isRecord(endpoint) &&
    isMeaningfulTraceValue(endpoint.expression) &&
    isMeaningfulTraceValue(endpoint.file);
}

function hasMeaningfulCrossFileStep(step) {
  return isRecord(step) &&
    isMeaningfulTraceValue(step.fromModule) &&
    isMeaningfulTraceValue(step.toModule) &&
    step.fromModule !== step.toModule;
}

function traceSummaryFromEvidence(evidence) {
  const source = evidence?.source;
  const sink = evidence?.sink;
  const steps = Array.isArray(evidence?.steps) ? evidence.steps : [];
  return {
    sourcePresent: hasMeaningfulTraceEndpoint(source),
    sinkPresent: hasMeaningfulTraceEndpoint(sink),
    sourceExpression: source?.expression ?? null,
    sourceFile: source?.file ?? null,
    sinkExpression: sink?.expression ?? null,
    sinkFile: sink?.file ?? null,
    crossFile: steps.some(hasMeaningfulCrossFileStep),
    stepCount: steps.length
  };
}

function evidenceMatchesExpectation(finding, expected) {
  const traces = [
    finding.taintTrace,
    ...(finding.taintTrace?.alternatePaths || []),
    ...(finding.alternateTaintTraces || [])
  ].filter(Boolean);
  const requiresTraceEvidence = expected.requireTaintTrace ||
    expected.sourceContains ||
    expected.sinkContains ||
    expected.requireCrossFileStep;
  if (requiresTraceEvidence && !traces.some((trace) =>
    (!expected.requireTaintTrace ||
      (hasMeaningfulTraceEndpoint(trace.source) &&
        hasMeaningfulTraceEndpoint(trace.sink))) &&
    (!expected.sourceContains ||
      (hasMeaningfulTraceEndpoint(trace.source) &&
        trace.source.expression.includes(expected.sourceContains))) &&
    (!expected.sinkContains ||
      String(trace.sink?.expression || finding.sinkExpression || '')
        .includes(expected.sinkContains)) &&
    (!expected.requireCrossFileStep ||
      trace.steps?.some(hasMeaningfulCrossFileStep))
  )) return false;
  if (expected.expectedCwe && !finding.cwe?.includes(expected.expectedCwe)) return false;
  if (expected.evidenceContains &&
      !String(finding.evidence || '').includes(expected.evidenceContains)) return false;
  const provenanceExpectation = expected.sinkProvenance || expected.provenance;
  if (provenanceExpectation) {
    const provenance = finding.sinkProvenance;
    if (!provenance) return false;
    for (const field of ['status', 'resolution', 'api', 'confidence']) {
      if (Object.hasOwn(provenanceExpectation, field) &&
          provenance[field] !== provenanceExpectation[field]) return false;
    }
    if (Object.hasOwn(provenanceExpectation, 'callee') &&
        (provenance.callee || finding.sinkExpression) !== provenanceExpectation.callee) {
      return false;
    }
  }
  if (Object.hasOwn(expected, 'sinkProvenanceConfidence') &&
      finding.sinkProvenance?.confidence !== expected.sinkProvenanceConfidence) {
    return false;
  }
  return Boolean(finding.evidence);
}

function locationMatches(finding, expected) {
  if (finding.file !== expected.file) return false;
  return findingLocations(finding).some((location) =>
    location.file === expected.file &&
    location.line === expected.line &&
    (expected.column === undefined || location.column === expected.column)
  );
}

function sinkIdentityMatches(finding, expected) {
  if (expected.identityStatus === 'unverified') return false;
  if (expected.sinkIdentity) return finding.sinkIdentity === expected.sinkIdentity;
  if (expected.sourceSpan) {
    return finding.sourceSpan?.start === expected.sourceSpan.start &&
      finding.sourceSpan?.end === expected.sourceSpan.end;
  }
  return false;
}

function expectedSinkMatchesFinding(finding, expected) {
  if (!findingHasExpectedRule(finding, expected) ||
      !locationMatches(finding, expected) ||
      !sinkIdentityMatches(finding, expected)) {
    return false;
  }
  return true;
}

function matchExpectedFindings(verifiedExpectations, candidates) {
  const verifiedCandidateIndexes = new Set(candidates
    .map((finding, index) => ({ finding, index }))
    .filter(({ finding }) =>
      finding.sinkIdentityStatus === 'resolved' && finding.sinkIdentity
    )
    .map(({ index }) => index));
  const candidateMatchesByExpected = verifiedExpectations.map((expected) =>
    candidates.flatMap((finding, index) =>
      verifiedCandidateIndexes.has(index) &&
      expectedSinkMatchesFinding(finding, expected)
        ? [index]
        : []
    )
  );
  const expectedToFindingIndex = new Map();
  const findingToExpectedIndex = new Map();
  const assignFinding = (expectedIndex, visitedFindings) => {
    for (const findingIndex of candidateMatchesByExpected[expectedIndex]) {
      if (visitedFindings.has(findingIndex)) continue;
      visitedFindings.add(findingIndex);
      const currentExpectedIndex = findingToExpectedIndex.get(findingIndex);
      if (currentExpectedIndex === undefined ||
          assignFinding(currentExpectedIndex, visitedFindings)) {
        findingToExpectedIndex.set(findingIndex, expectedIndex);
        expectedToFindingIndex.set(expectedIndex, findingIndex);
        return true;
      }
    }
    return false;
  };
  for (let expectedIndex = 0; expectedIndex < verifiedExpectations.length; expectedIndex += 1) {
    assignFinding(expectedIndex, new Set());
  }

  return {
    verifiedCandidateIndexes,
    identityUnverifiedFindingCount: candidates.length - verifiedCandidateIndexes.size,
    expectedToFindingIndex,
    matchedFindingIndexes: new Set(expectedToFindingIndex.values())
  };
}

function uniqueSinkFindings(findings) {
  return reconcileFindingsBySinkIdentity(findings);
}

function safeTraceEndpoint(endpoint) {
  if (!isRecord(endpoint)) return null;
  return {
    expression: typeof endpoint.expression === 'string'
      ? endpoint.expression
      : null,
    file: typeof endpoint.file === 'string' ? endpoint.file : null
  };
}

function safeTraceEvidence(trace) {
  if (!trace) return null;
  return {
    source: safeTraceEndpoint(trace.source),
    sink: safeTraceEndpoint(trace.sink),
    steps: Array.isArray(trace.steps)
      ? trace.steps.map((step) => ({
        fromModule: typeof step?.fromModule === 'string' ? step.fromModule : null,
        toModule: typeof step?.toModule === 'string' ? step.toModule : null
      }))
      : []
  };
}

function safeFindingSummary(finding, index, caseId) {
  const trace = finding.taintTrace;
  const traceEvidence = trace ? safeTraceEvidence(trace) : null;
  const alternateTraces = [
    ...(trace?.alternatePaths || []),
    ...(finding.alternateTaintTraces || [])
  ];
  return {
    caseId,
    index,
    ruleId: finding.ruleId || null,
    ruleIds: [...reportedRuleIds(finding)].sort(),
    checkId: finding.checkId || null,
    file: finding.file || null,
    line: finding.line ?? null,
    column: finding.column ?? null,
    sourceSpan: finding.sourceSpan || null,
    sinkIdentity: finding.sinkIdentity || null,
    sinkIdentityStatus: finding.sinkIdentityStatus || null,
    sinkExpression: finding.sinkExpression || null,
    sinkProvenance: finding.sinkProvenance || null,
    producerOrigins: finding.producerOrigins || null,
    locations: findingLocations(finding).map(({ file, line, column, start, end }) => ({
      file,
      line,
      ...(column !== undefined ? { column } : {}),
      ...(start !== undefined ? { start } : {}),
      ...(end !== undefined ? { end } : {})
    })),
    cwe: [...(finding.cwe || [])].sort(),
    isTaintConfirmed: finding.isTaintConfirmed === true,
    evidenceVariants: finding.evidenceVariants || null,
    evidence: typeof finding.evidence === 'string' ? finding.evidence : null,
    trace: trace ? {
      ...traceSummaryFromEvidence(traceEvidence),
      evidence: traceEvidence
    } : null,
    alternateTraces: alternateTraces.map((alternate) => {
      const evidence = safeTraceEvidence(alternate);
      return {
        ...traceSummaryFromEvidence(evidence),
        evidence
      };
    })
  };
}

function evidenceMatchesFindingSummary(finding, expected) {
  const traces = [finding.trace, ...(finding.alternateTraces || [])]
    .filter(Boolean)
    .map((trace) => trace.evidence || {});
  const [taintTrace, ...alternateTaintTraces] = traces;
  return evidenceMatchesExpectation({
    evidence: finding.evidence,
    sinkExpression: finding.sinkExpression,
    cwe: finding.cwe,
    sinkProvenance: finding.sinkProvenance,
    taintTrace,
    alternateTaintTraces
  }, expected);
}

export function evaluateCase(benchmarkCase, report, error = null) {
  const check = report?.scan?.checks?.find((item) => item.id === benchmarkCase.checkId);
  const analysisStatus = error
    ? 'failed'
    : ANALYZER_OUTCOMES.has(check?.status)
      ? check.status
      : 'failed';
  const rawCandidates = (report?.issues || [])
    .filter((finding) => finding.checkId === benchmarkCase.checkId);
  const candidates = uniqueSinkFindings(rawCandidates);
  const findings = candidates.map((finding, index) =>
    safeFindingSummary(finding, index, benchmarkCase.id)
  );
  assertUniqueExpectedFindingIdentities(benchmarkCase);
  const expectations = [...(benchmarkCase.expectedFindings || [])].sort((left, right) => {
    const leftKey = expectedFindingSortKey(left);
    const rightKey = expectedFindingSortKey(right);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  const verifiedExpectations = expectations.filter((expected) =>
    expected.identityStatus === 'verified' ||
    (expected.identityStatus === undefined &&
      (expected.sinkIdentity || expected.sourceSpan))
  );
  const identityUnverifiedExpectations = expectations.filter((expected) =>
    !verifiedExpectations.includes(expected)
  );
  const matchedExpectedFindings = [];
  const missingExpectedFindings = [];
  const incompleteEvidence = [];
  const evidenceFindings = [];
  const matching = matchExpectedFindings(verifiedExpectations, candidates);
  const identityUnverifiedFindingCount = matching.identityUnverifiedFindingCount;

  for (let expectedIndex = 0; expectedIndex < verifiedExpectations.length; expectedIndex += 1) {
    const expected = verifiedExpectations[expectedIndex];
    const matchIndex = matching.expectedToFindingIndex.get(expectedIndex);
    if (matchIndex === undefined) {
      missingExpectedFindings.push(expected);
      continue;
    }
    matchedExpectedFindings.push(expected);
    const complete = evidenceMatchesExpectation(candidates[matchIndex], expected);
    evidenceFindings.push({
      expectedFinding: expected,
      findingIndex: matchIndex,
      status: complete ? 'complete' : 'incomplete'
    });
    if (!complete) {
      incompleteEvidence.push(expected);
    }
  }

  const unexpectedFindings = findings.filter((_finding, index) =>
    matching.verifiedCandidateIndexes.has(index) &&
      !matching.matchedFindingIndexes.has(index)
  );
  const exclusionReasons = [];
  if (benchmarkCase.expectedOutcome === 'partial') {
    exclusionReasons.push('partial_outcome');
  }
  if (benchmarkCase.expectedOutcome === 'unsupported') {
    exclusionReasons.push('unsupported_outcome');
  }
  if (benchmarkCase.expectedOutcome !== 'partial' &&
      benchmarkCase.expectedOutcome !== 'unsupported' &&
      analysisStatus !== 'completed') {
    exclusionReasons.push('analysis_incomplete');
  }
  if (identityUnverifiedFindingCount > 0) {
    exclusionReasons.push('identity_unverified_findings');
  }
  if (identityUnverifiedExpectations.length > 0) {
    exclusionReasons.push('identity_unverified_expectations');
  }
  const excludedFromAccuracy = exclusionReasons.length > 0;
  let expectationStatus;
  if (error) {
    expectationStatus = 'execution_failed';
  } else if (benchmarkCase.expectedOutcome === 'unsupported') {
    expectationStatus = 'excluded_unsupported';
  } else if (benchmarkCase.expectedOutcome === 'partial') {
    expectationStatus = analysisStatus !== 'partial'
      ? 'outcome_not_reproduced'
      : missingExpectedFindings.length || unexpectedFindings.length
        ? 'partial_incomplete'
        : identityUnverifiedExpectations.length || identityUnverifiedFindingCount > 0
          ? 'partial_identity_unverified'
          : 'partial_as_expected';
  } else if (analysisStatus !== 'completed') {
    expectationStatus = 'analysis_incomplete';
  } else if (missingExpectedFindings.length || unexpectedFindings.length) {
    expectationStatus = 'mismatch';
  } else if (identityUnverifiedFindingCount > 0) {
    expectationStatus = 'identity_unverified';
  } else if (identityUnverifiedExpectations.length) {
    expectationStatus = verifiedExpectations.length
      ? 'as_expected_with_identity_unverified'
      : 'identity_unverified';
  } else {
    expectationStatus = 'as_expected';
  }

  return {
    id: benchmarkCase.id,
    category: benchmarkCase.category,
    expectedOutcome: benchmarkCase.expectedOutcome,
    checkId: benchmarkCase.checkId,
    rationale: benchmarkCase.rationale,
    analysisStatus,
    analysisReason: check?.reason?.code || (error ? 'analyzer_execution_failed' : null),
    expectationStatus,
    excludedFromAccuracy,
    exclusionReasons,
    language: benchmarkCase.language ?? null,
    repositoryId: benchmarkCase.repositoryId ?? null,
    files: Object.keys(benchmarkCase.files || {}),
    findingCount: findings.length,
    expectedFindingCount: expectations.length,
    verifiedExpectedFindingCount: verifiedExpectations.length,
    identityUnverifiedExpectationCount: identityUnverifiedExpectations.length,
    identityUnverifiedFindingCount,
    findingOutcomes: {
      truePositives: matchedExpectedFindings.length,
      falsePositives: unexpectedFindings.length,
      falseNegatives: missingExpectedFindings.length
    },
    expectedFindings: expectations,
    identityUnverifiedExpectations,
    findings,
    matchedExpectedFindings,
    missingExpectedFindings,
    unexpectedFindings,
    incompleteEvidence,
    evidenceFindings
  };
}

function ratio(numerator, denominator) {
  return denominator === 0 ? null : numerator / denominator;
}

function confusionMetrics(truePositives, falsePositives, falseNegatives) {
  const precisionDenominator = truePositives + falsePositives;
  const recallDenominator = truePositives + falseNegatives;
  const f1Denominator = (2 * truePositives) + falsePositives + falseNegatives;
  return {
    precision: ratio(truePositives, precisionDenominator),
    recall: ratio(truePositives, recallDenominator),
    f1: ratio(2 * truePositives, f1Denominator),
    denominators: {
      precision: precisionDenominator,
      recall: recallDenominator,
      f1: f1Denominator
    }
  };
}

function normalizeDimensionValue(value, dimension) {
  const reasonNames = {
    repository: {
      missing: 'missing_repository_id',
      ambiguous: 'ambiguous_repository_id',
      invalid: 'invalid_repository_id'
    }
  }[dimension];
  if (value === undefined || value === null) {
    return { value: null, reason: reasonNames.missing };
  }
  const values = Array.isArray(value) ? value : [value];
  if (!values.every((item) => typeof item === 'string' && item.trim())) {
    return { value: null, reason: reasonNames.invalid };
  }
  const uniqueValues = [...new Set(values.map((item) => item.trim()))];
  if (uniqueValues.length !== 1) {
    return {
      value: null,
      reason: uniqueValues.length ? reasonNames.ambiguous : reasonNames.missing
    };
  }
  return { value: uniqueValues[0], reason: null };
}

function normalizeLanguageMetadata(value) {
  if (value === undefined || value === null) {
    return { value: null, reason: 'missing_language_metadata' };
  }
  const values = Array.isArray(value) ? value : [value];
  if (values.length === 0) {
    return { value: null, reason: 'missing_language_metadata' };
  }
  if (!values.every((item) => typeof item === 'string' && item.trim())) {
    return { value: null, reason: 'invalid_language_metadata' };
  }
  const uniqueValues = [...new Set(values.map((item) => item.trim()))];
  if (uniqueValues.length !== 1) {
    return { value: null, reason: 'ambiguous_language_metadata' };
  }
  const [language] = uniqueValues;
  return SUPPORTED_LANGUAGES.has(language)
    ? { value: language, reason: null }
    : { value: null, reason: 'unsupported_language_metadata' };
}

function normalizeCategoryValue(value) {
  if (value === undefined || value === null) {
    return { value: null, reason: 'missing_category' };
  }
  const values = Array.isArray(value) ? value : [value];
  if (values.length === 0) {
    return { value: null, reason: 'missing_category' };
  }
  if (!values.every((item) => typeof item === 'string' && item.trim())) {
    return { value: null, reason: 'invalid_category_metadata' };
  }
  const canonicalValues = values.map((item) => {
    const category = item.trim();
    return LEGACY_CATEGORY_MAPPINGS.get(category) ||
      (CANONICAL_CATEGORIES.has(category) ? category : null);
  });
  if (canonicalValues.some((category) => !category)) {
    return { value: null, reason: 'unmapped_category' };
  }
  const uniqueValues = [...new Set(canonicalValues)];
  if (uniqueValues.length !== 1) {
    return { value: null, reason: 'ambiguous_category_metadata' };
  }
  return { value: uniqueValues[0], reason: null };
}

function normalizeAttributionPath(file) {
  if (typeof file !== 'string' || !file.trim()) return null;
  const normalized = file.replace(/\\/g, '/').replace(/^\.\//, '');
  return normalized || null;
}

function inferLanguageFromFile(file) {
  const normalized = normalizeAttributionPath(file);
  if (!normalized) return null;
  return LANGUAGE_BY_EXTENSION.get(path.posix.extname(normalized).toLowerCase()) || null;
}

function languageAttributionFailureReason(file) {
  const normalized = normalizeAttributionPath(file);
  const extension = normalized
    ? path.posix.extname(normalized).toLowerCase()
    : '';
  if (!extension || extension === '.') return 'file_extension_missing';
  if (NON_PROGRAMMING_FILE_EXTENSIONS.has(extension)) {
    return 'non_programming_file_extension';
  }
  return 'unsupported_file_extension';
}

function caseDimensionMetadata(result, dimension) {
  if (dimension === 'category') {
    return normalizeCategoryValue(result.category);
  }
  if (dimension === 'repository') {
    return normalizeDimensionValue(result.repositoryId, 'repository');
  }
  if (dimension === 'file') {
    if (!Array.isArray(result.files) || result.files.length === 0) {
      return { values: [], reasons: ['missing_file_metadata'] };
    }
    const values = new Set();
    const reasons = new Set();
    for (const file of result.files) {
      const normalized = normalizeAttributionPath(file);
      if (normalized) values.add(normalized);
      else reasons.add('invalid_file_metadata');
    }
    if (values.size === 0 && reasons.size === 0) reasons.add('missing_file_metadata');
    return { values: [...values], reasons: [...reasons] };
  }
  const explicitLanguage = normalizeLanguageMetadata(result.language);
  if (explicitLanguage.value) {
    const reasons = new Set();
    for (const file of result.files || []) {
      const normalizedFile = normalizeAttributionPath(file);
      if (!normalizedFile) {
        reasons.add('invalid_file_metadata');
        continue;
      }
      const fileLanguage = inferLanguageFromFile(normalizedFile);
      if (!fileLanguage) reasons.add(languageAttributionFailureReason(normalizedFile));
      else if (fileLanguage !== explicitLanguage.value) {
        reasons.add('language_metadata_extension_conflict');
      }
    }
    return { values: [explicitLanguage.value], reasons: [...reasons] };
  }
  if (explicitLanguage.reason !== 'missing_language_metadata') {
    return { values: [], reasons: [explicitLanguage.reason] };
  }
  if (!Array.isArray(result.files) || result.files.length === 0) {
    return { values: [], reasons: ['missing_language_metadata'] };
  }
  const values = new Set();
  const reasons = new Set();
  for (const file of result.files) {
    const normalized = normalizeAttributionPath(file);
    if (!normalized) {
      reasons.add('invalid_file_metadata');
      continue;
    }
    const language = inferLanguageFromFile(normalized);
    if (language) values.add(language);
    else reasons.add(languageAttributionFailureReason(normalized));
  }
  if (values.size === 0 && reasons.size === 0) reasons.add('missing_language_metadata');
  return { values: [...values], reasons: [...reasons] };
}

function findingFileAttribution(finding) {
  const directPath = normalizeAttributionPath(finding?.file);
  if (directPath) return { value: directPath, reason: null };
  if (finding?.file !== undefined && finding.file !== null) {
    return { value: null, reason: 'invalid_finding_file' };
  }
  const locations = Array.isArray(finding?.locations) ? finding.locations : [];
  if (locations.length === 0) return { value: null, reason: 'missing_finding_file' };
  const normalizedLocations = locations.map((location) =>
    normalizeAttributionPath(location?.file)
  );
  if (normalizedLocations.some((file) => !file)) {
    return { value: null, reason: 'ambiguous_file_locations' };
  }
  const uniqueLocations = [...new Set(normalizedLocations)];
  return uniqueLocations.length === 1
    ? { value: uniqueLocations[0], reason: null }
    : { value: null, reason: 'ambiguous_file_locations' };
}

function outcomeDimensionValue(result, finding, dimension) {
  if (dimension === 'category') {
    return normalizeCategoryValue(result.category);
  }
  if (dimension === 'repository') {
    return normalizeDimensionValue(result.repositoryId, 'repository');
  }
  if (dimension === 'file') {
    return findingFileAttribution(finding);
  }
  const file = findingFileAttribution(finding);
  if (!file.value) return file;
  const language = inferLanguageFromFile(file.value);
  const explicitLanguage = normalizeLanguageMetadata(result.language);
  if (explicitLanguage.reason &&
      explicitLanguage.reason !== 'missing_language_metadata') {
    return { value: null, reason: explicitLanguage.reason };
  }
  if (!language) {
    return { value: null, reason: languageAttributionFailureReason(file.value) };
  }
  if (explicitLanguage.value && explicitLanguage.value !== language) {
    return { value: null, reason: 'language_metadata_extension_conflict' };
  }
  return { value: language, reason: null };
}

function createMetricAccumulator() {
  return {
    caseIds: new Set(),
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  };
}

function finalizeMetricAccumulator(id, accumulator) {
  return {
    id,
    caseCount: accumulator.caseIds.size,
    truePositives: accumulator.truePositives,
    falsePositives: accumulator.falsePositives,
    falseNegatives: accumulator.falseNegatives,
    ...confusionMetrics(
      accumulator.truePositives,
      accumulator.falsePositives,
      accumulator.falseNegatives
    )
  };
}

function findingOutcomeRecords(result) {
  return [
    ...(result.matchedExpectedFindings || []).map((finding) => ({
      outcome: 'truePositives',
      finding
    })),
    ...(result.unexpectedFindings || []).map((finding) => ({
      outcome: 'falsePositives',
      finding
    })),
    ...(result.missingExpectedFindings || []).map((finding) => ({
      outcome: 'falseNegatives',
      finding
    }))
  ];
}

function buildFindingBreakdown(caseResults, dimension) {
  const groups = new Map();
  const unattributed = createMetricAccumulator();
  const unattributedReasonCounts = new Map();
  const metadataUnavailableCaseIds = new Set();
  const metadataReasonCounts = new Map();
  const excludedCaseCount = caseResults.filter((result) =>
    result.excludedFromAccuracy
  ).length;

  const getGroup = (id) => {
    if (!groups.has(id)) groups.set(id, createMetricAccumulator());
    return groups.get(id);
  };
  const addMetadataReason = (caseId, reason) => {
    metadataUnavailableCaseIds.add(caseId);
    metadataReasonCounts.set(reason, (metadataReasonCounts.get(reason) || 0) + 1);
  };

  for (const result of caseResults) {
    if (result.excludedFromAccuracy) continue;

    const metadata = caseDimensionMetadata(result, dimension);
    if (metadata.values) {
      for (const value of metadata.values) {
        getGroup(value).caseIds.add(result.id);
      }
    } else if (metadata.value) {
      getGroup(metadata.value).caseIds.add(result.id);
    }
    for (const reason of metadata.reasons || (metadata.reason ? [metadata.reason] : [])) {
      addMetadataReason(result.id, reason);
    }

    for (const { outcome, finding } of findingOutcomeRecords(result)) {
      const attribution = outcomeDimensionValue(result, finding, dimension);
      if (attribution.value) {
        const group = getGroup(attribution.value);
        group.caseIds.add(result.id);
        group[outcome] += 1;
      } else {
        unattributed.caseIds.add(result.id);
        unattributed[outcome] += 1;
        const reason = attribution.reason || `unknown_${dimension}`;
        unattributedReasonCounts.set(reason, (unattributedReasonCounts.get(reason) || 0) + 1);
      }
    }
  }

  const finalizedUnattributed = finalizeMetricAccumulator('unattributed', unattributed);
  finalizedUnattributed.outcomeCount =
    unattributed.truePositives + unattributed.falsePositives + unattributed.falseNegatives;
  finalizedUnattributed.reasonCounts = Object.fromEntries(
    [...unattributedReasonCounts].sort(([left], [right]) => left.localeCompare(right))
  );
  finalizedUnattributed.metadataUnavailableCaseCount = metadataUnavailableCaseIds.size;
  finalizedUnattributed.metadataReasonCounts = Object.fromEntries(
    [...metadataReasonCounts].sort(([left], [right]) => left.localeCompare(right))
  );

  return {
    aggregation: 'micro',
    attributionComplete: finalizedUnattributed.outcomeCount === 0 &&
      finalizedUnattributed.metadataUnavailableCaseCount === 0,
    groups: [...groups.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([id, accumulator]) => finalizeMetricAccumulator(id, accumulator)),
    unattributed: finalizedUnattributed,
    excludedCaseCount
  };
}

export function calculateMetrics(caseResults) {
  const cases = {
    truePositives: 0,
    trueNegatives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    excluded: 0
  };
  const findings = {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  };
  let expectedEvidenceCount = 0;
  let completeEvidenceCount = 0;
  const partialFindingLevel = {
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0
  };
  const detectionEvidence = {
    verifiedExpectedSinks: 0,
    identityUnverifiedExpectations: 0,
    matchedDetections: 0,
    missingDetections: 0,
    evidenceCompleteDetections: 0,
    evidenceIncompleteDetections: 0,
    identityUnverifiedFindings: 0
  };

  for (const result of caseResults) {
    const matchedCount = result.matchedExpectedFindings.length;
    const missingCount = result.missingExpectedFindings.length;
    detectionEvidence.verifiedExpectedSinks += result.verifiedExpectedFindingCount ??
      matchedCount + missingCount;
    detectionEvidence.identityUnverifiedExpectations +=
      result.identityUnverifiedExpectationCount || 0;
    detectionEvidence.matchedDetections += matchedCount;
    detectionEvidence.missingDetections += missingCount;
    detectionEvidence.evidenceCompleteDetections +=
      matchedCount - result.incompleteEvidence.length;
    detectionEvidence.evidenceIncompleteDetections += result.incompleteEvidence.length;
    detectionEvidence.identityUnverifiedFindings +=
      result.identityUnverifiedFindingCount || 0;

    if (result.analysisStatus === 'partial') {
      partialFindingLevel.truePositives += result.findingOutcomes.truePositives;
      partialFindingLevel.falsePositives += result.findingOutcomes.falsePositives;
      partialFindingLevel.falseNegatives += result.findingOutcomes.falseNegatives;
    }
    if (result.excludedFromAccuracy) {
      cases.excluded += 1;
      continue;
    }

    const unexpectedCount = result.unexpectedFindings.length;
    expectedEvidenceCount += matchedCount;
    completeEvidenceCount += matchedCount - result.incompleteEvidence.length;

    findings.truePositives += matchedCount;
    findings.falseNegatives += missingCount;
    findings.falsePositives += unexpectedCount;

    if (result.expectedOutcome === 'vulnerable') {
      if (matchedCount > 0) cases.truePositives += 1;
      else cases.falseNegatives += 1;
    } else if (result.expectedOutcome === 'safe') {
      if (result.findingCount === 0) cases.trueNegatives += 1;
      else cases.falsePositives += 1;
    }
  }

  const statusCounts = Object.fromEntries([...ANALYZER_OUTCOMES].map((status) => [
    status,
    caseResults.filter((item) => item.analysisStatus === status).length
  ]));
  const supportedCases = caseResults.filter((item) =>
    item.expectedOutcome !== 'unsupported'
  );
  const completionDenominator = supportedCases.length;
  const perCaseFindingMetrics = caseResults.map((result) => {
    const {
      truePositives,
      falsePositives,
      falseNegatives
    } = result.findingOutcomes;
    const metrics = confusionMetrics(truePositives, falsePositives, falseNegatives);
    return {
      caseId: result.id,
      includedInAccuracy: !result.excludedFromAccuracy,
      exclusionReasons: result.exclusionReasons || [],
      truePositives,
      falsePositives,
      falseNegatives,
      precision: result.excludedFromAccuracy ? null : metrics.precision,
      recall: result.excludedFromAccuracy ? null : metrics.recall,
      f1: result.excludedFromAccuracy ? null : metrics.f1,
      denominators: metrics.denominators
    };
  }).sort((left, right) => left.caseId.localeCompare(right.caseId));
  const excludedCaseDiagnostics = caseResults
    .filter((result) => result.excludedFromAccuracy)
    .map((result) => ({
      caseId: result.id,
      reasons: result.exclusionReasons || [],
      ...result.findingOutcomes
    }))
    .sort((left, right) => left.caseId.localeCompare(right.caseId));

  return {
    caseLevel: {
      ...cases,
      aggregation: 'micro',
      ...confusionMetrics(
        cases.truePositives,
        cases.falsePositives,
        cases.falseNegatives
      )
    },
    findingLevel: {
      ...findings,
      aggregation: 'micro',
      ...confusionMetrics(
        findings.truePositives,
        findings.falsePositives,
        findings.falseNegatives
      ),
      perCase: perCaseFindingMetrics
    },
    breakdowns: {
      excludedCaseCount: excludedCaseDiagnostics.length,
      excludedCaseDiagnostics,
      category: buildFindingBreakdown(caseResults, 'category'),
      language: buildFindingBreakdown(caseResults, 'language'),
      file: buildFindingBreakdown(caseResults, 'file'),
      repository: buildFindingBreakdown(caseResults, 'repository')
    },
    evidenceCompleteness: {
      complete: completeEvidenceCount,
      expected: expectedEvidenceCount,
      rate: ratio(completeEvidenceCount, expectedEvidenceCount),
      denominator: expectedEvidenceCount,
      scope: 'matched detections in cases included in supported accuracy'
    },
    detectionEvidence: {
      ...detectionEvidence,
      evidenceCompletenessDenominator:
        detectionEvidence.matchedDetections
    },
    analysis: {
      statusCounts,
      supportedCaseCount: completionDenominator,
      completedSupportedCases: supportedCases.filter((item) =>
        item.analysisStatus === 'completed'
      ).length,
      completionRate: ratio(
        supportedCases.filter((item) => item.analysisStatus === 'completed').length,
        completionDenominator
      ),
      completionDenominator,
      partialCases: supportedCases.filter((item) => item.analysisStatus === 'partial').length,
      partialAnalysisRate: ratio(
        supportedCases.filter((item) => item.analysisStatus === 'partial').length,
        completionDenominator
      ),
      partialAnalysisDenominator: completionDenominator,
      unsupportedCaseCount: caseResults.filter((item) =>
        item.expectedOutcome === 'unsupported'
      ).length,
      partialFindingLevel
    }
  };
}

export function summarizeOutcomes(caseResults) {
  const summary = {};
  for (const item of caseResults) {
    summary[item.category] ||= {};
    summary[item.category][item.expectedOutcome] =
      (summary[item.category][item.expectedOutcome] || 0) + 1;
  }
  return Object.fromEntries(Object.entries(summary).sort(([left], [right]) =>
    left.localeCompare(right)
  ).map(([category, outcomes]) => [
    category,
    Object.fromEntries(Object.entries(outcomes).sort(([left], [right]) =>
      left.localeCompare(right)
    ))
  ]));
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function isCount(value) {
  return Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
}

function validationPath(parent, child) {
  return parent ? `${parent}.${child}` : child;
}

function expectedBreakdown(caseResults, dimension) {
  const groups = new Map();
  const unattributed = createMetricAccumulator();
  const unattributedReasonCounts = new Map();
  const metadataUnavailableCaseIds = new Set();
  const metadataReasonCounts = new Map();
  const excludedCaseCount = caseResults.filter((result) =>
    result.excludedFromAccuracy
  ).length;

  const getGroup = (id) => {
    if (!groups.has(id)) groups.set(id, createMetricAccumulator());
    return groups.get(id);
  };
  const addMetadataReason = (caseId, reason) => {
    metadataUnavailableCaseIds.add(caseId);
    metadataReasonCounts.set(reason, (metadataReasonCounts.get(reason) || 0) + 1);
  };

  for (const result of caseResults) {
    if (result.excludedFromAccuracy) continue;

    const metadata = caseDimensionMetadata(result, dimension);
    if (metadata.values) {
      for (const value of metadata.values) getGroup(value).caseIds.add(result.id);
    } else if (metadata.value) {
      getGroup(metadata.value).caseIds.add(result.id);
    }
    for (const reason of metadata.reasons || (metadata.reason ? [metadata.reason] : [])) {
      addMetadataReason(result.id, reason);
    }

    for (const { outcome, finding } of findingOutcomeRecords(result)) {
      const attribution = outcomeDimensionValue(result, finding, dimension);
      if (attribution.value) {
        const group = getGroup(attribution.value);
        group.caseIds.add(result.id);
        group[outcome] += 1;
      } else {
        unattributed.caseIds.add(result.id);
        unattributed[outcome] += 1;
        const reason = attribution.reason || `unknown_${dimension}`;
        unattributedReasonCounts.set(reason, (unattributedReasonCounts.get(reason) || 0) + 1);
      }
    }
  }

  const finalizedUnattributed = finalizeMetricAccumulator('unattributed', unattributed);
  finalizedUnattributed.outcomeCount =
    unattributed.truePositives + unattributed.falsePositives + unattributed.falseNegatives;
  finalizedUnattributed.reasonCounts = Object.fromEntries(
    [...unattributedReasonCounts].sort(([left], [right]) => left.localeCompare(right))
  );
  finalizedUnattributed.metadataUnavailableCaseCount = metadataUnavailableCaseIds.size;
  finalizedUnattributed.metadataReasonCounts = Object.fromEntries(
    [...metadataReasonCounts].sort(([left], [right]) => left.localeCompare(right))
  );

  return {
    aggregation: 'micro',
    attributionComplete: finalizedUnattributed.outcomeCount === 0 &&
      finalizedUnattributed.metadataUnavailableCaseCount === 0,
    groups: [...groups.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([id, accumulator]) => finalizeMetricAccumulator(id, accumulator)),
    unattributed: finalizedUnattributed,
    excludedCaseCount
  };
}

function expectedCategoryOutcomeCounts(caseResults) {
  const categories = new Map();
  for (const result of caseResults) {
    if (!categories.has(result.category)) categories.set(result.category, new Map());
    const outcomes = categories.get(result.category);
    outcomes.set(result.expectedOutcome, (outcomes.get(result.expectedOutcome) || 0) + 1);
  }
  return Object.fromEntries([...categories.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([category, outcomes]) => [
      category,
      Object.fromEntries([...outcomes.entries()]
        .sort(([left], [right]) => left.localeCompare(right)))
    ]));
}

/**
 * Validate the versioned report contract without mutating or normalizing the report.
 * Errors contain only stable codes and report-relative paths.
 */
function validateBenchmarkReportInternal(report) {
  const errors = [];
  const addError = (code, fieldPath) => errors.push({ code, path: fieldPath });
  const requireRecord = (value, fieldPath) => {
    if (!isRecord(value)) {
      addError('invalid_type', fieldPath);
      return null;
    }
    return value;
  };
  const requireArray = (value, fieldPath) => {
    if (!Array.isArray(value)) {
      addError('invalid_type', fieldPath);
      return null;
    }
    return value;
  };
  const requireFields = (value, fields, fieldPath) => {
    for (const field of fields) {
      if (!Object.hasOwn(value, field)) {
        addError('required_field_missing', validationPath(fieldPath, field));
      }
    }
  };
  const requireString = (value, fieldPath, allowEmpty = false) => {
    if (typeof value !== 'string' || (!allowEmpty && !isNonEmptyString(value))) {
      addError('invalid_string', fieldPath);
      return false;
    }
    return true;
  };
  const requireCount = (value, fieldPath) => {
    if (!isCount(value)) {
      addError('invalid_count', fieldPath);
      return false;
    }
    return true;
  };
  const requireStringArray = (value, fieldPath) => {
    const values = requireArray(value, fieldPath);
    if (!values) return null;
    values.forEach((item, index) => requireString(item, `${fieldPath}[${index}]`));
    return values;
  };
  const validateExpectedFinding = (value, fieldPath, caseRecord) => {
    const expected = requireRecord(value, fieldPath);
    if (!expected) return false;
    let valid = true;
    const invalid = (code, path) => {
      addError(code, path);
      valid = false;
    };
    const required = ['file', 'line', 'identityStatus'];
    requireFields(expected, required, fieldPath);
    if (!isNonEmptyString(expected.file)) invalid('invalid_expected_identity', `${fieldPath}.file`);
    if (!isCount(expected.line)) invalid('invalid_expected_identity', `${fieldPath}.line`);

    if (Object.hasOwn(expected, 'ruleId') &&
        !isNonEmptyString(expected.ruleId)) {
      invalid('invalid_expected_identity', `${fieldPath}.ruleId`);
    }
    if (Object.hasOwn(expected, 'acceptedRuleIds')) {
      const acceptedRuleIds = requireStringArray(
        expected.acceptedRuleIds,
        `${fieldPath}.acceptedRuleIds`
      );
      if (acceptedRuleIds && acceptedRuleIds.length === 0) {
        invalid('invalid_expected_identity', `${fieldPath}.acceptedRuleIds`);
      }
    }
    if (!isNonEmptyString(expected.ruleId) &&
        !(Array.isArray(expected.acceptedRuleIds) &&
          expected.acceptedRuleIds.length > 0 &&
          expected.acceptedRuleIds.every(isNonEmptyString))) {
      invalid('invalid_expected_identity', fieldPath);
    }

    if (!['verified', 'unverified'].includes(expected.identityStatus)) {
      invalid('invalid_expected_identity_status', `${fieldPath}.identityStatus`);
    }
    if (Object.hasOwn(expected, 'sourceSpan')) {
      const span = requireRecord(expected.sourceSpan, `${fieldPath}.sourceSpan`);
      if (span) {
        requireFields(span, ['start', 'end'], `${fieldPath}.sourceSpan`);
        const startValid = requireCount(span.start, `${fieldPath}.sourceSpan.start`);
        const endValid = requireCount(span.end, `${fieldPath}.sourceSpan.end`);
        if (!startValid || !endValid || span.end <= span.start) {
          invalid('invalid_expected_identity', `${fieldPath}.sourceSpan`);
        }
      } else {
        valid = false;
      }
    }
    if (Object.hasOwn(expected, 'sinkIdentity')) {
      requireString(expected.sinkIdentity, `${fieldPath}.sinkIdentity`);
    }
    if (expected.identityStatus === 'verified') {
      if (!isRecord(expected.sourceSpan) && !isNonEmptyString(expected.sinkIdentity)) {
        invalid('invalid_expected_identity', fieldPath);
      }
      if (isNonEmptyString(expected.sinkIdentity) &&
          expected.sinkIdentity.startsWith('sink-v1:')) {
        try {
          if (canonicalExpectedSinkIdentity(caseRecord, expected) !== expected.sinkIdentity) {
            invalid('invalid_expected_identity', `${fieldPath}.sinkIdentity`);
          }
        } catch {
          invalid('invalid_expected_identity', `${fieldPath}.sinkIdentity`);
        }
      }
    } else if (expected.identityStatus === 'unverified') {
      if (!isNonEmptyString(expected.identityUnverifiedReason)) {
        invalid('invalid_expected_identity', `${fieldPath}.identityUnverifiedReason`);
      }
    }
    if (Object.hasOwn(expected, 'identityUnverifiedReason') &&
        typeof expected.identityUnverifiedReason !== 'string') {
      invalid('invalid_expected_identity', `${fieldPath}.identityUnverifiedReason`);
    }
    for (const field of [
      'sourceContains', 'sinkContains', 'evidenceContains', 'expectedCwe'
    ]) {
      if (Object.hasOwn(expected, field) && typeof expected[field] !== 'string') {
        invalid('invalid_expected_finding_field', `${fieldPath}.${field}`);
      }
    }
    for (const field of ['requireTaintTrace', 'requireCrossFileStep']) {
      if (Object.hasOwn(expected, field) && typeof expected[field] !== 'boolean') {
        invalid('invalid_expected_finding_field', `${fieldPath}.${field}`);
      }
    }
    if (Object.hasOwn(expected, 'sinkProvenanceConfidence') &&
        (typeof expected.sinkProvenanceConfidence !== 'number' ||
          !Number.isFinite(expected.sinkProvenanceConfidence))) {
      invalid('invalid_expected_finding_field', `${fieldPath}.sinkProvenanceConfidence`);
    }
    for (const field of ['sinkProvenance', 'provenance']) {
      if (!Object.hasOwn(expected, field)) continue;
      const provenance = requireRecord(expected[field], `${fieldPath}.${field}`);
      if (!provenance) {
        valid = false;
        continue;
      }
      for (const name of ['status', 'resolution', 'api', 'callee']) {
        if (Object.hasOwn(provenance, name) &&
            typeof provenance[name] !== 'string') {
          invalid('invalid_expected_finding_field', `${fieldPath}.${field}.${name}`);
        }
      }
      if (Object.hasOwn(provenance, 'confidence') &&
          (typeof provenance.confidence !== 'number' ||
            !Number.isFinite(provenance.confidence))) {
        invalid('invalid_expected_finding_field', `${fieldPath}.${field}.confidence`);
      }
    }
    return valid;
  };
  const requireRatio = (value, expected, fieldPath, denominator) => {
    if (denominator === 0) {
      if (value !== null) addError('undefined_ratio_must_be_null', fieldPath);
      return;
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
      addError('invalid_ratio', fieldPath);
      return;
    }
    if (value !== expected) addError('ratio_mismatch', fieldPath);
  };
  const compareValue = (actual, expected, fieldPath, code) => {
    if (stableReportSerialize(actual) !== stableReportSerialize(expected)) {
      addError(code, fieldPath);
    }
  };
  const compareUnorderedValues = (actual, expected, fieldPath, code) => {
    const actualValues = actual.map((value) => stableReportSerialize(value)).sort();
    const expectedValues = expected.map((value) => stableReportSerialize(value)).sort();
    compareValue(actualValues, expectedValues, fieldPath, code);
  };
  const validateConfusion = (value, fieldPath, options = {}) => {
    const record = requireRecord(value, fieldPath);
    if (!record) return null;
    const required = [
      'truePositives',
      'falsePositives',
      'falseNegatives',
      'precision',
      'recall',
      'f1',
      'denominators'
    ];
    if (options.includeTrueNegatives) required.push('trueNegatives');
    if (options.includeExcluded) required.push('excluded');
    if (options.includeCaseCount) required.push('caseCount');
    requireFields(record, required, fieldPath);

    const tpValid = requireCount(record.truePositives, `${fieldPath}.truePositives`);
    const fpValid = requireCount(record.falsePositives, `${fieldPath}.falsePositives`);
    const fnValid = requireCount(record.falseNegatives, `${fieldPath}.falseNegatives`);
    for (const field of ['trueNegatives', 'excluded', 'caseCount']) {
      if (Object.hasOwn(record, field)) requireCount(record[field], `${fieldPath}.${field}`);
    }
    if (record.aggregation !== undefined && record.aggregation !== 'micro') {
      addError('invalid_aggregation', `${fieldPath}.aggregation`);
    }

    const denominators = requireRecord(record.denominators, `${fieldPath}.denominators`);
    if (denominators) {
      requireFields(denominators, ['precision', 'recall', 'f1'], `${fieldPath}.denominators`);
      for (const field of ['precision', 'recall', 'f1']) {
        if (Object.hasOwn(denominators, field)) {
          requireCount(denominators[field], `${fieldPath}.denominators.${field}`);
        }
      }
    }
    if (!tpValid || !fpValid || !fnValid) return record;

    const expectedDenominators = {
      precision: record.truePositives + record.falsePositives,
      recall: record.truePositives + record.falseNegatives,
      f1: (2 * record.truePositives) + record.falsePositives + record.falseNegatives
    };
    const expectedRatios = {
      precision: ratio(record.truePositives, expectedDenominators.precision),
      recall: ratio(record.truePositives, expectedDenominators.recall),
      f1: ratio(2 * record.truePositives, expectedDenominators.f1)
    };
    if (denominators) {
      for (const [field, expected] of Object.entries(expectedDenominators)) {
        if (denominators[field] !== undefined && denominators[field] !== expected) {
          addError('denominator_mismatch', `${fieldPath}.denominators.${field}`);
        }
      }
    }
    for (const field of ['precision', 'recall', 'f1']) {
      if (Object.hasOwn(record, field)) {
        if (options.forceNullRatios) {
          if (record[field] !== null) {
            addError('excluded_case_ratio_must_be_null', `${fieldPath}.${field}`);
          }
        } else {
          requireRatio(
            record[field],
            expectedRatios[field],
            `${fieldPath}.${field}`,
            expectedDenominators[field]
          );
        }
      }
    }
    return record;
  };
  const validateReasonCounts = (value, fieldPath) => {
    const record = requireRecord(value, fieldPath);
    if (!record) return;
    for (const [reason, count] of Object.entries(record)) {
      if (!isNonEmptyString(reason)) addError('invalid_reason', fieldPath);
      requireCount(count, `${fieldPath}.${reason}`);
      if (count === 0) addError('zero_reason_count', `${fieldPath}.${reason}`);
    }
  };
  const validateTraceEvidence = (value, fieldPath) => {
    const evidence = requireRecord(value, fieldPath);
    if (!evidence) return null;
    const initialErrorCount = errors.length;
    requireFields(evidence, ['source', 'sink', 'steps'], fieldPath);
    for (const endpointName of ['source', 'sink']) {
      if (!Object.hasOwn(evidence, endpointName)) continue;
      const endpointValue = evidence[endpointName];
      if (endpointValue === null) continue;
      const endpointPath = `${fieldPath}.${endpointName}`;
      const endpoint = requireRecord(endpointValue, endpointPath);
      if (!endpoint) continue;
      requireFields(endpoint, ['expression', 'file'], endpointPath);
      for (const field of ['expression', 'file']) {
        if (endpoint[field] !== null) {
          requireString(endpoint[field], `${endpointPath}.${field}`, true);
        }
      }
    }
    const steps = requireArray(evidence.steps, `${fieldPath}.steps`);
    if (steps) {
      steps.forEach((step, index) => {
        const stepPath = `${fieldPath}.steps[${index}]`;
        const stepRecord = requireRecord(step, stepPath);
        if (!stepRecord) return;
        requireFields(stepRecord, ['fromModule', 'toModule'], stepPath);
        for (const field of ['fromModule', 'toModule']) {
          if (stepRecord[field] !== null) {
            requireString(stepRecord[field], `${stepPath}.${field}`, true);
          }
        }
      });
    }
    return errors.length === initialErrorCount ? evidence : null;
  };
  const validateTraceSummary = (value, fieldPath) => {
    const trace = requireRecord(value, fieldPath);
    if (!trace) return false;
    const initialErrorCount = errors.length;
    requireFields(trace, [
      'sourcePresent', 'sinkPresent', 'sourceExpression', 'sourceFile',
      'sinkExpression', 'sinkFile', 'crossFile', 'stepCount', 'evidence'
    ], fieldPath);
    for (const field of ['sourceExpression', 'sourceFile', 'sinkExpression', 'sinkFile']) {
      if (trace[field] !== null && trace[field] !== undefined) {
        requireString(trace[field], `${fieldPath}.${field}`, true);
      }
    }
    for (const field of ['sourcePresent', 'sinkPresent', 'crossFile']) {
      if (typeof trace[field] !== 'boolean') {
        addError('invalid_type', `${fieldPath}.${field}`);
      }
    }
    requireCount(trace.stepCount, `${fieldPath}.stepCount`);
    const evidence = validateTraceEvidence(trace.evidence, `${fieldPath}.evidence`);
    if (evidence) {
      const expectedSummary = traceSummaryFromEvidence(evidence);
      for (const [field, expected] of Object.entries(expectedSummary)) {
        if (trace[field] !== expected) {
          addError('trace_evidence_summary_mismatch', `${fieldPath}.${field}`);
        }
      }
    }
    return errors.length === initialErrorCount;
  };
  const validateFindingSummary = (value, fieldPath, caseId) => {
    const finding = requireRecord(value, fieldPath);
    if (!finding) return false;
    const initialErrorCount = errors.length;
    const required = [
      'caseId', 'index', 'ruleId', 'ruleIds', 'checkId', 'file', 'line',
      'column', 'sourceSpan', 'sinkIdentity', 'sinkIdentityStatus',
      'sinkExpression', 'sinkProvenance', 'producerOrigins', 'locations',
      'cwe', 'isTaintConfirmed', 'evidenceVariants', 'evidence', 'trace',
      'alternateTraces'
    ];
    requireFields(finding, required, fieldPath);
    if (finding.caseId !== caseId) addError('finding_case_id_mismatch', `${fieldPath}.caseId`);
    requireCount(finding.index, `${fieldPath}.index`);
    for (const field of ['ruleId', 'checkId', 'file', 'sinkIdentity', 'sinkIdentityStatus',
      'sinkExpression', 'evidence']) {
      if (finding[field] !== null && finding[field] !== undefined) {
        requireString(finding[field], `${fieldPath}.${field}`);
      }
    }
    for (const field of ['line', 'column']) {
      if (finding[field] !== null && finding[field] !== undefined) {
        requireCount(finding[field], `${fieldPath}.${field}`);
      }
    }
    for (const field of ['sourceSpan', 'sinkProvenance']) {
      if (finding[field] !== null && finding[field] !== undefined &&
          !isRecord(finding[field])) {
        addError('invalid_type', `${fieldPath}.${field}`);
      }
    }
    if (isRecord(finding.sourceSpan)) {
      requireFields(finding.sourceSpan, ['start', 'end'], `${fieldPath}.sourceSpan`);
      const startValid = requireCount(
        finding.sourceSpan.start,
        `${fieldPath}.sourceSpan.start`
      );
      const endValid = requireCount(
        finding.sourceSpan.end,
        `${fieldPath}.sourceSpan.end`
      );
      if (startValid && endValid && finding.sourceSpan.end <= finding.sourceSpan.start) {
        addError('invalid_finding_identity', `${fieldPath}.sourceSpan`);
      }
    }
    if (!['resolved', 'unresolved'].includes(finding.sinkIdentityStatus)) {
      addError('invalid_finding_identity_status', `${fieldPath}.sinkIdentityStatus`);
    } else if (finding.sinkIdentityStatus === 'resolved') {
      try {
        if (!isNonEmptyString(finding.sinkIdentity) ||
            createSinkIdentity(finding) !== finding.sinkIdentity) {
          addError('finding_identity_mismatch', `${fieldPath}.sinkIdentity`);
        }
      } catch {
        addError('finding_identity_mismatch', `${fieldPath}.sinkIdentity`);
      }
    } else if (finding.sinkIdentity !== null && finding.sinkIdentity !== undefined) {
      addError('finding_identity_mismatch', `${fieldPath}.sinkIdentity`);
    }
    for (const field of ['ruleIds', 'cwe']) {
      requireStringArray(finding[field], `${fieldPath}.${field}`);
    }
    if (finding.producerOrigins !== null && finding.producerOrigins !== undefined) {
      requireStringArray(finding.producerOrigins, `${fieldPath}.producerOrigins`);
    }
    if (finding.evidenceVariants !== null && finding.evidenceVariants !== undefined) {
      requireStringArray(finding.evidenceVariants, `${fieldPath}.evidenceVariants`);
    }
    if (typeof finding.isTaintConfirmed !== 'boolean') {
      addError('invalid_type', `${fieldPath}.isTaintConfirmed`);
    }
    const locations = requireArray(finding.locations, `${fieldPath}.locations`);
    if (locations) {
      locations.forEach((location, index) => {
        const locationPath = `${fieldPath}.locations[${index}]`;
        const item = requireRecord(location, locationPath);
        if (!item) return;
        if (item.file !== undefined && item.file !== null) {
          requireString(item.file, `${locationPath}.file`);
        }
        for (const field of ['line', 'column', 'start', 'end']) {
          if (item[field] !== undefined && item[field] !== null) {
            requireCount(item[field], `${locationPath}.${field}`);
          }
        }
      });
    }
    const trace = finding.trace;
    if (trace !== null && trace !== undefined) {
      validateTraceSummary(trace, `${fieldPath}.trace`);
    }
    const alternateTraces = requireArray(finding.alternateTraces, `${fieldPath}.alternateTraces`);
    if (alternateTraces) {
      alternateTraces.forEach((item, index) => {
        const tracePath = `${fieldPath}.alternateTraces[${index}]`;
        validateTraceSummary(item, tracePath);
      });
    }
    return errors.length === initialErrorCount;
  };
  const derivedExpectationStatuses = new Map();
  const derivedEvidenceByCaseIndex = new Map();
  const validateCase = (value, index) => {
    const fieldPath = `cases[${index}]`;
    const item = requireRecord(value, fieldPath);
    if (!item) return;
    const required = [
      'id', 'category', 'expectedOutcome', 'checkId', 'rationale',
      'analysisStatus', 'analysisReason', 'expectationStatus',
      'excludedFromAccuracy', 'exclusionReasons', 'language', 'repositoryId',
      'files', 'findingCount', 'expectedFindingCount',
      'verifiedExpectedFindingCount', 'identityUnverifiedExpectationCount',
      'identityUnverifiedFindingCount', 'findingOutcomes', 'expectedFindings',
      'identityUnverifiedExpectations', 'findings', 'matchedExpectedFindings',
      'missingExpectedFindings', 'unexpectedFindings', 'incompleteEvidence',
      'evidenceFindings'
    ];
    requireFields(item, required, fieldPath);
    requireString(item.id, `${fieldPath}.id`);
    requireString(item.category, `${fieldPath}.category`);
    requireString(item.checkId, `${fieldPath}.checkId`);
    requireString(item.rationale, `${fieldPath}.rationale`);
    if (!EXPECTED_OUTCOMES.has(item.expectedOutcome)) {
      addError('invalid_expected_outcome', `${fieldPath}.expectedOutcome`);
    }
    if (!ANALYZER_OUTCOMES.has(item.analysisStatus)) {
      addError('invalid_analysis_status', `${fieldPath}.analysisStatus`);
    }
    if (item.analysisReason !== null && item.analysisReason !== undefined) {
      requireString(item.analysisReason, `${fieldPath}.analysisReason`);
    }
    if (!EXPECTATION_STATUSES.has(item.expectationStatus)) {
      addError('invalid_expectation_status', `${fieldPath}.expectationStatus`);
    }
    if (typeof item.excludedFromAccuracy !== 'boolean') {
      addError('invalid_type', `${fieldPath}.excludedFromAccuracy`);
    }
    const exclusionReasons = requireStringArray(item.exclusionReasons, `${fieldPath}.exclusionReasons`);
    for (const field of ['language', 'repositoryId']) {
      const metadata = item[field];
      if (metadata !== null && metadata !== undefined &&
          typeof metadata !== 'string' &&
          !(Array.isArray(metadata) && metadata.every((entry) => typeof entry === 'string'))) {
        addError('invalid_type', `${fieldPath}.${field}`);
      }
    }
    const files = requireStringArray(item.files, `${fieldPath}.files`);
    if (files && new Set(files).size !== files.length) {
      addError('duplicate_file', `${fieldPath}.files`);
    }
    for (const field of [
      'findingCount',
      'expectedFindingCount',
      'verifiedExpectedFindingCount',
      'identityUnverifiedExpectationCount',
      'identityUnverifiedFindingCount'
    ]) {
      requireCount(item[field], `${fieldPath}.${field}`);
    }
    const arrayFields = [
      'expectedFindings',
      'identityUnverifiedExpectations',
      'findings',
      'matchedExpectedFindings',
      'missingExpectedFindings',
      'unexpectedFindings',
      'incompleteEvidence',
      'evidenceFindings'
    ];
    const arrays = {};
    for (const field of arrayFields) {
      arrays[field] = requireArray(item[field], `${fieldPath}.${field}`);
      if (arrays[field]) {
        arrays[field].forEach((entry, entryIndex) => {
          if (!isRecord(entry)) {
            addError('invalid_type', `${fieldPath}.${field}[${entryIndex}]`);
          }
        });
      }
    }
    let expectedFindingSchemasValid = true;
    for (const field of [
      'expectedFindings',
      'identityUnverifiedExpectations',
      'matchedExpectedFindings',
      'missingExpectedFindings',
      'incompleteEvidence'
    ]) {
      if (!arrays[field]) {
        expectedFindingSchemasValid = false;
        continue;
      }
      arrays[field].forEach((expected, expectedIndex) => {
        if (!validateExpectedFinding(
          expected,
          `${fieldPath}.${field}[${expectedIndex}]`,
          item
        )) {
          expectedFindingSchemasValid = false;
        }
      });
    }
    let findingSummariesValid = false;
    if (arrays.findings) {
      findingSummariesValid = arrays.findings.map((finding, findingIndex) =>
        validateFindingSummary(finding, `${fieldPath}.findings[${findingIndex}]`, item.id)
      ).every(Boolean);
      if (arrays.findings.some((finding) => isRecord(finding) && finding.index !== undefined) &&
          arrays.findings.some((finding, findingIndex) => finding.index !== findingIndex)) {
        addError('finding_index_mismatch', `${fieldPath}.findings`);
      }
    }
    if (arrays.unexpectedFindings) {
      arrays.unexpectedFindings.forEach((finding, findingIndex) =>
        validateFindingSummary(
          finding,
          `${fieldPath}.unexpectedFindings[${findingIndex}]`,
          item.id
        )
      );
    }
    if (arrays.evidenceFindings) {
      arrays.evidenceFindings.forEach((evidence, evidenceIndex) => {
        const evidencePath = `${fieldPath}.evidenceFindings[${evidenceIndex}]`;
        if (!isRecord(evidence)) return;
        requireFields(evidence, ['expectedFinding', 'findingIndex', 'status'], evidencePath);
        const findingIndexValid = requireCount(
          evidence.findingIndex,
          `${evidencePath}.findingIndex`
        );
        if (!['complete', 'incomplete'].includes(evidence.status)) {
          addError('invalid_evidence_status', `${evidencePath}.status`);
        }
        if (!validateExpectedFinding(
          evidence.expectedFinding,
          `${evidencePath}.expectedFinding`,
          item
        )) {
          expectedFindingSchemasValid = false;
        }
        if (findingIndexValid && arrays.findings &&
            evidence.findingIndex >= arrays.findings.length) {
          addError('evidence_finding_index_out_of_range',
            `${evidencePath}.findingIndex`);
        }
      });
    }
    const findingOutcomes = requireRecord(item.findingOutcomes, `${fieldPath}.findingOutcomes`);
    if (findingOutcomes) {
      requireFields(findingOutcomes, ['truePositives', 'falsePositives', 'falseNegatives'],
        `${fieldPath}.findingOutcomes`);
      for (const field of ['truePositives', 'falsePositives', 'falseNegatives']) {
        requireCount(findingOutcomes[field], `${fieldPath}.findingOutcomes.${field}`);
      }
      const expectedLengths = {
        truePositives: arrays.matchedExpectedFindings?.length,
        falsePositives: arrays.unexpectedFindings?.length,
        falseNegatives: arrays.missingExpectedFindings?.length
      };
      for (const [outcome, length] of Object.entries(expectedLengths)) {
        if (length !== undefined && findingOutcomes[outcome] !== length) {
          addError('case_outcome_count_mismatch', `${fieldPath}.findingOutcomes.${outcome}`);
        }
      }
    }
    if (arrays.findings && item.findingCount !== arrays.findings.length) {
      addError('finding_count_mismatch', `${fieldPath}.findingCount`);
    }
    if (arrays.expectedFindings && item.expectedFindingCount !== arrays.expectedFindings.length) {
      addError('expected_finding_count_mismatch', `${fieldPath}.expectedFindingCount`);
    }
    if (arrays.expectedFindings) {
      const verifiedCount = arrays.expectedFindings.filter((expected) =>
        isRecord(expected) && expected.identityStatus === 'verified'
      ).length;
      if (item.verifiedExpectedFindingCount !== verifiedCount) {
        addError('verified_expectation_count_mismatch',
          `${fieldPath}.verifiedExpectedFindingCount`);
      }
      if (item.identityUnverifiedExpectationCount !==
          arrays.expectedFindings.length - verifiedCount) {
        addError('unverified_expectation_count_mismatch',
          `${fieldPath}.identityUnverifiedExpectationCount`);
      }
    }
    if (arrays.identityUnverifiedExpectations &&
        item.identityUnverifiedExpectationCount !== arrays.identityUnverifiedExpectations.length) {
      addError('unverified_expectation_list_mismatch',
        `${fieldPath}.identityUnverifiedExpectations`);
    }
    if (arrays.findings) {
      const unresolvedCount = arrays.findings.filter((finding) =>
        isRecord(finding) &&
        !(finding.sinkIdentityStatus === 'resolved' && isNonEmptyString(finding.sinkIdentity))
      ).length;
      if (item.identityUnverifiedFindingCount !== unresolvedCount) {
        addError('unverified_finding_count_mismatch',
          `${fieldPath}.identityUnverifiedFindingCount`);
      }
    }
    if (arrays.matchedExpectedFindings && arrays.missingExpectedFindings &&
        item.verifiedExpectedFindingCount !==
          arrays.matchedExpectedFindings.length + arrays.missingExpectedFindings.length) {
      addError('verified_expectation_partition_mismatch', `${fieldPath}.expectedFindings`);
    }
    if (arrays.expectedFindings && arrays.matchedExpectedFindings &&
        arrays.missingExpectedFindings && arrays.identityUnverifiedExpectations) {
      const isVerifiedExpected = (expected) => isRecord(expected) &&
        expected.identityStatus === 'verified';
      const verifiedExpected = arrays.expectedFindings.filter(isVerifiedExpected);
      const unverifiedExpected = arrays.expectedFindings.filter((expected) =>
        !isVerifiedExpected(expected)
      );
      const verifiedIdentities = new Set();
      for (const expected of verifiedExpected) {
        try {
          if (!expected.sourceSpan && !expected.sinkIdentity) {
            addError('invalid_expected_identity', `${fieldPath}.expectedFindings`);
            continue;
          }
          const identity = expectedFindingIdentityKey(item, expected);
          if (verifiedIdentities.has(identity)) {
            addError('duplicate_expected_identity', `${fieldPath}.expectedFindings`);
          }
          verifiedIdentities.add(identity);
        } catch {
          addError('invalid_expected_identity', `${fieldPath}.expectedFindings`);
        }
      }
      const verifiedPartitionKeys = [
        ...arrays.matchedExpectedFindings,
        ...arrays.missingExpectedFindings
      ].filter(isRecord).map((expected) => stableReportSerialize(expected)).sort();
      const verifiedExpectedKeys = verifiedExpected
        .map((expected) => stableReportSerialize(expected))
        .sort();
      compareValue(
        verifiedPartitionKeys,
        verifiedExpectedKeys,
        `${fieldPath}.expectedFindings`,
        'verified_expectation_partition_mismatch'
      );
      compareValue(
        arrays.identityUnverifiedExpectations.filter(isRecord)
          .map((expected) => stableReportSerialize(expected)).sort(),
        unverifiedExpected.filter(isRecord)
          .map((expected) => stableReportSerialize(expected)).sort(),
        `${fieldPath}.identityUnverifiedExpectations`,
        'unverified_expectation_list_mismatch'
      );

      if (expectedFindingSchemasValid && findingSummariesValid &&
          arrays.unexpectedFindings && arrays.evidenceFindings &&
          arrays.incompleteEvidence) {
        const orderedVerifiedExpected = [...verifiedExpected].sort((left, right) => {
          const leftKey = expectedFindingSortKey(left);
          const rightKey = expectedFindingSortKey(right);
          return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
        });
        const orderedUnverifiedExpected = [...unverifiedExpected].sort((left, right) => {
          const leftKey = expectedFindingSortKey(left);
          const rightKey = expectedFindingSortKey(right);
          return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
        });
        const matching = matchExpectedFindings(orderedVerifiedExpected, arrays.findings);
        const expectedMatched = orderedVerifiedExpected.filter((_expected, expectedIndex) =>
          matching.expectedToFindingIndex.has(expectedIndex)
        );
        const expectedMissing = orderedVerifiedExpected.filter((_expected, expectedIndex) =>
          !matching.expectedToFindingIndex.has(expectedIndex)
        );
        const expectedUnexpected = arrays.findings.filter((_finding, findingIndex) =>
          matching.verifiedCandidateIndexes.has(findingIndex) &&
          !matching.matchedFindingIndexes.has(findingIndex)
        );
        compareUnorderedValues(
          arrays.matchedExpectedFindings,
          expectedMatched,
          `${fieldPath}.matchedExpectedFindings`,
          'matched_expectation_mismatch'
        );
        compareUnorderedValues(
          arrays.missingExpectedFindings,
          expectedMissing,
          `${fieldPath}.missingExpectedFindings`,
          'missing_expectation_mismatch'
        );
        compareUnorderedValues(
          arrays.identityUnverifiedExpectations,
          orderedUnverifiedExpected,
          `${fieldPath}.identityUnverifiedExpectations`,
          'unverified_expectation_list_mismatch'
        );
        compareUnorderedValues(
          arrays.unexpectedFindings,
          expectedUnexpected,
          `${fieldPath}.unexpectedFindings`,
          'unexpected_finding_partition_mismatch'
        );
        const expectedOutcomes = {
          truePositives: expectedMatched.length,
          falsePositives: expectedUnexpected.length,
          falseNegatives: expectedMissing.length
        };
        for (const [outcome, count] of Object.entries(expectedOutcomes)) {
          if (findingOutcomes?.[outcome] !== count) {
            addError('case_outcome_count_mismatch',
              `${fieldPath}.findingOutcomes.${outcome}`);
          }
        }

        const expectedEvidencePairs = orderedVerifiedExpected.flatMap((expected, expectedIndex) => {
          const findingIndex = matching.expectedToFindingIndex.get(expectedIndex);
          if (findingIndex === undefined) return [];
          const complete = evidenceMatchesFindingSummary(
            arrays.findings[findingIndex],
            expected
          );
          return [{
            expectedFinding: expected,
            findingIndex,
            status: complete ? 'complete' : 'incomplete'
          }];
        });
        compareUnorderedValues(
          arrays.evidenceFindings,
          expectedEvidencePairs,
          `${fieldPath}.evidenceFindings`,
          'evidence_match_mismatch'
        );
        const expectedIncompleteEvidence = expectedEvidencePairs
          .filter((evidence) => evidence.status === 'incomplete')
          .map((evidence) => evidence.expectedFinding);
        compareUnorderedValues(
          arrays.incompleteEvidence,
          expectedIncompleteEvidence,
          `${fieldPath}.incompleteEvidence`,
          'incomplete_evidence_list_mismatch'
        );
        const evidenceCompleteDetections = expectedEvidencePairs
          .filter((evidence) => evidence.status === 'complete').length;
        const evidenceIncompleteDetections = expectedEvidencePairs.length -
          evidenceCompleteDetections;
        const isExcludedFromAccuracy =
          item.expectedOutcome === 'partial' ||
          item.expectedOutcome === 'unsupported' ||
          (item.expectedOutcome !== 'partial' &&
            item.expectedOutcome !== 'unsupported' &&
            item.analysisStatus !== 'completed') ||
          matching.identityUnverifiedFindingCount > 0 ||
          orderedUnverifiedExpected.length > 0;
        derivedEvidenceByCaseIndex.set(index, {
          verifiedExpectedSinks: orderedVerifiedExpected.length,
          identityUnverifiedExpectations: orderedUnverifiedExpected.length,
          matchedDetections: expectedMatched.length,
          missingDetections: expectedMissing.length,
          evidenceCompleteDetections,
          evidenceIncompleteDetections,
          identityUnverifiedFindings: matching.identityUnverifiedFindingCount,
          evidenceExpected: expectedEvidencePairs.length,
          evidenceComplete: evidenceCompleteDetections,
          excludedFromAccuracy: isExcludedFromAccuracy
        });
        if (item.identityUnverifiedFindingCount !== matching.identityUnverifiedFindingCount) {
          addError('unverified_finding_count_mismatch',
            `${fieldPath}.identityUnverifiedFindingCount`);
        }

        let derivedStatus;
        if (item.error) {
          derivedStatus = 'execution_failed';
        } else if (item.expectedOutcome === 'unsupported') {
          derivedStatus = 'excluded_unsupported';
        } else if (item.expectedOutcome === 'partial') {
          derivedStatus = item.analysisStatus !== 'partial'
            ? 'outcome_not_reproduced'
            : expectedMissing.length || expectedUnexpected.length
              ? 'partial_incomplete'
              : orderedUnverifiedExpected.length ||
                  matching.identityUnverifiedFindingCount > 0
                ? 'partial_identity_unverified'
                : 'partial_as_expected';
        } else if (item.analysisStatus !== 'completed') {
          derivedStatus = 'analysis_incomplete';
        } else if (expectedMissing.length || expectedUnexpected.length) {
          derivedStatus = 'mismatch';
        } else if (matching.identityUnverifiedFindingCount > 0) {
          derivedStatus = 'identity_unverified';
        } else if (orderedUnverifiedExpected.length > 0) {
          derivedStatus = orderedVerifiedExpected.length > 0
            ? 'as_expected_with_identity_unverified'
            : 'identity_unverified';
        } else {
          derivedStatus = 'as_expected';
        }
        if (isNonEmptyString(item.id)) {
          derivedExpectationStatuses.set(item.id, derivedStatus);
        }
        if (item.expectationStatus !== derivedStatus) {
          addError('expectation_status_mismatch', `${fieldPath}.expectationStatus`);
        }
      }
    }
    if (arrays.incompleteEvidence && arrays.evidenceFindings) {
      const incompleteEvidenceCount = arrays.evidenceFindings.filter((evidence) =>
        isRecord(evidence) && evidence.status === 'incomplete'
      ).length;
      if (arrays.evidenceFindings.length !== arrays.matchedExpectedFindings?.length) {
        addError('evidence_finding_count_mismatch', `${fieldPath}.evidenceFindings`);
      }
      if (arrays.incompleteEvidence.length !== incompleteEvidenceCount) {
        addError('incomplete_evidence_count_mismatch', `${fieldPath}.incompleteEvidence`);
      }
    }
    if (arrays.unexpectedFindings && arrays.findings) {
      const findingKeys = new Set(arrays.findings.filter(isRecord)
        .map((finding) => stableReportSerialize(finding)));
      if (arrays.unexpectedFindings.some((finding) =>
        isRecord(finding) && !findingKeys.has(stableReportSerialize(finding))
      )) {
        addError('unexpected_finding_not_in_findings', `${fieldPath}.unexpectedFindings`);
      }
      const unexpectedIndexes = arrays.unexpectedFindings
        .filter(isRecord)
        .map((finding) => finding.index);
      if (new Set(unexpectedIndexes).size !== unexpectedIndexes.length) {
        addError('duplicate_unexpected_finding', `${fieldPath}.unexpectedFindings`);
      }
    }
    if (arrays.findings) {
      const resolvedSinkIdentities = new Set();
      for (const finding of arrays.findings) {
        if (!isRecord(finding) ||
            finding.sinkIdentityStatus !== 'resolved' ||
            !isNonEmptyString(finding.sinkIdentity)) continue;
        if (resolvedSinkIdentities.has(finding.sinkIdentity)) {
          addError('duplicate_resolved_finding_identity', `${fieldPath}.findings`);
        }
        resolvedSinkIdentities.add(finding.sinkIdentity);
      }
    }
    if (Object.hasOwn(item, 'error')) {
      requireString(item.error, `${fieldPath}.error`, true);
      if (item.analysisStatus !== 'failed' || item.expectationStatus !== 'execution_failed') {
        addError('execution_error_status_mismatch', `${fieldPath}.error`);
      }
    }
    if (exclusionReasons && item.excludedFromAccuracy === true &&
        exclusionReasons.length === 0) {
      addError('excluded_case_missing_reason', `${fieldPath}.exclusionReasons`);
    }

    const expectedExclusionReasons = [];
    if (item.expectedOutcome === 'partial') expectedExclusionReasons.push('partial_outcome');
    if (item.expectedOutcome === 'unsupported') expectedExclusionReasons.push('unsupported_outcome');
    if (item.expectedOutcome !== 'partial' && item.expectedOutcome !== 'unsupported' &&
        item.analysisStatus !== 'completed') {
      expectedExclusionReasons.push('analysis_incomplete');
    }
    if (item.identityUnverifiedFindingCount > 0) {
      expectedExclusionReasons.push('identity_unverified_findings');
    }
    if (item.identityUnverifiedExpectationCount > 0) {
      expectedExclusionReasons.push('identity_unverified_expectations');
    }
    if (exclusionReasons &&
        stableReportSerialize(exclusionReasons) !== stableReportSerialize(expectedExclusionReasons)) {
      addError('exclusion_reason_mismatch', `${fieldPath}.exclusionReasons`);
    }
    if (typeof item.excludedFromAccuracy === 'boolean' &&
        item.excludedFromAccuracy !== (expectedExclusionReasons.length > 0)) {
      addError('exclusion_flag_mismatch', `${fieldPath}.excludedFromAccuracy`);
    }
  };
  const validateBreakdown = (value, dimension, fieldPath) => {
    const breakdown = requireRecord(value, fieldPath);
    if (!breakdown) return;
    requireFields(breakdown, [
      'aggregation', 'attributionComplete', 'groups', 'unattributed', 'excludedCaseCount'
    ], fieldPath);
    if (breakdown.aggregation !== 'micro') {
      addError('invalid_aggregation', `${fieldPath}.aggregation`);
    }
    if (typeof breakdown.attributionComplete !== 'boolean') {
      addError('invalid_type', `${fieldPath}.attributionComplete`);
    }
    requireCount(breakdown.excludedCaseCount, `${fieldPath}.excludedCaseCount`);
    const groups = requireArray(breakdown.groups, `${fieldPath}.groups`);
    const groupIds = new Set();
    if (groups) {
      groups.forEach((group, index) => {
        const groupPath = `${fieldPath}.groups[${index}]`;
        const item = requireRecord(group, groupPath);
        if (!item) return;
        validateConfusion(item, groupPath, { includeCaseCount: true });
        if (!isNonEmptyString(item.id)) {
          addError('invalid_group_id', `${groupPath}.id`);
        } else if (groupIds.has(item.id)) {
          addError('duplicate_group_id', `${groupPath}.id`);
        } else {
          groupIds.add(item.id);
        }
      });
    }
    const unattributedPath = `${fieldPath}.unattributed`;
    const unattributed = requireRecord(breakdown.unattributed, unattributedPath);
    if (unattributed) {
      validateConfusion(unattributed, unattributedPath, { includeCaseCount: true });
      requireFields(unattributed, [
        'id', 'outcomeCount', 'reasonCounts', 'metadataUnavailableCaseCount',
        'metadataReasonCounts'
      ], unattributedPath);
      if (unattributed.id !== 'unattributed') {
        addError('invalid_unattributed_id', `${unattributedPath}.id`);
      }
      requireCount(unattributed.outcomeCount, `${unattributedPath}.outcomeCount`);
      requireCount(unattributed.metadataUnavailableCaseCount,
        `${unattributedPath}.metadataUnavailableCaseCount`);
      validateReasonCounts(unattributed.reasonCounts, `${unattributedPath}.reasonCounts`);
      validateReasonCounts(unattributed.metadataReasonCounts,
        `${unattributedPath}.metadataReasonCounts`);
      if (isCount(unattributed.truePositives) &&
          isCount(unattributed.falsePositives) &&
          isCount(unattributed.falseNegatives) &&
          unattributed.outcomeCount !==
            unattributed.truePositives + unattributed.falsePositives +
            unattributed.falseNegatives) {
        addError('unattributed_outcome_count_mismatch', `${unattributedPath}.outcomeCount`);
      }
    }
    if (groups && unattributed &&
        isCount(unattributed.truePositives) &&
        isCount(unattributed.falsePositives) &&
        isCount(unattributed.falseNegatives)) {
      const totals = groups.filter(isRecord).reduce((sum, group) => ({
        truePositives: sum.truePositives + (isCount(group.truePositives) ? group.truePositives : 0),
        falsePositives: sum.falsePositives + (isCount(group.falsePositives) ? group.falsePositives : 0),
        falseNegatives: sum.falseNegatives + (isCount(group.falseNegatives) ? group.falseNegatives : 0)
      }), {
        truePositives: unattributed.truePositives,
        falsePositives: unattributed.falsePositives,
        falseNegatives: unattributed.falseNegatives
      });
      const global = report?.metrics?.findingLevel;
      if (isRecord(global) && ['truePositives', 'falsePositives', 'falseNegatives']
        .every((field) => isCount(global[field])) &&
          ['truePositives', 'falsePositives', 'falseNegatives']
            .some((field) => totals[field] !== global[field])) {
        addError('breakdown_reconciliation_mismatch', fieldPath);
      }
    }

    if (Array.isArray(groups)) {
      const orderedIds = groups.filter(isRecord).map((group) => group.id);
      const sortedIds = [...orderedIds].sort((left, right) =>
        String(left).localeCompare(String(right))
      );
      if (stableReportSerialize(orderedIds) !== stableReportSerialize(sortedIds)) {
        addError('groups_not_sorted', `${fieldPath}.groups`);
      }
    }

    if (Array.isArray(report?.cases) && report.cases.every(isRecord)) {
      try {
        const expected = expectedBreakdown(report.cases, dimension);
        if (isRecord(unattributed)) {
          for (const field of [
            'id', 'caseCount', 'truePositives', 'falsePositives', 'falseNegatives',
            'precision', 'recall', 'f1', 'denominators', 'outcomeCount',
            'reasonCounts', 'metadataUnavailableCaseCount', 'metadataReasonCounts'
          ]) {
            compareValue(
              unattributed[field],
              expected.unattributed[field],
              `${unattributedPath}.${field}`,
              'breakdown_unattributed_mismatch'
            );
          }
        }
        compareValue(groups, expected.groups, `${fieldPath}.groups`, 'breakdown_groups_mismatch');
        compareValue(
          breakdown.attributionComplete,
          expected.attributionComplete,
          `${fieldPath}.attributionComplete`,
          'attribution_completeness_mismatch'
        );
        compareValue(
          breakdown.excludedCaseCount,
          expected.excludedCaseCount,
          `${fieldPath}.excludedCaseCount`,
          'breakdown_excluded_count_mismatch'
        );
      } catch {
        addError('breakdown_source_invalid', fieldPath);
      }
    }
  };

  const root = requireRecord(report, '$');
  if (!root) {
    errors.sort((left, right) =>
      (left.path < right.path ? -1 : left.path > right.path ? 1 : 0) ||
      (left.code < right.code ? -1 : left.code > right.code ? 1 : 0)
    );
    return { valid: false, errors };
  }
  try {
    JSON.stringify(report);
  } catch {
    addError('report_not_json_serializable', '$');
  }
  requireFields(root, [
    'schemaVersion', 'benchmark', 'caseCount', 'categoryOutcomeCounts',
    'metrics', 'mismatchCount', 'mismatchIds', 'cases'
  ], '');
  if (typeof root.schemaVersion !== 'string') {
    addError('invalid_type', 'schemaVersion');
  } else if (root.schemaVersion !== BENCHMARK_REPORT_SCHEMA_VERSION) {
    addError('unsupported_schema_version', 'schemaVersion');
  }
  const benchmark = requireRecord(root.benchmark, 'benchmark');
  if (benchmark) {
    requireFields(benchmark, ['name', 'version', 'analyzer', 'networkAccess'], 'benchmark');
    for (const field of ['name', 'version', 'analyzer', 'networkAccess']) {
      requireString(benchmark[field], `benchmark.${field}`);
    }
    if (benchmark.networkAccess !== 'disabled') {
      addError('invalid_network_access', 'benchmark.networkAccess');
    }
  }
  requireCount(root.caseCount, 'caseCount');
  requireCount(root.mismatchCount, 'mismatchCount');
  const categoryOutcomeCounts = requireRecord(
    root.categoryOutcomeCounts,
    'categoryOutcomeCounts'
  );
  if (categoryOutcomeCounts) {
    for (const [category, outcomes] of Object.entries(categoryOutcomeCounts)) {
      const categoryPath = `categoryOutcomeCounts.${category}`;
      if (!isNonEmptyString(category)) addError('invalid_category_id', categoryPath);
      const outcomeCounts = requireRecord(outcomes, categoryPath);
      if (!outcomeCounts) continue;
      for (const [outcome, count] of Object.entries(outcomeCounts)) {
        if (!EXPECTED_OUTCOMES.has(outcome)) {
          addError('invalid_expected_outcome', `${categoryPath}.${outcome}`);
        }
        requireCount(count, `${categoryPath}.${outcome}`);
        if (count === 0) addError('zero_outcome_count', `${categoryPath}.${outcome}`);
      }
    }
  }

  const cases = requireArray(root.cases, 'cases');
  if (cases) {
    cases.forEach(validateCase);
    const caseIds = new Set();
    cases.forEach((item, index) => {
      if (!isRecord(item) || !isNonEmptyString(item.id)) return;
      if (caseIds.has(item.id)) addError('duplicate_case_id', `cases[${index}].id`);
      caseIds.add(item.id);
    });
    if (root.caseCount !== cases.length) addError('case_count_mismatch', 'caseCount');

    const validCaseMetadata = cases.every((item) =>
      isRecord(item) && isNonEmptyString(item.category) && EXPECTED_OUTCOMES.has(item.expectedOutcome)
    );
    if (validCaseMetadata) {
      compareValue(
        root.categoryOutcomeCounts,
        expectedCategoryOutcomeCounts(cases),
        'categoryOutcomeCounts',
        'category_outcome_counts_mismatch'
      );
    }

    const expectedMismatchIds = cases
      .filter((item) => isRecord(item) &&
        !NON_MISMATCH_EXPECTATION_STATUSES.has(
          derivedExpectationStatuses.get(item.id)
        ))
      .map((item) => item.id)
      .filter((id) => typeof id === 'string')
      .sort();
    const mismatchIds = requireStringArray(root.mismatchIds, 'mismatchIds');
    if (mismatchIds) {
      if (new Set(mismatchIds).size !== mismatchIds.length) {
        addError('duplicate_mismatch_id', 'mismatchIds');
      }
      if (stableReportSerialize(mismatchIds) !==
          stableReportSerialize([...mismatchIds].sort())) {
        addError('mismatch_ids_not_sorted', 'mismatchIds');
      }
      compareValue(mismatchIds, expectedMismatchIds, 'mismatchIds', 'mismatch_ids_mismatch');
      if (root.mismatchCount !== mismatchIds.length) {
        addError('mismatch_count_mismatch', 'mismatchCount');
      }
    }
    if (root.mismatchCount !== expectedMismatchIds.length) {
      addError('mismatch_count_mismatch', 'mismatchCount');
    }
  }

  const metrics = requireRecord(root.metrics, 'metrics');
  if (metrics) {
    requireFields(metrics, [
      'caseLevel', 'findingLevel', 'breakdowns', 'evidenceCompleteness',
      'detectionEvidence', 'analysis'
    ], 'metrics');
    const caseLevel = validateConfusion(metrics.caseLevel, 'metrics.caseLevel', {
      includeTrueNegatives: true,
      includeExcluded: true
    });
    const findingLevel = validateConfusion(metrics.findingLevel, 'metrics.findingLevel');
    if (caseLevel && caseLevel.aggregation !== 'micro') {
      addError('invalid_aggregation', 'metrics.caseLevel.aggregation');
    }
    if (findingLevel) {
      if (findingLevel.aggregation !== 'micro') {
        addError('invalid_aggregation', 'metrics.findingLevel.aggregation');
      }
      const perCase = requireArray(findingLevel.perCase, 'metrics.findingLevel.perCase');
      if (perCase) {
        perCase.forEach((item, index) => {
          const itemPath = `metrics.findingLevel.perCase[${index}]`;
          const record = requireRecord(item, itemPath);
          if (!record) return;
          requireFields(record, [
            'caseId', 'includedInAccuracy', 'exclusionReasons',
            'truePositives', 'falsePositives', 'falseNegatives',
            'precision', 'recall', 'f1', 'denominators'
          ], itemPath);
          requireString(record.caseId, `${itemPath}.caseId`);
          if (typeof record.includedInAccuracy !== 'boolean') {
            addError('invalid_type', `${itemPath}.includedInAccuracy`);
          }
          requireStringArray(record.exclusionReasons, `${itemPath}.exclusionReasons`);
          validateConfusion(record, itemPath, {
            forceNullRatios: record.includedInAccuracy === false
          });
        });
      }
    }
    const breakdowns = requireRecord(metrics.breakdowns, 'metrics.breakdowns');
    if (breakdowns) {
      requireFields(breakdowns, [
        'excludedCaseCount', 'excludedCaseDiagnostics',
        'category', 'language', 'file', 'repository'
      ], 'metrics.breakdowns');
      requireCount(breakdowns.excludedCaseCount, 'metrics.breakdowns.excludedCaseCount');
      const excludedDiagnostics = requireArray(
        breakdowns.excludedCaseDiagnostics,
        'metrics.breakdowns.excludedCaseDiagnostics'
      );
      if (excludedDiagnostics) {
        excludedDiagnostics.forEach((item, index) => {
          const itemPath = `metrics.breakdowns.excludedCaseDiagnostics[${index}]`;
          const record = requireRecord(item, itemPath);
          if (!record) return;
          requireFields(record, [
            'caseId', 'reasons', 'truePositives', 'falsePositives', 'falseNegatives'
          ], itemPath);
          requireString(record.caseId, `${itemPath}.caseId`);
          requireStringArray(record.reasons, `${itemPath}.reasons`);
          for (const field of ['truePositives', 'falsePositives', 'falseNegatives']) {
            requireCount(record[field], `${itemPath}.${field}`);
          }
        });
      }
      for (const dimension of ['category', 'language', 'file', 'repository']) {
        validateBreakdown(
          breakdowns[dimension],
          dimension,
          `metrics.breakdowns.${dimension}`
        );
      }
    }
    const evidence = requireRecord(metrics.evidenceCompleteness, 'metrics.evidenceCompleteness');
    if (evidence) {
      requireFields(evidence, ['complete', 'expected', 'rate', 'denominator', 'scope'],
        'metrics.evidenceCompleteness');
      for (const field of ['complete', 'expected', 'denominator']) {
        requireCount(evidence[field], `metrics.evidenceCompleteness.${field}`);
      }
      requireString(evidence.scope, 'metrics.evidenceCompleteness.scope');
      if (isCount(evidence.complete) && isCount(evidence.expected)) {
        if (evidence.complete > evidence.expected) {
          addError('evidence_count_mismatch', 'metrics.evidenceCompleteness.complete');
        }
        if (evidence.denominator !== evidence.expected) {
          addError('denominator_mismatch', 'metrics.evidenceCompleteness.denominator');
        }
        requireRatio(
          evidence.rate,
          ratio(evidence.complete, evidence.expected),
          'metrics.evidenceCompleteness.rate',
          evidence.expected
        );
      }
    }
    const detection = requireRecord(metrics.detectionEvidence, 'metrics.detectionEvidence');
    if (detection) {
      const detectionFields = [
        'verifiedExpectedSinks', 'identityUnverifiedExpectations', 'matchedDetections',
        'missingDetections', 'evidenceCompleteDetections',
        'evidenceIncompleteDetections', 'identityUnverifiedFindings',
        'evidenceCompletenessDenominator'
      ];
      requireFields(detection, detectionFields, 'metrics.detectionEvidence');
      for (const field of detectionFields) {
        requireCount(detection[field], `metrics.detectionEvidence.${field}`);
      }
      if (isCount(detection.matchedDetections) &&
          isCount(detection.evidenceCompleteDetections) &&
          isCount(detection.evidenceIncompleteDetections) &&
          detection.matchedDetections !==
            detection.evidenceCompleteDetections + detection.evidenceIncompleteDetections) {
        addError('detection_evidence_count_mismatch', 'metrics.detectionEvidence');
      }
      if (isCount(detection.verifiedExpectedSinks) &&
          isCount(detection.matchedDetections) &&
          isCount(detection.missingDetections) &&
          detection.verifiedExpectedSinks !== detection.matchedDetections + detection.missingDetections) {
        addError('detection_evidence_count_mismatch', 'metrics.detectionEvidence.verifiedExpectedSinks');
      }
      if (detection.evidenceCompletenessDenominator !== detection.matchedDetections) {
        addError('denominator_mismatch', 'metrics.detectionEvidence.evidenceCompletenessDenominator');
      }
    }
    const analysis = requireRecord(metrics.analysis, 'metrics.analysis');
    if (analysis) {
      requireFields(analysis, [
        'statusCounts', 'supportedCaseCount', 'completedSupportedCases',
        'completionRate', 'completionDenominator', 'partialCases',
        'partialAnalysisRate', 'partialAnalysisDenominator',
        'unsupportedCaseCount', 'partialFindingLevel'
      ], 'metrics.analysis');
      const statusCounts = requireRecord(analysis.statusCounts, 'metrics.analysis.statusCounts');
      if (statusCounts) {
        requireFields(statusCounts, [...ANALYZER_OUTCOMES], 'metrics.analysis.statusCounts');
        for (const status of ANALYZER_OUTCOMES) {
          requireCount(statusCounts[status], `metrics.analysis.statusCounts.${status}`);
        }
      }
      for (const field of [
        'supportedCaseCount', 'completedSupportedCases', 'completionDenominator',
        'partialCases', 'partialAnalysisDenominator', 'unsupportedCaseCount'
      ]) {
        requireCount(analysis[field], `metrics.analysis.${field}`);
      }
      requireRatio(
        analysis.completionRate,
        ratio(analysis.completedSupportedCases, analysis.completionDenominator),
        'metrics.analysis.completionRate',
        analysis.completionDenominator
      );
      requireRatio(
        analysis.partialAnalysisRate,
        ratio(analysis.partialCases, analysis.partialAnalysisDenominator),
        'metrics.analysis.partialAnalysisRate',
        analysis.partialAnalysisDenominator
      );
      if (analysis.partialAnalysisDenominator !== analysis.completionDenominator) {
        addError('denominator_mismatch', 'metrics.analysis.partialAnalysisDenominator');
      }
      const partialFindingLevel = requireRecord(
        analysis.partialFindingLevel,
        'metrics.analysis.partialFindingLevel'
      );
      if (partialFindingLevel) {
        requireFields(partialFindingLevel, [
          'truePositives', 'falsePositives', 'falseNegatives'
        ], 'metrics.analysis.partialFindingLevel');
        for (const field of ['truePositives', 'falsePositives', 'falseNegatives']) {
          requireCount(
            partialFindingLevel[field],
            `metrics.analysis.partialFindingLevel.${field}`
          );
        }
      }
    }
  }

  if (cases && metrics) {
    const breakdowns = isRecord(metrics.breakdowns) ? metrics.breakdowns : null;
    const eligibleCases = cases.filter((item) =>
      isRecord(item) && item.excludedFromAccuracy === false
    );
    const excludedCases = cases.filter((item) =>
      isRecord(item) && item.excludedFromAccuracy === true
    );
    const eligibleTotals = ['truePositives', 'falsePositives', 'falseNegatives'].reduce(
      (totals, field) => {
        totals[field] = eligibleCases.reduce((sum, item) =>
          sum + (isRecord(item.findingOutcomes) && isCount(item.findingOutcomes[field])
            ? item.findingOutcomes[field]
            : 0), 0);
        return totals;
      },
      {}
    );
    const expectedCaseCounts = {
      truePositives: 0,
      trueNegatives: 0,
      falsePositives: 0,
      falseNegatives: 0,
      excluded: excludedCases.length
    };
    for (const item of eligibleCases) {
      if (item.expectedOutcome === 'vulnerable') {
        if (item.findingOutcomes?.truePositives > 0) expectedCaseCounts.truePositives += 1;
        else expectedCaseCounts.falseNegatives += 1;
      } else if (item.expectedOutcome === 'safe') {
        if (item.findingCount === 0) expectedCaseCounts.trueNegatives += 1;
        else expectedCaseCounts.falsePositives += 1;
      }
    }
    if (isRecord(metrics.findingLevel)) {
      for (const field of ['truePositives', 'falsePositives', 'falseNegatives']) {
        if (metrics.findingLevel[field] !== eligibleTotals[field]) {
          addError('global_outcome_count_mismatch', `metrics.findingLevel.${field}`);
        }
      }
    }
    if (isRecord(metrics.caseLevel)) {
      for (const [field, expected] of Object.entries(expectedCaseCounts)) {
        if (metrics.caseLevel[field] !== expected) {
          addError('case_metric_count_mismatch', `metrics.caseLevel.${field}`);
        }
      }
    }

    const expectedPerCase = cases.filter(isRecord).map((item) => ({
      caseId: item.id,
      includedInAccuracy: !item.excludedFromAccuracy,
      exclusionReasons: item.exclusionReasons,
      truePositives: item.findingOutcomes?.truePositives,
      falsePositives: item.findingOutcomes?.falsePositives,
      falseNegatives: item.findingOutcomes?.falseNegatives
    })).sort((left, right) => String(left.caseId).localeCompare(String(right.caseId)));
    const actualPerCase = metrics.findingLevel?.perCase;
    if (Array.isArray(actualPerCase)) {
      if (actualPerCase.length !== expectedPerCase.length) {
        addError('per_case_metrics_mismatch', 'metrics.findingLevel.perCase');
      } else {
        expectedPerCase.forEach((expected, index) => {
          const actual = actualPerCase[index];
          if (!isRecord(actual)) return;
          for (const field of [
            'caseId', 'includedInAccuracy', 'exclusionReasons',
            'truePositives', 'falsePositives', 'falseNegatives'
          ]) {
            compareValue(
              actual[field],
              expected[field],
              `metrics.findingLevel.perCase[${index}].${field}`,
              'per_case_metrics_mismatch'
            );
          }
        });
      }
    }

    if (breakdowns) {
      if (breakdowns.excludedCaseCount !== excludedCases.length) {
        addError('excluded_case_count_mismatch', 'metrics.breakdowns.excludedCaseCount');
      }
      if (breakdowns.excludedCaseDiagnostics) {
        const expectedDiagnostics = excludedCases.map((item) => ({
          caseId: item.id,
          reasons: item.exclusionReasons,
          truePositives: item.findingOutcomes?.truePositives,
          falsePositives: item.findingOutcomes?.falsePositives,
          falseNegatives: item.findingOutcomes?.falseNegatives
        })).sort((left, right) => String(left.caseId).localeCompare(String(right.caseId)));
        compareValue(
          breakdowns.excludedCaseDiagnostics,
          expectedDiagnostics,
          'metrics.breakdowns.excludedCaseDiagnostics',
          'excluded_case_diagnostics_mismatch'
        );
      }
      for (const dimension of ['category', 'language', 'file', 'repository']) {
        const breakdown = breakdowns[dimension];
        if (!isRecord(breakdown)) continue;
        if (isRecord(breakdown.unattributed) &&
            breakdown.unattributed.outcomeCount !== undefined &&
            breakdown.attributionComplete !== undefined &&
            breakdown.attributionComplete !== (
              breakdown.unattributed.outcomeCount === 0 &&
              breakdown.unattributed.metadataUnavailableCaseCount === 0
            )) {
          addError('attribution_completeness_mismatch',
            `metrics.breakdowns.${dimension}.attributionComplete`);
        }
      }
    }

    const allCaseCounts = {
      statusCounts: Object.fromEntries([...ANALYZER_OUTCOMES].map((status) => [
        status,
        cases.filter((item) => isRecord(item) && item.analysisStatus === status).length
      ])),
      supportedCaseCount: cases.filter((item) =>
        isRecord(item) && item.expectedOutcome !== 'unsupported'
      ).length,
      completedSupportedCases: cases.filter((item) =>
        isRecord(item) && item.expectedOutcome !== 'unsupported' &&
        item.analysisStatus === 'completed'
      ).length,
      partialCases: cases.filter((item) =>
        isRecord(item) && item.expectedOutcome !== 'unsupported' &&
        item.analysisStatus === 'partial'
      ).length,
      unsupportedCaseCount: cases.filter((item) =>
        isRecord(item) && item.expectedOutcome === 'unsupported'
      ).length
    };
    const analysis = metrics.analysis;
    if (isRecord(analysis)) {
      for (const field of [
        'supportedCaseCount', 'completedSupportedCases', 'partialCases', 'unsupportedCaseCount'
      ]) {
        if (analysis[field] !== allCaseCounts[field]) {
          addError('analysis_count_mismatch', `metrics.analysis.${field}`);
        }
      }
      compareValue(
        analysis.statusCounts,
        allCaseCounts.statusCounts,
        'metrics.analysis.statusCounts',
        'analysis_count_mismatch'
      );
      if (analysis.completionDenominator !== allCaseCounts.supportedCaseCount) {
        addError('analysis_count_mismatch', 'metrics.analysis.completionDenominator');
      }
      if (analysis.partialAnalysisDenominator !== allCaseCounts.supportedCaseCount) {
        addError('analysis_count_mismatch', 'metrics.analysis.partialAnalysisDenominator');
      }
    }

    const derivedEvidenceTotals = [...derivedEvidenceByCaseIndex.values()];
    const sumDerivedEvidence = (field) => derivedEvidenceTotals.reduce(
      (sum, item) => sum + item[field],
      0
    );
    const expectedDetection = {
      verifiedExpectedSinks: sumDerivedEvidence('verifiedExpectedSinks'),
      identityUnverifiedExpectations: sumDerivedEvidence('identityUnverifiedExpectations'),
      matchedDetections: sumDerivedEvidence('matchedDetections'),
      missingDetections: sumDerivedEvidence('missingDetections'),
      evidenceCompleteDetections: sumDerivedEvidence('evidenceCompleteDetections'),
      evidenceIncompleteDetections: sumDerivedEvidence('evidenceIncompleteDetections'),
      identityUnverifiedFindings: sumDerivedEvidence('identityUnverifiedFindings')
    };
    expectedDetection.evidenceCompletenessDenominator = expectedDetection.matchedDetections;
    const detection = metrics.detectionEvidence;
    if (isRecord(detection)) {
      for (const [field, expected] of Object.entries(expectedDetection)) {
        if (detection[field] !== expected) {
          addError('detection_evidence_count_mismatch', `metrics.detectionEvidence.${field}`);
        }
      }
    }
    const expectedEvidence = derivedEvidenceTotals
      .filter((item) => !item.excludedFromAccuracy)
      .reduce((totals, item) => ({
        complete: totals.complete + item.evidenceComplete,
        expected: totals.expected + item.evidenceExpected
      }), { complete: 0, expected: 0 });
    const evidence = metrics.evidenceCompleteness;
    if (isRecord(evidence)) {
      for (const field of ['complete', 'expected']) {
        if (evidence[field] !== expectedEvidence[field]) {
          addError('evidence_count_mismatch', `metrics.evidenceCompleteness.${field}`);
        }
      }
    }
    const expectedPartialFindingLevel = cases.filter((item) =>
      isRecord(item) && item.analysisStatus === 'partial'
    ).reduce((totals, item) => ({
      truePositives: totals.truePositives + (item.findingOutcomes?.truePositives || 0),
      falsePositives: totals.falsePositives + (item.findingOutcomes?.falsePositives || 0),
      falseNegatives: totals.falseNegatives + (item.findingOutcomes?.falseNegatives || 0)
    }), { truePositives: 0, falsePositives: 0, falseNegatives: 0 });
    if (isRecord(analysis?.partialFindingLevel)) {
      for (const field of ['truePositives', 'falsePositives', 'falseNegatives']) {
        if (analysis.partialFindingLevel[field] !== expectedPartialFindingLevel[field]) {
          addError('partial_finding_count_mismatch',
            `metrics.analysis.partialFindingLevel.${field}`);
        }
      }
    }
  }

  errors.sort((left, right) =>
    (left.path < right.path ? -1 : left.path > right.path ? 1 : 0) ||
    (left.code < right.code ? -1 : left.code > right.code ? 1 : 0)
  );
  return { valid: errors.length === 0, errors };
}

export function validateBenchmarkReport(report) {
  try {
    return validateBenchmarkReportInternal(report);
  } catch {
    return {
      valid: false,
      errors: [{ code: 'validation_exception', path: '$' }]
    };
  }
}

export async function runBenchmark(options = {}) {
  const manifest = options.manifest || JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assertManifest(manifest);
  const caseResults = [];

  for (const benchmarkCase of manifest.cases) {
    const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-js-ts-case-'));
    let report = null;
    let error = null;
    try {
      writeCaseFiles(projectRoot, {
        ...BASE_PROJECT_FILES,
        ...benchmarkCase.files
      });
      report = await (options.analyzeProduction || analyzeProduction)(
        projectRoot,
        'unused-benchmark-image',
        null,
        {
          staticOnly: true,
          osvEnabled: false,
          fetch: async () => {
            throw new Error('Network access is disabled in the benchmark runner');
          },
          logger: QUIET_LOGGER,
          now: FIXED_NOW
        }
      );
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      fs.rmSync(projectRoot, { recursive: true, force: true });
    }
    const result = evaluateCase(benchmarkCase, report, error);
    if (error) result.error = error;
    caseResults.push(result);
  }

  const mismatches = caseResults.filter((item) =>
    !NON_MISMATCH_EXPECTATION_STATUSES.has(item.expectationStatus)
  );
  const result = {
    schemaVersion: BENCHMARK_REPORT_SCHEMA_VERSION,
    benchmark: {
      name: 'Luminicent JavaScript/TypeScript security regression benchmark',
      version: manifest.benchmarkVersion,
      analyzer: 'existing analyzeProduction static analyzer',
      networkAccess: 'disabled'
    },
    caseCount: caseResults.length,
    categoryOutcomeCounts: summarizeOutcomes(caseResults),
    metrics: calculateMetrics(caseResults),
    mismatchCount: mismatches.length,
    mismatchIds: mismatches.map((item) => item.id).sort(),
    cases: caseResults
  };
  const validation = validateBenchmarkReport(result);
  if (!validation.valid) {
    const details = validation.errors
      .map(({ code, path: fieldPath }) => `${code} at ${fieldPath}`)
      .join('; ');
    const error = new Error(
      `Generated benchmark report failed schema validation: ${details}`
    );
    error.code = 'BENCHMARK_REPORT_INVALID';
    error.validationErrors = validation.errors;
    throw error;
  }
  return result;
}
