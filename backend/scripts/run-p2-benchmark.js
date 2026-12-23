import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseSource } from '../utils/ast/parser.js';
import { analyzeAstTaint } from '../utils/ast/taint/taintAnalyzer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const P2_MANIFEST_PATH = path.resolve(
  __dirname,
  '../benchmarks/js-ts/p2-cases.json'
);

export function loadP2Manifest(manifestPath = P2_MANIFEST_PATH) {
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
}

export function evaluateP2Case(caseItem) {
  if (caseItem.expectedOutcome === 'unsupported') {
    return {
      id: caseItem.id,
      status: 'excluded_unsupported',
      sourceFindingCount: 0,
      safeNegativeFindingCount: 0,
      groundTruthStatus: caseItem.groundTruthStatus
    };
  }

  const sourceParsed = parseSource(caseItem.source, {
    filePath: `src/${caseItem.id}.js`
  });
  const safeParsed = parseSource(caseItem.safeNegative, {
    filePath: `src/${caseItem.id}-safe.js`
  });
  const sourceResult = analyzeAstTaint(sourceParsed.ast, {
    code: caseItem.source,
    filePath: `src/${caseItem.id}.js`
  });
  const safeResult = analyzeAstTaint(safeParsed.ast, {
    code: caseItem.safeNegative,
    filePath: `src/${caseItem.id}-safe.js`
  });
  const sourceFindingCount = sourceResult.findings.length;
  const safeNegativeFindingCount = safeResult.findings.length;
  let status = 'mismatch';
  if (caseItem.expectedOutcome === 'vulnerable' &&
      sourceFindingCount > 0 && safeNegativeFindingCount === 0) {
    status = 'as_expected';
  } else if (caseItem.expectedOutcome === 'safe' &&
      sourceFindingCount === 0 && safeNegativeFindingCount === 0) {
    status = 'as_expected';
  }
  return {
    id: caseItem.id,
    status,
    sourceFindingCount,
    safeNegativeFindingCount,
    groundTruthStatus: caseItem.groundTruthStatus
  };
}

export function runP2Benchmark(manifestPath = P2_MANIFEST_PATH) {
  const manifest = loadP2Manifest(manifestPath);
  const cases = manifest.cases.map(evaluateP2Case);
  const mismatches = cases.filter((item) => item.status === 'mismatch');
  const eligible = cases.filter((item) => item.status !== 'excluded_unsupported');
  const excluded = cases.filter((item) => item.status === 'excluded_unsupported');
  const tp = eligible.filter((item) => {
    const source = manifest.cases.find((c) => c.id === item.id);
    return source?.expectedOutcome === 'vulnerable' && item.status === 'as_expected';
  }).length;
  const tn = eligible.filter((item) => {
    const source = manifest.cases.find((c) => c.id === item.id);
    return source?.expectedOutcome === 'safe' && item.status === 'as_expected';
  }).length;
  const fn = eligible.filter((item) => {
    const source = manifest.cases.find((c) => c.id === item.id);
    return source?.expectedOutcome === 'vulnerable' && item.status !== 'as_expected';
  }).length;
  const fp = eligible.filter((item) => {
    const source = manifest.cases.find((c) => c.id === item.id);
    return source?.expectedOutcome === 'safe' && item.status !== 'as_expected';
  }).length;
  const precision = tp + fp ? tp / (tp + fp) : null;
  const recall = tp + fn ? tp / (tp + fn) : null;
  const f1 = precision !== null && recall !== null && precision + recall
    ? 2 * precision * recall / (precision + recall)
    : null;
  return {
    benchmarkVersion: manifest.benchmarkVersion,
    baseBenchmarkVersion: manifest.baseBenchmarkVersion,
    groundTruthStatus: manifest.groundTruthStatus,
    preserveP1Cases: manifest.preserveP1Cases,
    caseCount: cases.length,
    mismatchCount: mismatches.length,
    mismatchIds: mismatches.map((item) => item.id).sort(),
    eligibleCaseCount: eligible.length,
    excludedCaseCount: excluded.length,
    partialCaseCount: cases.filter((item) => item.status === 'mismatch').length,
    unsupportedCaseCount: excluded.length,
    unresolvedIdentityCount: cases.filter((item) =>
      item.status !== 'excluded_unsupported' &&
      item.status === 'mismatch'
    ).length,
    evidenceCompleteness: eligible.length
      ? eligible.filter((item) => Number.isInteger(item.sourceFindingCount) &&
          Number.isInteger(item.safeNegativeFindingCount)).length / eligible.length
      : null,
    metrics: { tp, fp, fn, tn, precision, recall, f1 },
    categoryBreakdown: Object.fromEntries([...new Set(manifest.cases.map((c) => c.category))]
      .sort()
      .map((category) => [category, manifest.cases.filter((c) => c.category === category).length])
    ),
    languageBreakdown: Object.fromEntries([...new Set(manifest.cases.map((c) => c.language || 'javascript'))]
      .sort()
      .map((language) => [language, manifest.cases.filter((c) => (c.language || 'javascript') === language).length])
    ),
    frameworkBreakdown: Object.fromEntries([...new Set(manifest.cases.map((c) => c.framework || 'none'))]
      .sort()
      .map((framework) => [framework, manifest.cases.filter((c) => (c.framework || 'none') === framework).length])
    ),
    cases
  };
}
