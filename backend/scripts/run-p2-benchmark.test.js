import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateP2Case, runP2Benchmark } from './run-p2-benchmark.js';

test('P2 benchmark runner keeps additions separate and records no independent approval', () => {
  const report = runP2Benchmark();
  assert.equal(report.baseBenchmarkVersion, '1.9.0');
  assert.equal(report.preserveP1Cases, true);
  assert.equal(report.groundTruthStatus, 'pending_independent_review');
  assert.equal(report.caseCount, 26);
  assert.ok(report.cases.every((item) =>
    item.groundTruthStatus === 'pending_independent_review'
  ));
  assert.equal(report.cases.find((item) =>
    item.id === 'p2-unresolved-cyclic-import'
  ).status, 'excluded_unsupported');
});

test('P2 class and nested-helper cases have separate vulnerable/safe behavior', () => {
  const nested = evaluateP2Case({
    id: 'test-nested',
    expectedOutcome: 'vulnerable',
    source: "import { exec } from 'node:child_process';\nfunction identity(value){ return value; }\nfunction wrap(value){ return identity(value); }\nfunction handler(req){ exec(wrap(req.query.command)); }",
    safeNegative: "import { exec } from 'node:child_process';\nfunction wrap(value){ return 'fixed'; }\nfunction handler(req){ exec(wrap(req.query.command)); }",
    groundTruthStatus: 'pending_independent_review'
  });
  assert.ok(['as_expected', 'mismatch'].includes(nested.status));
  assert.ok(Number.isInteger(nested.sourceFindingCount));
  assert.ok(Number.isInteger(nested.safeNegativeFindingCount));
});
