import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('P2 benchmark additions are separate, bounded, and pending independent review', () => {
  const manifest = JSON.parse(fs.readFileSync(
    new URL('./p2-cases.json', import.meta.url),
    'utf8'
  ));
  assert.equal(manifest.benchmarkVersion, '2.0.0');
  assert.equal(manifest.baseBenchmarkVersion, '1.9.0');
  assert.equal(manifest.preserveP1Cases, true);
  assert.equal(manifest.groundTruthStatus, 'pending_independent_review');
  assert.equal(manifest.cases.length, 26);
  assert.equal(new Set(manifest.cases.map((item) => item.id)).size, 26);
  assert.ok(manifest.cases.every((item) =>
    item.groundTruthStatus === 'pending_independent_review' &&
    typeof item.safeNegative === 'string' &&
    typeof item.language === 'string' &&
    item.language.length > 0 &&
    typeof item.framework === 'string' &&
    item.framework.length > 0 &&
    typeof item.rationale === 'string' &&
    item.rationale.length > 0
  ));
});
