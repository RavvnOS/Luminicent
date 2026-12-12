import { createHash } from 'node:crypto';

function normalizePath(file) {
  return String(file || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

export function createTextIdentity(finding) {
  if (!finding?.ruleId || !finding?.checkId || !finding?.file ||
      !Number.isInteger(finding.line) || finding.line < 1) return null;
  const parts = [
    'text-v1',
    normalizePath(finding.file),
    finding.checkId,
    finding.ruleId,
    finding.line
  ];
  if (Number.isInteger(finding.column) && finding.column >= 0) {
    parts.push(finding.column);
  }
  if (typeof finding.evidence === 'string' && finding.evidence.length > 0) {
    parts.push(createHash('sha256').update(finding.evidence).digest('hex').slice(0, 16));
  }
  return parts.join(':');
}

export function createFindingIdentity(finding) {
  return createSinkIdentity(finding) || createTextIdentity(finding);
}

export function createSinkIdentity(finding) {
  const span = finding?.sourceSpan;
  if (!finding?.ruleId || !finding?.checkId || !finding?.file ||
      !Number.isInteger(span?.start) || !Number.isInteger(span?.end) ||
      span.end <= span.start) return null;
  return [
    'sink-v1',
    normalizePath(finding.file),
    finding.checkId,
    finding.ruleId,
    span.start,
    span.end
  ].join(':');
}

function traceKey(trace) {
  return JSON.stringify(trace || null);
}

function uniqueTraces(traces) {
  const byKey = new Map();
  for (const trace of traces.filter(Boolean)) {
    byKey.set(traceKey(trace), trace);
  }
  return [...byKey.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([, trace]) => trace);
}

function mergeSameSink(existing, incoming) {
  const preferred = incoming.isTaintConfirmed && !existing.isTaintConfirmed
    ? incoming
    : existing;
  const secondary = preferred === existing ? incoming : existing;
  const producerOrigins = [...new Set([
    ...(existing.producerOrigins || (existing.origin ? [existing.origin] : [])),
    ...(incoming.producerOrigins || (incoming.origin ? [incoming.origin] : []))
  ])].sort();
  const evidenceVariants = [...new Set([
    ...(existing.evidenceVariants || []),
    ...(incoming.evidenceVariants || []),
    existing.evidence,
    incoming.evidence
  ].filter((value) => typeof value === 'string' && value.length > 0))].sort();
  const traces = uniqueTraces([
    existing.taintTrace,
    ...(existing.taintTrace?.alternatePaths || []),
    ...(existing.alternateTaintTraces || []),
    incoming.taintTrace,
    ...(incoming.taintTrace?.alternatePaths || []),
    ...(incoming.alternateTaintTraces || [])
  ]);
  const primaryTrace = preferred.taintTrace || traces[0] || null;
  const merged = {
    ...secondary,
    ...preferred,
    sinkIdentity: createSinkIdentity(preferred),
    findingFingerprint: createSinkIdentity(preferred),
    producerOrigins,
    evidenceVariants,
    sinkIdentityStatus: 'resolved',
    isTaintConfirmed: Boolean(existing.isTaintConfirmed || incoming.isTaintConfirmed)
  };
  if (primaryTrace) {
    merged.taintTrace = primaryTrace;
    merged.alternateTaintTraces = traces.filter((trace) =>
      traceKey(trace) !== traceKey(primaryTrace)
    );
  } else {
    delete merged.alternateTaintTraces;
  }
  const provenanceVariants = uniqueTraces([
    ...(existing.sinkProvenanceVariants || []),
    existing.sinkProvenance,
    ...(incoming.sinkProvenanceVariants || []),
    incoming.sinkProvenance
  ]);
  if (provenanceVariants.length) {
    merged.sinkProvenance = preferred.sinkProvenance ||
      existing.sinkProvenance || incoming.sinkProvenance;
    merged.sinkProvenanceVariants = provenanceVariants;
  }
  return merged;
}

export function reconcileFindingsBySinkIdentity(findings) {
  const ordered = [...findings].sort((left, right) =>
    String(createFindingIdentity(left) || '').localeCompare(String(createFindingIdentity(right) || '')) ||
    String(left.origin || '').localeCompare(String(right.origin || '')) ||
    String(left.evidence || '').localeCompare(String(right.evidence || '')) ||
    JSON.stringify(left).localeCompare(JSON.stringify(right))
  );
  const byIdentity = new Map();
  const byTextIdentity = new Map();
  const unreconciled = [];
  for (const finding of ordered) {
    const sinkIdentity = createSinkIdentity(finding);
    const customIdentity = typeof finding.findingIdentity === 'string';
    const textIdentity = customIdentity
      ? finding.findingIdentity
      : createTextIdentity(finding);
    if (!sinkIdentity && !textIdentity) {
      unreconciled.push({
        ...finding,
        findingIdentity: null,
        findingFingerprint: null,
        findingIdentityStatus: 'unresolved',
        sinkIdentityStatus: 'unresolved'
      });
      continue;
    }
    const isSinkIdentity = Boolean(sinkIdentity);
    const identity = sinkIdentity || textIdentity;
    const identified = {
      ...finding,
      findingIdentity: identity,
      findingFingerprint: finding.findingFingerprint || identity,
      findingIdentityStatus: 'resolved',
      findingIdentityType: isSinkIdentity
        ? 'ast-sink'
        : (finding.findingIdentityType || 'text-location'),
      ...(isSinkIdentity ? {
        sinkIdentity,
        sinkIdentityStatus: 'resolved'
      } : {
        sinkIdentity: null,
        sinkIdentityStatus: 'unresolved'
      })
    };
    if (!isSinkIdentity) {
      const existing = byTextIdentity.get(identity);
      if (!existing) {
        byTextIdentity.set(identity, identified);
      } else {
        const ruleIds = [...new Set([
          ...(existing.ruleIds || (existing.ruleId ? [existing.ruleId] : [])),
          ...(identified.ruleIds || (identified.ruleId ? [identified.ruleId] : []))
        ])].filter(Boolean).sort();
        const evidenceVariants = [...new Set([
          ...(existing.evidenceVariants || []),
          ...(identified.evidenceVariants || []),
          existing.evidence,
          identified.evidence
        ].filter((value) => typeof value === 'string' && value.length > 0))].sort();
        byTextIdentity.set(identity, {
          ...existing,
          ...identified,
          ruleIds,
          evidenceVariants,
          findingIdentity: identity,
          findingFingerprint: identified.findingFingerprint || identity
        });
      }
      continue;
    }
    const existing = byIdentity.get(sinkIdentity);
    byIdentity.set(
      sinkIdentity,
      existing ? mergeSameSink(existing, identified) : identified
    );
  }
  return [...byIdentity.values(), ...byTextIdentity.values(), ...unreconciled].sort((left, right) =>
    normalizePath(left.file).localeCompare(normalizePath(right.file)) ||
    (left.sourceSpan?.start ?? Number.MAX_SAFE_INTEGER) -
      (right.sourceSpan?.start ?? Number.MAX_SAFE_INTEGER) ||
    String(left.ruleId || '').localeCompare(String(right.ruleId || '')) ||
    String(left.evidence || '').localeCompare(String(right.evidence || '')) ||
    JSON.stringify(left).localeCompare(JSON.stringify(right))
  );
}
