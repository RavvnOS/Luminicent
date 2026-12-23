import { createHmac, timingSafeEqual } from 'node:crypto';

const REPORT_INTEGRITY_CONTEXT = 'luminicent:static-report-integrity:v1';
const REPORT_INTEGRITY_VERSION = 1;
const DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;

const canonicalize = (value) => {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [
    key,
    canonicalize(value[key])
  ]));
};

const canonicalReportPayload = (report, binding) => {
  const persistedReport = JSON.parse(JSON.stringify(report));
  return JSON.stringify(canonicalize({
    ownerId: String(binding.ownerId),
    scanId: binding.scanId,
    source: binding.source,
    displayName: binding.displayName ?? null,
    report: persistedReport
  }));
};

const createDigest = (report, binding, key) =>
  createHmac('sha256', key)
    .update(canonicalReportPayload(report, binding), 'utf8')
    .digest('base64url');

export const deriveReportIntegrityKey = (sessionSecret) => {
  if (typeof sessionSecret !== 'string' || Buffer.byteLength(sessionSecret, 'utf8') < 32) {
    throw new TypeError('A validated session secret is required for report integrity');
  }
  return createHmac('sha256', sessionSecret)
    .update(REPORT_INTEGRITY_CONTEXT, 'utf8')
    .digest();
};

export const isReportIntegrityMetadata = (integrity) =>
  integrity !== null &&
  typeof integrity === 'object' &&
  !Array.isArray(integrity) &&
  Object.keys(integrity).length === 3 &&
  integrity.version === REPORT_INTEGRITY_VERSION &&
  integrity.algorithm === 'hmac-sha256' &&
  typeof integrity.digest === 'string' &&
  DIGEST_PATTERN.test(integrity.digest);

export const createReportIntegrity = (report, binding, key) => {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError('Report integrity key is unavailable');
  }
  return {
    version: REPORT_INTEGRITY_VERSION,
    algorithm: 'hmac-sha256',
    digest: createDigest(report, binding, key)
  };
};

export const verifyReportIntegrity = (report, binding, integrity, key) => {
  if (!Buffer.isBuffer(key) || key.length !== 32 ||
      !isReportIntegrityMetadata(integrity)) {
    return false;
  }
  try {
    const expected = Buffer.from(createDigest(report, binding, key), 'base64url');
    const received = Buffer.from(integrity.digest, 'base64url');
    return expected.length === received.length && timingSafeEqual(expected, received);
  } catch {
    return false;
  }
};
