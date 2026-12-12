import { isDeepStrictEqual } from 'node:util';

// Only transport identity and execution-time metadata are normalized.
export const PARITY_NORMALIZATION_ALLOWLIST = Object.freeze([
  'reportId',
  'scanId',
  'sessionId',
  'repositoryId',
  'generatedAt',
  'timestamp'
]);

const TRANSPORT_SOURCES = new Set(['zip', 'github']);
// These vary by transport or temporary workspace; nested validation remains significant.
const NON_SEMANTIC_ACQUISITION_SOURCES = new Set(['zip', 'github']);
const ACQUISITION_TEMP_PATH_FIELD = 'archivePath';
const DEPENDENCY_QUERY_TIME_FIELD = 'queriedAt';
const NORMALIZED_QUERY_TIME = '<query-time>';
const MAX_DIAGNOSTIC_PATHS = 25;
const MAX_DIAGNOSTIC_DEPTH = 20;
const MAX_FAILURES = 50;
const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const hasOwn = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

const addFailure = (failures, failure) => {
  if (failures.length < MAX_FAILURES - 1) {
    failures.push(failure);
  } else if (failures.length === MAX_FAILURES - 1) {
    failures.push({ area: 'report', code: 'DIAGNOSTICS_TRUNCATED' });
  }
};

const canonicalize = (value) => {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (!isRecord(value)) return value;
  return Object.fromEntries(Object.keys(value).sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  )
    .map((key) => [key, canonicalize(value[key])]));
};

const findingFingerprint = (finding) =>
  finding?.findingFingerprint || finding?.sinkIdentity ||
  finding?.id || finding?.fingerprint || null;

const normalizeAcquisition = (acquisition) => {
  if (!isRecord(acquisition)) return acquisition;
  const normalized = { ...acquisition };
  if (NON_SEMANTIC_ACQUISITION_SOURCES.has(normalized.source)) {
    delete normalized.source;
  }
  if (typeof normalized[ACQUISITION_TEMP_PATH_FIELD] === 'string') {
    delete normalized[ACQUISITION_TEMP_PATH_FIELD];
  }
  return normalized;
};

const collectDifferencePaths = (left, right, prefix = '') => {
  const paths = [];
  const visit = (leftValue, rightValue, currentPath, depth) => {
    if (isDeepStrictEqual(leftValue, rightValue)) return false;
    if (paths.length >= MAX_DIAGNOSTIC_PATHS) return true;
    if (depth >= MAX_DIAGNOSTIC_DEPTH) {
      paths.push(currentPath || '$');
      return true;
    }
    if (Array.isArray(leftValue) && Array.isArray(rightValue)) {
      const length = Math.max(leftValue.length, rightValue.length);
      for (let index = 0; index < length; index += 1) {
        const path = `${currentPath}[${index}]`;
        if (index >= leftValue.length || index >= rightValue.length) {
          paths.push(path);
        } else if (visit(leftValue[index], rightValue[index], path, depth + 1)) {
          return true;
        }
        if (paths.length >= MAX_DIAGNOSTIC_PATHS && index + 1 < length) return true;
      }
      return false;
    }
    if (isRecord(leftValue) && isRecord(rightValue)) {
      const keys = [...new Set([...Object.keys(leftValue), ...Object.keys(rightValue)])]
        .sort(compareText);
      for (const key of keys) {
        const safeKey = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}$/.test(key) ? key : '[key]';
        const path = currentPath ? `${currentPath}.${safeKey}` : safeKey;
        if (!hasOwn(leftValue, key) || !hasOwn(rightValue, key)) {
          paths.push(path);
        } else if (visit(leftValue[key], rightValue[key], path, depth + 1)) {
          return true;
        }
        if (paths.length >= MAX_DIAGNOSTIC_PATHS && key !== keys[keys.length - 1]) return true;
      }
      return false;
    }
    paths.push(currentPath || '$');
    return false;
  };
  const truncated = visit(left, right, prefix, 0);
  return { paths, truncated };
};

const getFindings = (report, failures, fixture, side) => {
  const hasFindings = hasOwn(report, 'findings');
  const hasIssues = hasOwn(report, 'issues');
  if ((hasFindings && !Array.isArray(report.findings)) ||
      (hasIssues && !Array.isArray(report.issues))) {
    addFailure(failures, { area: 'findings', code: 'MALFORMED_FINDINGS', side, fixture });
    return null;
  }
  const findings = Array.isArray(report.findings) ? report.findings : report.issues;
  if (!Array.isArray(findings)) {
    addFailure(failures, { area: 'findings', code: 'INCOMPLETE_REPORT', expected: 'findings array', side, fixture });
    return null;
  }
  if (hasFindings && hasIssues &&
      !isDeepStrictEqual(canonicalize(report.findings), canonicalize(report.issues))) {
    addFailure(failures, { area: 'findings', code: 'FINDINGS_ALIAS_MISMATCH', side, fixture });
  }
  return findings;
};

const normalizeReport = (report, findings) => {
  const normalized = Object.fromEntries(Object.entries(report)
    .filter(([key]) => !PARITY_NORMALIZATION_ALLOWLIST.includes(key)));
  if (TRANSPORT_SOURCES.has(report.source)) {
    delete normalized.source;
  }
  if (hasOwn(report, 'acquisition')) {
    normalized.acquisition = normalizeAcquisition(report.acquisition);
  }
  if (isRecord(normalized.dependencyAnalysis) &&
      typeof normalized.dependencyAnalysis[DEPENDENCY_QUERY_TIME_FIELD] === 'string' &&
      Number.isFinite(Date.parse(normalized.dependencyAnalysis[DEPENDENCY_QUERY_TIME_FIELD]))) {
    normalized.dependencyAnalysis = {
      ...normalized.dependencyAnalysis,
      [DEPENDENCY_QUERY_TIME_FIELD]: NORMALIZED_QUERY_TIME
    };
  }
  delete normalized.findings;
  delete normalized.issues;
  normalized.findings = findings;
  return canonicalize(normalized);
};

export function compareParityReports(zipReport, githubReport, fixture = 'unnamed') {
  const failures = [];
  if (!isRecord(zipReport) || !isRecord(githubReport)) {
    return {
      passed: false,
      fixture,
      failures: [{ area: 'report', code: 'MALFORMED_REPORT' }]
    };
  }

  const leftFindings = getFindings(zipReport, failures, fixture, 'zip');
  const rightFindings = getFindings(githubReport, failures, fixture, 'github');
  if (leftFindings && rightFindings) {
    const identities = (findings, side) => {
      const seen = new Set();
      const indexes = new Map();
      for (let index = 0; index < findings.length; index += 1) {
        const finding = findings[index];
        const identity = findingFingerprint(finding) || '__unidentified__';
        if (seen.has(identity)) {
          addFailure(failures, {
            area: 'findings',
            code: 'DUPLICATE_FINGERPRINT',
            findingIndex: index,
            side,
            fixture
          });
        }
        seen.add(identity);
        if (!indexes.has(identity)) indexes.set(identity, []);
        indexes.get(identity).push(index);
      }
      return indexes;
    };
    const leftIdentities = identities(leftFindings, 'zip');
    const rightIdentities = identities(rightFindings, 'github');
    const missing = [...leftIdentities.entries()]
      .filter(([identity]) => !rightIdentities.has(identity))
      .flatMap(([, indexes]) => indexes);
    const extra = [...rightIdentities.entries()]
      .filter(([identity]) => !leftIdentities.has(identity))
      .flatMap(([, indexes]) => indexes);
    if (missing.length) addFailure(failures, {
      area: 'findings',
      code: 'MISSING_IN_GITHUB',
      count: missing.length,
      findingIndexes: missing.slice(0, MAX_DIAGNOSTIC_PATHS),
      truncated: missing.length > MAX_DIAGNOSTIC_PATHS,
      fixture
    });
    if (extra.length) addFailure(failures, {
      area: 'findings',
      code: 'EXTRA_IN_GITHUB',
      count: extra.length,
      findingIndexes: extra.slice(0, MAX_DIAGNOSTIC_PATHS),
      truncated: extra.length > MAX_DIAGNOSTIC_PATHS,
      fixture
    });

    const githubByIdentity = new Map(rightFindings.map((finding, index) => [
      findingFingerprint(finding) || '__unidentified__',
      { finding, index }
    ]));
    for (let index = 0; index < leftFindings.length; index += 1) {
      const finding = leftFindings[index];
      const identity = findingFingerprint(finding) || '__unidentified__';
      const githubEntry = githubByIdentity.get(identity);
      if (githubEntry &&
          !isDeepStrictEqual(canonicalize(finding), canonicalize(githubEntry.finding))) {
        const difference = collectDifferencePaths(
          canonicalize(finding),
          canonicalize(githubEntry.finding),
          `findings[${index}]`
        );
        addFailure(failures, {
          area: 'findings',
          code: 'MISMATCHED_FINDING',
          findingIndex: index,
          githubFindingIndex: githubEntry.index,
          paths: difference.paths,
          truncated: difference.truncated,
          fixture
        });
      }
    }

    if (!isDeepStrictEqual(
      normalizeReport(zipReport, leftFindings),
      normalizeReport(githubReport, rightFindings)
    )) {
      const difference = collectDifferencePaths(
        normalizeReport(zipReport, leftFindings),
        normalizeReport(githubReport, rightFindings)
      );
      addFailure(failures, {
        area: 'report',
        code: 'SECURITY_CONTENT_MISMATCH',
        paths: difference.paths,
        truncated: difference.truncated,
        fixture
      });
    }
  }

  return { passed: failures.length === 0, fixture, failures };
}
