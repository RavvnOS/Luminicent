import express from 'express';
import multer from 'multer';
import path from 'node:path';
import fs from 'node:fs';
import { createWriteStream } from 'node:fs';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { isDeepStrictEqual } from 'node:util';
import yauzl from 'yauzl';
import {
  createBrowserSessionMiddleware,
  getOrCreateCsrfToken,
  getAuthenticatedUserId
} from '../utils/accessControl.js';
import { analyzeProduction } from '../utils/productionAnalyzer.js';
import {
  CALIBRATION_CONSTANT,
  normalizeRiskLabel,
  calculateProjectRiskWithFindingContributions
} from '../utils/riskPrioritizationEngine.js';
import {
  createReportIntegrity,
  verifyReportIntegrity
} from '../utils/reportIntegrity.js';

export const UPLOAD_LIMITS = Object.freeze({
  compressedBytes: 100 * 1024 * 1024,
  expandedBytes: 1024 * 1024 * 1024,
  entries: 10_000,
  fileBytes: 100 * 1024 * 1024,
  pathDepth: 32
});

class ArchiveError extends Error {
  constructor(message = 'Invalid or unsupported ZIP archive') {
    super(message);
    this.code = 'INVALID_ARCHIVE';
  }
}

class ResourceLimitError extends Error {
  constructor() {
    super('Archive exceeds resource limits');
    this.code = 'RESOURCE_LIMIT';
  }
}

const isStrictChild = (root, candidate) => {
  const relativePath = path.relative(root, candidate);
  return relativePath !== '' && relativePath !== '..' &&
    !relativePath.startsWith(`..${path.sep}`) && !path.isAbsolute(relativePath);
};

const openZipArchive = (archivePath) => new Promise((resolve, reject) => {
  yauzl.open(archivePath, {
    lazyEntries: true,
    decodeStrings: true,
    validateEntrySizes: false
  }, (error, zip) => {
    if (error) {
      reject(new ArchiveError());
      return;
    }
    resolve(zip);
  });
});

const validateEntry = (entry, destination, limits, paths, ancestors) => {
  const rawName = entry.fileName;
  if (typeof rawName !== 'string' || rawName.includes('\0')) {
    throw new ArchiveError();
  }

  const entryName = rawName.replace(/\\/g, '/');
  if (!entryName || entryName.startsWith('/') || path.posix.isAbsolute(entryName) ||
      /^[a-zA-Z]:/.test(entryName) || entryName.startsWith('//')) {
    throw new ArchiveError();
  }

  const rawComponents = entryName.split('/');
  if (rawComponents.some((component) => component === '..' || component === '.')) {
    throw new ArchiveError();
  }

  const unixMode = (entry.externalFileAttributes >>> 16) & 0xFFFF;
  const unixType = unixMode & 0xF000;
  if (unixType !== 0 && unixType !== 0x8000 && unixType !== 0x4000) {
    throw new ArchiveError();
  }

  const directoryFromName = entryName.endsWith('/');
  if ((unixType === 0x8000 && directoryFromName) ||
      (entry.generalPurposeBitFlag & 1) !== 0) {
    throw new ArchiveError();
  }

  const normalizedName = path.posix.normalize(entryName);
  const normalizedPath = normalizedName.replace(/\/$/, '');
  const components = normalizedPath.split('/');
  if (!normalizedPath || components.length > limits.pathDepth ||
      normalizedPath === '..' || normalizedPath.startsWith('../')) {
    throw new ResourceLimitError();
  }

  const outputPath = path.resolve(destination, ...components);
  if (!isStrictChild(destination, outputPath)) {
    throw new ArchiveError();
  }

  const isDirectory = unixType === 0x4000 || directoryFromName;
  const key = normalizedPath.toLowerCase();
  if (paths.has(key)) {
    throw new ArchiveError();
  }

  const parentParts = components.slice(0, -1);
  for (let index = 1; index <= parentParts.length; index += 1) {
    if (paths.get(parentParts.slice(0, index).join('/').toLowerCase()) === 'file') {
      throw new ArchiveError();
    }
  }
  if (!isDirectory && ancestors.has(key)) {
    throw new ArchiveError();
  }

  paths.set(key, isDirectory ? 'directory' : 'file');
  for (let index = 1; index < components.length; index += 1) {
    ancestors.add(components.slice(0, index).join('/').toLowerCase());
  }
  return { outputPath, isDirectory, key };
};

const readArchiveEntries = async (archivePath, destination, limits) => {
  const zip = await openZipArchive(archivePath);
  try {
    return await new Promise((resolve, reject) => {
      const entries = [];
      const paths = new Map();
      const ancestors = new Set();
      let declaredExpandedBytes = 0;
      zip.on('error', () => reject(new ArchiveError()));
      zip.on('entry', (entry) => {
        try {
          if (entries.length >= limits.entries) {
            throw new ResourceLimitError();
          }
          const descriptor = validateEntry(entry, destination, limits, paths, ancestors);
          if (!descriptor.isDirectory) {
            if (!Number.isSafeInteger(entry.uncompressedSize) || entry.uncompressedSize < 0 ||
                entry.uncompressedSize > limits.fileBytes) {
              throw new ResourceLimitError();
            }
            declaredExpandedBytes += entry.uncompressedSize;
            if (declaredExpandedBytes > limits.expandedBytes) {
              throw new ResourceLimitError();
            }
          } else if (entry.uncompressedSize !== 0) {
            throw new ArchiveError();
          }
          entries.push({ entry, ...descriptor, uncompressedSize: entry.uncompressedSize });
          zip.readEntry();
        } catch (error) {
          zip.close();
          reject(error);
        }
      });
      zip.on('end', () => resolve(entries));
      zip.readEntry();
    });
  } finally {
    zip.close();
  }
};

export const extractArchiveSafely = async (archivePath, destination, limits, assertSafe) => {
  const expectedEntries = await readArchiveEntries(archivePath, destination, limits);
  const zip = await openZipArchive(archivePath);
  let actualEntries = 0;
  let expandedBytes = 0;
  let fileCount = 0;

  try {
    await new Promise((resolve, reject) => {
      let settled = false;
      const paths = new Map();
      const ancestors = new Set();
      const fail = (error) => {
        if (settled) return;
        settled = true;
        zip.close();
        reject(error);
      };

      zip.on('error', () => fail(new ArchiveError()));
      zip.on('end', () => {
        if (actualEntries !== expectedEntries.length) {
          fail(new ArchiveError());
          return;
        }
        settled = true;
        resolve();
      });
      zip.on('entry', (entry) => {
        if (settled) return;
        try {
          if (actualEntries >= limits.entries || actualEntries >= expectedEntries.length) {
            throw new ResourceLimitError();
          }
          const descriptor = validateEntry(entry, destination, limits, paths, ancestors);
          const expected = expectedEntries[actualEntries];
          if (descriptor.key !== expected.key ||
              descriptor.isDirectory !== expected.isDirectory ||
              entry.uncompressedSize !== expected.uncompressedSize) {
            throw new ArchiveError();
          }
          actualEntries += 1;
          assertSafe();

          if (descriptor.isDirectory) {
            fs.mkdirSync(descriptor.outputPath, { recursive: true, mode: 0o700 });
            zip.readEntry();
            return;
          }

          fileCount += 1;
          if (fileCount > limits.entries) {
            throw new ResourceLimitError();
          }
          fs.mkdirSync(path.dirname(descriptor.outputPath), { recursive: true, mode: 0o700 });
          zip.openReadStream(entry, (error, input) => {
            if (error) {
              fail(new ArchiveError());
              return;
            }

            let fileBytes = 0;
            let outputError;
            const meter = new Transform({
              transform(chunk, _encoding, callback) {
                assertSafe();
                fileBytes += chunk.length;
                expandedBytes += chunk.length;
                if (fileBytes > limits.fileBytes || expandedBytes > limits.expandedBytes) {
                  callback(new ResourceLimitError());
                  return;
                }
                callback(null, chunk);
              }
            });
            const output = createWriteStream(descriptor.outputPath, {
              flags: 'wx',
              mode: 0o600
            });
            output.on('error', (writeError) => { outputError = writeError; });

            pipeline(input, meter, output).then(() => {
              if (settled) return;
              if (fileBytes !== entry.uncompressedSize) {
                fail(new ArchiveError());
                return;
              }
              zip.readEntry();
            }).catch((streamError) => {
              fail(
                streamError.code === 'RESOURCE_LIMIT'
                  ? streamError
                  : (outputError || new ArchiveError())
              );
            });
          });
        } catch (error) {
          fail(error);
        }
      });
      zip.readEntry();
    });
  } finally {
    zip.close();
  }
};

export const createWorkspace = (root) => {
  const rootPath = fs.realpathSync(root);
  const createdPath = fs.mkdtempSync(path.join(rootPath, 'luminicent-'));
  let canonicalPath;
  try {
    canonicalPath = fs.realpathSync(createdPath);
    if (!isStrictChild(rootPath, canonicalPath)) {
      throw new Error('Temporary workspace is outside the upload root');
    }
  } catch (error) {
    try {
      const stat = fs.lstatSync(createdPath);
      if (fs.realpathSync(root) === rootPath && stat.isDirectory() &&
          !stat.isSymbolicLink() && fs.realpathSync(createdPath) === createdPath &&
          isStrictChild(rootPath, createdPath)) {
        fs.rmSync(createdPath, { recursive: true, force: false });
      }
    } catch (cleanupError) {
      if (cleanupError.code !== 'ENOENT') {
        throw new AggregateError([error, cleanupError], 'Upload workspace initialization failed');
      }
    }
    throw error;
  }

  let cleaned = false;
  return {
    path: canonicalPath,
    assertSafe: () => {
      if (cleaned || fs.realpathSync(root) !== rootPath ||
          fs.realpathSync(createdPath) !== canonicalPath ||
          !isStrictChild(rootPath, canonicalPath)) {
        throw new Error('Temporary workspace is no longer within the upload root');
      }
    },
    cleanup: () => {
      if (cleaned) return;
      const currentRoot = fs.realpathSync(root);
      if (currentRoot !== rootPath) {
        throw new Error('Upload root changed before cleanup');
      }

      let stat;
      try {
        stat = fs.lstatSync(createdPath);
      } catch (error) {
        if (error.code === 'ENOENT') {
          cleaned = true;
          return;
        }
        throw error;
      }

      if (!stat.isDirectory() || stat.isSymbolicLink() ||
          fs.realpathSync(createdPath) !== canonicalPath ||
          !isStrictChild(rootPath, canonicalPath)) {
        throw new Error('Temporary workspace failed cleanup containment checks');
      }

      fs.rmSync(createdPath, { recursive: true, force: false });
      cleaned = true;
    }
  };
};

export const resolveExtractedRepositoryRoot = (extractedRoot) => {
  const canonicalRoot = fs.realpathSync(extractedRoot);
  const entries = fs.readdirSync(canonicalRoot, { withFileTypes: true });
  if (entries.length !== 1 || entries[0].isSymbolicLink()) return canonicalRoot;

  const onlyEntry = entries[0];
  if (!onlyEntry.isDirectory()) return canonicalRoot;

  const candidate = fs.realpathSync(path.join(canonicalRoot, onlyEntry.name));
  if (!isStrictChild(canonicalRoot, candidate)) return canonicalRoot;
  return candidate;
};

export const cleanupUpload = (uploadPath, root) => {
  if (!uploadPath) return;

  const rootPath = fs.realpathSync(root);
  const absolutePath = path.resolve(uploadPath);
  if (!isStrictChild(rootPath, absolutePath)) {
    throw new Error('Uploaded file is outside the upload root');
  }

  let stat;
  try {
    stat = fs.lstatSync(absolutePath);
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }

  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error('Uploaded file failed cleanup checks');
  }
  fs.rmSync(absolutePath, { force: false });
};

const writeError = (res, status, message) => {
  if (!res.headersSent && !res.destroyed) {
    res.status(status).json({ error: message });
  }
};

const COVERAGE_STATES = new Set(['completed', 'partial', 'skipped', 'unsupported', 'failed']);
const REPORT_SCHEMA_VERSIONS = new Set(['2.0.0']);
const REPORT_STATUSES = new Set(['Needs Review', 'Excellent', 'Good', 'Needs Improvement', 'Poor']);
const RISK_LEVELS = new Set(['Indeterminate', 'Critical', 'High', 'Medium', 'Low', 'Minimal']);
const FINDING_SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low', 'Unknown']);
const FINDING_CONFIDENCES = new Set(['High', 'Medium', 'Low']);
const RISK_CALIBRATION_CONSTANT = CALIBRATION_CONSTANT;
const RISK_FIELDS = new Set([
  'score',
  'level',
  'securityScore',
  'totalImpact',
  'formula',
  'calibrationConstant',
  'summary',
  'rationale'
]);
const V2_STATIC_CHECK_IDS = new Set([
  'dockerfile_presence',
  'dockerfile_configuration',
  'dockerignore_configuration',
  'environment_configuration',
  'image_metadata',
  'runtime_inspection',
  'secret_pattern_search',
  'sql_injection_pattern_search',
  'os_command_injection_pattern_search',
  'path_traversal_pattern_search',
  'ssrf_pattern_search',
  'insecure_redirect_pattern_search',
  'server_side_template_injection_pattern_search',
  'unsafe_html_output_pattern_search',
  'unsafe_deserialization_pattern_search',
  'weak_cryptography_pattern_search',
  'prototype_pollution_pattern_search',
  'dynamic_code_execution_pattern_search',
  'insecure_transport_configuration',
  'dangerous_application_configuration',
  'infrastructure_configuration_analysis',
  'project_structure',
  'owasp_top_10',
  'dynamic_vulnerability_testing',
  'dependency_vulnerability_analysis',
  'exploit_verification'
]);
const V2_UNSUPPORTED_CHECK_IDS = new Set([
  'owasp_top_10',
  'dynamic_vulnerability_testing',
  'exploit_verification'
]);
const V2_SKIPPED_CHECK_IDS = new Set(['image_metadata', 'runtime_inspection']);
const INVENTORY_COUNT_FIELDS = [
  'filesInspected',
  'filesSkipped',
  'unreadableFiles',
  'unsupportedEncodings',
  'unsupportedFiles',
  'binaryFiles',
  'excludedFilesByPolicy',
  'excludedDirectoriesByPolicy'
];
const INVENTORY_EVIDENCE_FIELDS = [
  ['filesInspected', 'projectFilesInspected'],
  ['filesSkipped', 'projectFilesSkipped'],
  ['unsupportedFiles', 'projectUnsupportedFiles'],
  ['binaryFiles', 'projectBinaryFiles']
];
const isRecord = (value) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const isNonEmptyString = (value) => typeof value === 'string' && value.trim().length > 0;
const isStringArray = (value) => Array.isArray(value) &&
  value.every((item) => isNonEmptyString(item));
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isNullableString = (value) => value === null || typeof value === 'string';
const isValidCoverageReason = (reason) => reason && typeof reason === 'object' &&
  typeof reason.code === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(reason.code) &&
  typeof reason.message === 'string' && reason.message.trim().length > 0 &&
  reason.message.length <= 512 && !/[\u0000-\u001f\u007f]/.test(reason.message);

const isValidInventory = (inventory, checks) => isRecord(inventory) &&
  INVENTORY_COUNT_FIELDS.every((field) => isCount(inventory[field])) &&
  checks.every((check) => INVENTORY_EVIDENCE_FIELDS.every(([inventoryField, evidenceField]) =>
    check.evidence[evidenceField] === undefined ||
    check.evidence[evidenceField] === inventory[inventoryField]
  ));

const isValidLocation = (location) => {
  if (!isRecord(location) || !isNonEmptyString(location.file) ||
      (location.line !== undefined && (!Number.isSafeInteger(location.line) || location.line < 1)) ||
      (location.column !== undefined && (!Number.isSafeInteger(location.column) || location.column < 0)) ||
      (location.start !== undefined && (!Number.isSafeInteger(location.start) || location.start < 0)) ||
      (location.end !== undefined && (!Number.isSafeInteger(location.end) || location.end < 0))) {
    return false;
  }
  return (location.start === undefined) === (location.end === undefined) &&
    (location.start === undefined || location.end >= location.start);
};

const isValidDependency = (dependency) => isRecord(dependency) &&
  ['npm', 'PyPI'].includes(dependency.ecosystem) &&
  isNonEmptyString(dependency.package) &&
  isNonEmptyString(dependency.installedVersion) &&
  ['direct', 'transitive'].includes(dependency.relationship) &&
  isNonEmptyString(dependency.advisoryId) &&
  dependency.source === 'OSV' &&
  (dependency.manifest === null || isNonEmptyString(dependency.manifest)) &&
  isStringArray(dependency.cveIds) &&
  isStringArray(dependency.ghsaIds) &&
  (dependency.cvssScore === null ||
    (typeof dependency.cvssScore === 'number' && Number.isFinite(dependency.cvssScore) &&
      dependency.cvssScore >= 0 && dependency.cvssScore <= 10)) &&
  isNullableString(dependency.cvssVector) &&
  isNullableString(dependency.affectedVersionRange);

const isValidTaintTrace = (trace) => isRecord(trace) &&
  isRecord(trace.source) && isNonEmptyString(trace.source.expression) &&
  isNonEmptyString(trace.source.file) &&
  Number.isSafeInteger(trace.source.line) && trace.source.line >= 1 &&
  isRecord(trace.sink) && isNonEmptyString(trace.sink.expression) &&
  isNonEmptyString(trace.sink.file) &&
  Number.isSafeInteger(trace.sink.line) && trace.sink.line >= 1 &&
  Array.isArray(trace.steps) && typeof trace.sanitized === 'boolean';

const isValidFinding = (finding, checkIds) => {
  if (!isRecord(finding) ||
      !isNonEmptyString(finding.id) ||
      !isNonEmptyString(finding.findingFingerprint) ||
      !isNonEmptyString(finding.checkId) || !checkIds.has(finding.checkId) ||
      !isNonEmptyString(finding.category) ||
      !isNonEmptyString(finding.title) || typeof finding.description !== 'string' ||
      typeof finding.severity !== 'string' ||
      !FINDING_SEVERITIES.has(finding.severity) ||
      typeof finding.confidence !== 'string' ||
      !FINDING_CONFIDENCES.has(finding.confidence) ||
      typeof finding.category !== 'string' ||
      finding.category !== normalizeRiskLabel(finding.category) ||
      !Array.isArray(finding.cwe) || !finding.cwe.every(isNonEmptyString) ||
      !Array.isArray(finding.cveIds) || !finding.cveIds.every(isNonEmptyString) ||
      !Array.isArray(finding.ghsaIds) || !finding.ghsaIds.every(isNonEmptyString) ||
      (finding.cvssScore !== null &&
        (typeof finding.cvssScore !== 'number' || !Number.isFinite(finding.cvssScore) ||
          finding.cvssScore < 0 || finding.cvssScore > 10)) ||
      !isNullableString(finding.cvssVector) ||
      !isNullableString(finding.affectedVersionRange) ||
      !isNullableString(finding.fixedVersion) ||
      !isNullableString(finding.evidence) ||
      !(finding.file === null || isNonEmptyString(finding.file)) ||
      !(finding.line === null ||
        (Number.isSafeInteger(finding.line) && finding.line >= 1)) ||
      !Array.isArray(finding.locations) || !finding.locations.every(isValidLocation) ||
      !Number.isSafeInteger(finding.occurrences) || finding.occurrences < 1 ||
      !isNonEmptyString(finding.severityRationale) ||
      typeof finding.remediation !== 'string' ||
      typeof finding.recommendation !== 'string' ||
      !isNonEmptyString(finding.origin) ||
      !Number.isFinite(finding.impactWeight) || finding.impactWeight < 0) {
    return false;
  }

  if (finding.ruleId !== undefined && !isNonEmptyString(finding.ruleId)) return false;
  if (finding.ruleIds !== undefined && !isStringArray(finding.ruleIds)) return false;
  if (finding.checkIds !== undefined &&
      (!isStringArray(finding.checkIds) || !finding.checkIds.includes(finding.checkId) ||
        finding.checkIds.some((id) => !checkIds.has(id)))) {
    return false;
  }
  if (finding.evidenceVariants !== undefined && !isStringArray(finding.evidenceVariants)) return false;
  if (finding.column !== undefined && (!Number.isSafeInteger(finding.column) || finding.column < 0)) {
    return false;
  }
  if (finding.sourceSpan !== undefined &&
      (!isRecord(finding.sourceSpan) ||
        !Number.isSafeInteger(finding.sourceSpan.start) || finding.sourceSpan.start < 0 ||
        !Number.isSafeInteger(finding.sourceSpan.end) || finding.sourceSpan.end < finding.sourceSpan.start)) {
    return false;
  }
  if (finding.dependency !== undefined && !isValidDependency(finding.dependency)) return false;
  if (finding.isTaintConfirmed !== undefined && typeof finding.isTaintConfirmed !== 'boolean') return false;
  if (finding.taintTrace !== undefined && !isValidTaintTrace(finding.taintTrace)) return false;
  if (finding.sinkIdentity !== undefined && !isNonEmptyString(finding.sinkIdentity)) return false;
  if (finding.sinkIdentityStatus !== undefined &&
      !['resolved', 'unresolved'].includes(finding.sinkIdentityStatus)) return false;
  if (finding.sinkExpression !== undefined && !isNonEmptyString(finding.sinkExpression)) return false;
  if (finding.sinkProvenance !== undefined && !isRecord(finding.sinkProvenance)) return false;
  if (finding.sinkProvenanceVariants !== undefined &&
      (!Array.isArray(finding.sinkProvenanceVariants) ||
        !finding.sinkProvenanceVariants.every(isRecord))) return false;
  if (finding.producerOrigins !== undefined && !isStringArray(finding.producerOrigins)) return false;
  if (finding.alternateTaintTraces !== undefined &&
      (!Array.isArray(finding.alternateTaintTraces) ||
        !finding.alternateTaintTraces.every(isValidTaintTrace))) return false;
  return true;
};

const isValidRiskSummary = (summary, findings) => {
  if (!isRecord(summary)) return false;
  const expected = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: findings.length };
  for (const finding of findings) {
    expected[finding.severity.toLowerCase()] += 1;
  }
  return Object.keys(expected).every((key) => isCount(summary[key]) && summary[key] === expected[key]) &&
    Object.keys(summary).every((key) => Object.prototype.hasOwnProperty.call(expected, key));
};

const isValidRisk = (risk, report) => {
  if (!isRecord(risk) ||
      Object.keys(risk).some((key) => !RISK_FIELDS.has(key)) ||
      Object.keys(risk).length !== RISK_FIELDS.size ||
      !Number.isSafeInteger(risk.score) || risk.score < 0 || risk.score > 100 ||
      !RISK_LEVELS.has(risk.level) ||
      !Number.isSafeInteger(risk.securityScore) || risk.securityScore < 0 || risk.securityScore > 100 ||
      typeof risk.totalImpact !== 'number' || !Number.isFinite(risk.totalImpact) || risk.totalImpact < 0 ||
      risk.calibrationConstant !== RISK_CALIBRATION_CONSTANT ||
      risk.formula !== `R = 100 * (1 - exp(-totalImpact / ${RISK_CALIBRATION_CONSTANT}))` ||
      !isNonEmptyString(risk.rationale) ||
      !isValidRiskSummary(risk.summary, report.issues)) {
    return false;
  }
  const { risk: expected, findingContributions } =
    calculateProjectRiskWithFindingContributions(report.issues, {
      coverageComplete: report.scan.status === 'completed'
    });
  const findingContributionsAreValid =
    findingContributions.length === report.issues.length &&
    findingContributions.every((contribution, index) =>
      Number.isFinite(contribution) &&
      report.issues[index].impactWeight === contribution
    );
  return risk.score === expected.riskScore &&
    risk.level === expected.riskLevel &&
    risk.securityScore === expected.securityScore &&
    risk.totalImpact === expected.totalImpact &&
    risk.formula === expected.formula &&
    risk.calibrationConstant === expected.calibrationConstant &&
    isDeepStrictEqual(risk.summary, expected.summary) &&
    risk.rationale === expected.rationale &&
    report.score === expected.securityScore &&
    report.status === expected.status &&
    findingContributionsAreValid;
};

export const isValidStaticReport = (report) => {
  if (!isRecord(report) ||
      Object.hasOwn(report, 'integrity') ||
      !Number.isSafeInteger(report.score) ||
      report.score < 0 || report.score > 100 ||
      !REPORT_STATUSES.has(report.status) ||
      !Array.isArray(report.issues) ||
      !isRecord(report.scan) ||
      !['completed', 'partial'].includes(report.scan.status) ||
      !isRecord(report.scan.coverage) ||
      report.scan.coverage.status !== report.scan.status ||
      !Number.isSafeInteger(report.scan.coverage.checkCount) ||
      !isRecord(report.scan.coverage.counts) ||
      !Array.isArray(report.scan.coverage.categories) ||
      typeof report.scan.findingsDetected !== 'boolean' ||
      !Number.isSafeInteger(report.scan.findingCount) ||
      report.scan.findingCount !== report.issues.length ||
      report.scan.findingsDetected !== (report.issues.length > 0) ||
      !Array.isArray(report.scan.checks) || report.scan.checks.length === 0) {
    return false;
  }
  const checkIds = new Set();
  const checksAreValid = report.scan.checks.every((check) => {
    if (!isRecord(check) ||
        typeof check.id !== 'string' || !check.id.trim() || checkIds.has(check.id) ||
        typeof check.name !== 'string' || !check.name.trim() ||
        typeof check.category !== 'string' || !check.category.trim() ||
        typeof check.categoryName !== 'string' || !check.categoryName.trim() ||
        !COVERAGE_STATES.has(check.status) ||
        typeof check.scope !== 'string' || !check.scope.trim() ||
        typeof check.explanation !== 'string' || !check.explanation.trim() ||
        !Number.isSafeInteger(check.findingCount) || check.findingCount < 0 ||
        !isRecord(check.evidence) ||
        (check.status === 'completed'
          ? check.reason !== undefined
          : !isValidCoverageReason(check.reason))) {
      return false;
    }
    checkIds.add(check.id);
    return true;
  });
  const findingFingerprints = new Set();
  const findingsAreUnique = report.issues.every((finding) => {
    if (!isValidFinding(finding, checkIds) || findingFingerprints.has(finding.findingFingerprint)) {
      return false;
    }
    findingFingerprints.add(finding.findingFingerprint);
    return true;
  });
  if (!checksAreValid || !findingsAreUnique ||
      report.scan.coverage.checkCount !== report.scan.checks.length ||
      report.scan.checks.some((check) =>
        check.findingCount !== report.issues.filter((issue) => issue.checkId === check.id).length
      )) {
    return false;
  }
  if (report.schemaVersion === '2.0.0' &&
      (checkIds.size !== V2_STATIC_CHECK_IDS.size ||
        [...V2_STATIC_CHECK_IDS].some((id) => !checkIds.has(id)) ||
        report.scan.checks.some((check) =>
          V2_UNSUPPORTED_CHECK_IDS.has(check.id) && check.status !== 'unsupported' ||
          V2_SKIPPED_CHECK_IDS.has(check.id) && check.status !== 'skipped'
        ))) {
    return false;
  }
  const counts = report.scan.coverage.counts;
  const states = ['completed', 'partial', 'skipped', 'unsupported', 'failed'];
  const allChecksCompleted = report.scan.checks.every((check) => check.status === 'completed');
  if (Object.keys(counts).length !== states.length ||
      states.some((status) => !Number.isSafeInteger(counts[status]) || counts[status] < 0 ||
      counts[status] !== report.scan.checks.filter((check) => check.status === status).length
  ) || !Number.isSafeInteger(report.scan.coverage.checkCount) ||
      Object.values(counts).reduce((total, count) => total + count, 0) !== report.scan.checks.length ||
      report.scan.status !== (allChecksCompleted ? 'completed' : 'partial')) {
    return false;
  }
  const validCategories = report.scan.coverage.categories.every((category) => category &&
    typeof category.id === 'string' && typeof category.name === 'string' &&
    COVERAGE_STATES.has(category.status) && Array.isArray(category.checks) &&
    Number.isSafeInteger(category.findingCount) && category.findingCount >= 0 &&
    Array.isArray(category.reasons) && category.reasons.every(isValidCoverageReason));
  if (!validCategories) return false;
  const expectedCategories = new Map();
  for (const check of report.scan.checks) {
    const category = expectedCategories.get(check.category) || {
      name: check.categoryName,
      checks: [],
      reasons: [],
      findingCount: 0
    };
    if (category.name !== check.categoryName) return false;
    category.checks.push(check);
    category.findingCount += check.findingCount;
    if (check.reason && !category.reasons.some((reason) => reason.code === check.reason.code)) {
      category.reasons.push(check.reason);
    }
    expectedCategories.set(check.category, category);
  }
  const statusPriority = ['failed', 'partial', 'unsupported', 'skipped', 'completed'];
  if (report.scan.coverage.categories.length !== expectedCategories.size) return false;
  const categoryIds = new Set();
  const categoriesValid = report.scan.coverage.categories.every((category) => {
    if (!isRecord(category) || !isNonEmptyString(category.id) ||
        !isNonEmptyString(category.name) || categoryIds.has(category.id) ||
        !category.checks.every(isNonEmptyString)) return false;
    categoryIds.add(category.id);
    const expected = expectedCategories.get(category.id);
    if (!expected || category.name !== expected.name ||
        category.findingCount !== expected.findingCount ||
        category.checks.length !== expected.checks.length ||
        new Set(category.checks).size !== category.checks.length ||
        !category.checks.every((id) => expected.checks.some((check) => check.id === id))) {
      return false;
    }
    const expectedStatus = statusPriority.find((status) =>
      expected.checks.some((check) => check.status === status)
    );
    return category.status === expectedStatus &&
      category.reasons.length === expected.reasons.length &&
      category.reasons.every((reason, index) =>
        reason.code === expected.reasons[index].code &&
        reason.message === expected.reasons[index].message
      );
  });
  if (!categoriesValid) return false;

  if (report.schemaVersion !== undefined) {
    if (!REPORT_SCHEMA_VERSIONS.has(report.schemaVersion)) return false;
  }
  if (!isValidRisk(report.risk, report)) return false;
  if (report.findings !== undefined) {
    if (!Array.isArray(report.findings) ||
        !report.findings.every((finding) => isValidFinding(finding, checkIds)) ||
        !isDeepStrictEqual(report.findings, report.issues)) {
      return false;
    }
  }
  if (report.limitations !== undefined) {
    if (!isStringArray(report.limitations)) {
      return false;
    }
  }
  if (report.summary !== undefined && !isValidRiskSummary(report.summary, report.issues)) return false;
  if (report.scan.coverage.inventory !== undefined &&
      !isValidInventory(report.scan.coverage.inventory, report.scan.checks)) return false;

  return true;
};

export const createUploadRouter = ({
  uploadsRoot = path.resolve(process.env.LUMINICENT_UPLOADS_DIR || 'uploads'),
  archiveLimits = UPLOAD_LIMITS,
  logger = console,
  sessionRegistry = null,
  reportStore = null,
  analyzer = analyzeProduction,
  analyzerDependencies = {},
  reportIntegrityKey = null,
  browserMutationMiddleware = createBrowserSessionMiddleware(),
  browserReadMiddleware = createBrowserSessionMiddleware({
    requireOrigin: false,
    requireCsrf: false
  }),
  uploadParser = null
} = {}) => {
  const limits = { ...UPLOAD_LIMITS, ...archiveLimits };
  for (const limit of Object.values(limits)) {
    if (!Number.isSafeInteger(limit) || limit <= 0) {
      throw new TypeError('Archive limits must be positive safe integers');
    }
  }

  fs.mkdirSync(uploadsRoot, { recursive: true, mode: 0o700 });
  const canonicalUploadRoot = fs.realpathSync(uploadsRoot);
  const router = express.Router();
  const getSessionRegistry = (req) => req.sessionRegistry || sessionRegistry;
  const getReportStore = (req) => req.reportStore || reportStore;
  const reportPersistenceFailure = (error) => {
    if (error.code === 'PERSISTENCE_UNAVAILABLE') {
      return [503, 'Persistent report storage is unavailable'];
    }
    if (error.code === 'REPORT_TOO_LARGE') {
      return [413, 'Report exceeds the configured persistence limit'];
    }
    if (error.code === 'REPORT_CAPACITY') {
      return [429, 'Report storage limit reached; delete older reports or wait for expiration'];
    }
    if (error.code === 'REPORT_SCAN_CONFLICT') {
      return [409, 'A report already exists for this scan'];
    }
    return [500, 'Report could not be stored securely'];
  };
  router.get('/csrf', browserReadMiddleware, (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      res.json({ csrfToken: getOrCreateCsrfToken(req) });
    } catch (error) {
      next(error);
    }
  });
  router.post('/sessions', browserMutationMiddleware, express.json({ limit: '4kb' }), async (req, res) => {
    const body = req.body;
    if (body !== undefined && (!body || typeof body !== 'object'
      || Array.isArray(body) || Object.keys(body).length > 0)) {
      writeError(res, 400, 'Invalid session request');
      return;
    }
    const ownerId = getAuthenticatedUserId(req);
    if (!ownerId) {
      writeError(res, 401, 'Authenticated user session required');
      return;
    }
    if (!getSessionRegistry(req)) {
      writeError(res, 503, 'Persistent scan storage is unavailable');
      return;
    }
    try {
      res.set('Cache-Control', 'no-store');
      res.status(201).json(await getSessionRegistry(req).create(ownerId));
    } catch (error) {
      const status = error.code === 'SESSION_CAPACITY' ? 429 :
        error.code === 'PERSISTENCE_UNAVAILABLE' ? 503 : 500;
      logger.warn('Session creation failed', {
        code: error.code || error.name || 'UNKNOWN'
      });
      const message = status === 429
        ? error.message
        : status === 503
          ? 'Persistent scan storage is unavailable'
          : 'Unable to create session';
      writeError(res, status, message);
    }
  });
  const upload = multer({
    dest: canonicalUploadRoot,
    limits: { fileSize: limits.compressedBytes, fields: 0 },
    fileFilter: (req, file, callback) => {
      if (file.mimetype === 'application/zip' || file.originalname.toLowerCase().endsWith('.zip')) {
        callback(null, true);
      } else {
        callback(new Error('Invalid upload'));
      }
    }
  });

  router.post('/upload', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  }, browserMutationMiddleware, async (req, res, next) => {
    const ownerId = getAuthenticatedUserId(req);
    if (!ownerId) {
      writeError(res, 401, 'Authenticated user session required');
      return;
    }
    const sessionId = req.get('x-luminicent-session-id');
    const sessionToken = req.get('x-luminicent-session-token');
    try {
      if (!getSessionRegistry(req) ||
          !await getSessionRegistry(req).verify(sessionId, sessionToken, ownerId)) {
        writeError(res, 404, 'Scan not found');
        return;
      }
    } catch (error) {
      if (error.code === 'PERSISTENCE_UNAVAILABLE') {
        writeError(res, 503, 'Persistent scan storage is unavailable');
        return;
      }
      next(error);
      return;
    }
    if (!getReportStore(req)) {
      try {
        await getSessionRegistry(req).delete(sessionId, sessionToken, ownerId);
      } catch (error) {
        logger.warn('Upload capability cleanup failed', {
          sessionId,
          code: error.code || error.name || 'UNKNOWN'
        });
      }
      writeError(res, 503, 'Persistent report storage is unavailable');
      return;
    }
    req.luminicentOwnerId = ownerId;
    req.luminicentSessionId = sessionId;
    req.luminicentSessionToken = sessionToken;
    next();
  }, (req, res, next) => {
    const parseUpload = uploadParser || ((request, response, callback) =>
      upload.single('file')(request, response, callback));
    parseUpload(req, res, (error) => {
      if (!error) {
        next();
        return;
      }

      const tooLarge = error.code === 'LIMIT_FILE_SIZE';
      logger.warn('Upload rejected', { code: tooLarge ? error.code : 'INVALID_UPLOAD' });
      writeError(
        res,
        tooLarge ? 413 : 400,
        tooLarge ? 'Upload exceeds the configured compressed upload limit' : 'Invalid upload'
      );
    });
  }, async (req, res) => {
    if (!req.file) {
      writeError(res, 400, 'No file uploaded');
      return;
    }

    const sessionId = req.luminicentSessionId;
    const sessionToken = req.luminicentSessionToken;
    const ownerId = req.luminicentOwnerId;
    const uploadPath = req.file.path;
    const orchestrator = req.orchestrator;
    let workspace;
    let staticReport = null;
    let persistedReport = null;
    let operationError;
    let errorMessage = 'Upload processing failed';
    let errorStatus = 500;
    let stage = 'request';
    const displayName = path.basename(req.file.originalname || 'ZIP upload')
      .replace(/[\u0000-\u001f\u007f]/g, '')
      .slice(0, 200) || 'ZIP upload';
    const requestController = new AbortController();
    const abortRequest = () => {
      if (requestController.signal.aborted) return;
      const error = Object.assign(new Error('Upload request was cancelled'), {
        code: 'ABORT_ERR'
      });
      requestController.abort(error);
    };
    const abortIfDisconnected = () => {
      if (!res.writableEnded) abortRequest();
    };
    req.once('aborted', abortRequest);
    res.once('close', abortIfDisconnected);

    try {
      if (!orchestrator) {
        throw new Error('Orchestrator unavailable');
      }

      stage = 'workspace';
      workspace = createWorkspace(canonicalUploadRoot);
      workspace.assertSafe();
      stage = 'extract';
      orchestrator.emitStatus(sessionId, {
        status: 'EXTRACTING',
        stage: 'extract',
        type: 'info',
        percent: 10,
        message: 'Extracting application package...'
      });

      try {
        await extractArchiveSafely(
          uploadPath,
          workspace.path,
          limits,
          () => {
            if (requestController.signal.aborted) {
              throw requestController.signal.reason;
            }
            workspace.assertSafe();
          }
        );
      } catch (error) {
        if (error.code === 'RESOURCE_LIMIT') {
          errorMessage = 'Archive exceeds resource limits';
          errorStatus = 413;
        } else if (error.code === 'INVALID_ARCHIVE') {
          errorMessage = 'Invalid or unsupported ZIP archive';
          errorStatus = 400;
        }
        throw error;
      }

      workspace.assertSafe();
      const repositoryRoot = resolveExtractedRepositoryRoot(workspace.path);
      stage = 'analysis';
      orchestrator.emitStatus(sessionId, {
        status: 'ANALYZING',
        stage: 'analysis',
        type: 'info',
        percent: 80,
        message: 'Running static security checks...'
      });
      staticReport = await analyzer(repositoryRoot, 'local-upload', null, {
        fs,
        logger,
        signal: requestController.signal,
        fetch: globalThis.fetch,
        now: () => new Date(),
        ...analyzerDependencies,
        staticOnly: true
      });
      if (!isValidStaticReport(staticReport)) {
        throw new Error('Static security analysis did not produce a valid report');
      }
      stage = 'complete';
      orchestrator.emitStatus(sessionId, {
        status: 'FINISHED',
        stage: 'finish',
        type: 'info',
        percent: 100,
        message: 'Static security analysis completed.'
      });
    } catch (error) {
      operationError = error;
      if (error.code === 'RESOURCE_LIMIT') {
        errorMessage = 'Archive exceeds resource limits';
        errorStatus = 413;
      } else if (error.code === 'INVALID_ARCHIVE') {
        errorMessage = 'Invalid or unsupported ZIP archive';
        errorStatus = 400;
      }
      logger.error('Upload processing failed', {
        sessionId,
        stage,
        code: error.code || error.name || 'UNKNOWN'
      });

    } finally {
      req.removeListener('aborted', abortRequest);
      res.removeListener('close', abortIfDisconnected);
      for (const [label, cleanup] of [
        ['extraction workspace', () => workspace?.cleanup()],
        ['uploaded archive', () => cleanupUpload(uploadPath, canonicalUploadRoot)]
      ]) {
        try {
          cleanup();
        } catch (cleanupError) {
          logger.error(`Upload ${label} cleanup failed`, {
            sessionId,
            code: cleanupError.code || cleanupError.name || 'UNKNOWN'
          });
          if (!operationError) {
            operationError = cleanupError;
            errorMessage = 'Upload processing failed';
          }
        }
      }
    }

    if (!operationError) {
      try {
        persistedReport = await getReportStore(req).create({
          ownerId,
          scanId: sessionId,
          source: 'upload',
          displayName,
          report: staticReport,
          integrity: createReportIntegrity(staticReport, {
            ownerId,
            scanId: sessionId,
            source: 'upload',
            displayName
          }, reportIntegrityKey)
        });
        if (!persistedReport || !verifyReportIntegrity(persistedReport.report, {
          ownerId,
          scanId: sessionId,
          source: 'upload',
          displayName: persistedReport.displayName
        }, persistedReport.integrity, reportIntegrityKey) ||
            !isValidStaticReport(persistedReport.report)) {
          throw Object.assign(new Error('Persisted report integrity verification failed'), {
            code: 'REPORT_INTEGRITY_FAILED'
          });
        }
        staticReport = persistedReport.report;
      } catch (error) {
        operationError = error;
        [errorStatus, errorMessage] = reportPersistenceFailure(error);
        if (error.code === 'REPORT_INTEGRITY_FAILED' && persistedReport?.id) {
          try {
            await getReportStore(req).delete(persistedReport.id, ownerId);
          } catch (cleanupError) {
            logger.warn('Invalid persisted upload report cleanup failed', {
              reportId: persistedReport.id,
              code: cleanupError.code || cleanupError.name || 'UNKNOWN'
            });
          }
        }
        logger.error('Upload report persistence failed', {
          sessionId,
          code: error.code || error.name || 'UNKNOWN'
        });
      }
    }

    if (operationError) {
      try {
        await getSessionRegistry(req).delete(sessionId, sessionToken, ownerId);
      } catch (error) {
        logger.error('Upload capability cleanup failed', {
          sessionId,
          code: error.code || error.name || 'UNKNOWN'
        });
      }
      try {
        orchestrator?.emitStatus(sessionId, {
          status: 'ERROR',
          stage: 'error',
          type: 'error',
          message: errorMessage,
          error: errorMessage
        });
      } catch (emitError) {
        logger.warn('Unable to emit upload failure status', {
          sessionId,
          code: emitError.code || emitError.name || 'UNKNOWN'
        });
      }
      writeError(res, errorStatus, errorMessage);
      return;
    }

    try {
      await getSessionRegistry(req).delete(sessionId, sessionToken, ownerId);
    } catch (error) {
      logger.error('Upload capability cleanup failed', {
        sessionId,
        code: error.code || error.name || 'UNKNOWN'
      });
    }
    res.status(200).json({
      success: true,
      sessionId,
      reportId: persistedReport.id,
      report: staticReport,
      message: 'Static analysis completed'
    });
  });

  router.post('/cleanup', browserMutationMiddleware, express.json(), async (req, res) => {
    const ownerId = req.luminicentOwnerId || getAuthenticatedUserId(req);
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)
      || Object.keys(body).some((key) => !['sessionId', 'sessionToken'].includes(key))) {
      return res.status(400).json({ error: 'Invalid cleanup request' });
    }
    const { sessionId, sessionToken } = body;
    if (!sessionId) {
      return res.status(400).json({ error: 'sessionId is required' });
    }
    try {
      if (!getSessionRegistry(req) ||
          !await getSessionRegistry(req).verify(sessionId, sessionToken, ownerId)) {
        return res.status(404).json({ error: 'Scan not found' });
      }
    } catch (error) {
      if (error.code === 'PERSISTENCE_UNAVAILABLE') {
        return res.status(503).json({ error: 'Persistent scan storage is unavailable' });
      }
      return next(error);
    }

    try {
      const executionEnabled = req.orchestrator?.isExecutionEnabled?.() === true;
      if (executionEnabled) await req.orchestrator.cleanup(sessionId);
      await getSessionRegistry(req).delete(sessionId, sessionToken, ownerId);
      res.json({
        success: true,
        sessionId,
        message: executionEnabled
          ? 'Simulation stopped'
          : 'Session revoked; project execution is disabled'
      });
    } catch (error) {
      logger.error('Cleanup request failed', {
        code: error.code || error.name || 'UNKNOWN'
      });
      const unavailable = error.code === 'PERSISTENCE_UNAVAILABLE';
      res.status(unavailable ? 503 : 500).json({
        error: unavailable ? 'Persistent scan storage is unavailable' : 'Cleanup failed'
      });
    }
  });

  const noStore = (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  };
  router.get('/reports', noStore, browserReadMiddleware, async (req, res) => {
    const ownerId = req.luminicentOwnerId || getAuthenticatedUserId(req);
    const store = getReportStore(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user session required' });
    if (!store) return res.status(503).json({ error: 'Persistent report storage is unavailable' });
    const allowedQuery = new Set(['limit', 'offset']);
    if (Object.keys(req.query).some((key) => !allowedQuery.has(key))) {
      return res.status(400).json({ error: 'Invalid report pagination' });
    }
    const parsePageValue = (value, fallback) => {
      if (value === undefined) return fallback;
      if (typeof value !== 'string' || !/^(0|[1-9]\d*)$/.test(value)) return null;
      const parsed = Number(value);
      return Number.isSafeInteger(parsed) ? parsed : null;
    };
    const limit = parsePageValue(req.query.limit, 20);
    const offset = parsePageValue(req.query.offset, 0);
    if (limit === null || limit < 1 || limit > 50 ||
        offset === null || offset > 10_000) {
      return res.status(400).json({ error: 'Invalid report pagination' });
    }
    try {
      return res.json(await store.list(ownerId, { limit, offset }));
    } catch (error) {
      const unavailable = error.code === 'PERSISTENCE_UNAVAILABLE';
      logger.warn('Report listing failed', { code: error.code || error.name || 'UNKNOWN' });
      return res.status(unavailable ? 503 : 500).json({
        error: unavailable ? 'Persistent report storage is unavailable' : 'Unable to list reports'
      });
    }
  });

  router.get('/reports/:reportId', noStore, browserReadMiddleware, async (req, res) => {
    const ownerId = req.luminicentOwnerId || getAuthenticatedUserId(req);
    const store = getReportStore(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user session required' });
    if (!store) return res.status(503).json({ error: 'Persistent report storage is unavailable' });
    try {
      const record = await store.get(req.params.reportId, ownerId);
      if (!record) return res.status(404).json({ error: 'Report not found' });
      if (!record.integrity) {
        logger.warn('Stored report predates integrity protection', {
          reportId: record.id
        });
        return res.status(409).json({
          error: 'This saved report predates integrity protection and must be rescanned'
        });
      }
      if (!verifyReportIntegrity(record.report, {
        ownerId,
        scanId: record.scanId,
        source: record.source,
        displayName: record.displayName
      }, record.integrity, reportIntegrityKey)) {
        logger.error('Stored report integrity verification failed', {
          reportId: record.id
        });
        return res.status(500).json({ error: 'Stored report failed integrity validation' });
      }
      if (!isValidStaticReport(record.report)) {
        logger.error('Stored report failed integrity validation', {
          reportId: record.id
        });
        return res.status(500).json({ error: 'Stored report failed integrity validation' });
      }
      const { id, report } = record;
      const metadata = {
        reportId: id,
        source: record.source,
        status: record.status,
        schemaVersion: record.schemaVersion,
        displayName: record.displayName,
        createdAt: record.createdAt,
        expiresAt: record.expiresAt
      };
      return res.json({ reportId: id, metadata, report });
    } catch (error) {
      const unavailable = error.code === 'PERSISTENCE_UNAVAILABLE';
      logger.error('Report retrieval failed', {
        reportId: req.params.reportId,
        code: error.code || error.name || 'UNKNOWN'
      });
      return res.status(unavailable ? 503 : 500).json({
        error: unavailable ? 'Persistent report storage is unavailable' : 'Unable to retrieve report'
      });
    }
  });

  router.delete('/reports/:reportId', noStore, browserMutationMiddleware, async (req, res) => {
    const ownerId = req.luminicentOwnerId || getAuthenticatedUserId(req);
    const store = getReportStore(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user session required' });
    if (!store) return res.status(503).json({ error: 'Persistent report storage is unavailable' });
    try {
      const deleted = await store.delete(req.params.reportId, ownerId);
      if (!deleted) return res.status(404).json({ error: 'Report not found' });
      return res.json({ success: true, reportId: req.params.reportId });
    } catch (error) {
      const unavailable = error.code === 'PERSISTENCE_UNAVAILABLE';
      logger.error('Report deletion failed', {
        reportId: req.params.reportId,
        code: error.code || error.name || 'UNKNOWN'
      });
      return res.status(unavailable ? 503 : 500).json({
        error: unavailable ? 'Persistent report storage is unavailable' : 'Unable to delete report'
      });
    }
  });

  return router;
};

const router = createUploadRouter();
export default router;
