import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import {
  BENCHMARK_VERSION,
  runBenchmark,
  validateBenchmarkReport
} from '../benchmarks/js-ts/runner.js';

export function parseArgs(args) {
  const options = { failOnMismatch: false, jsonOut: null };
  let jsonOutSeen = false;
  let failOnMismatchSeen = false;
  let verifyReproducibilitySeen = false;
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === '--json-out') {
      if (jsonOutSeen) {
        throw new Error('--json-out may only be specified once');
      }
      jsonOutSeen = true;
      const destination = args[index + 1];
      if (!destination || destination.startsWith('--')) {
        throw new Error('--json-out requires a file path');
      }
      options.jsonOut = path.resolve(destination);
      index += 1;
    } else if (args[index] === '--fail-on-mismatch') {
      if (failOnMismatchSeen) {
        throw new Error('--fail-on-mismatch may only be specified once');
      }
      failOnMismatchSeen = true;
      options.failOnMismatch = true;
    } else if (args[index] === '--verify-reproducibility') {
      if (verifyReproducibilitySeen) {
        throw new Error('--verify-reproducibility may only be specified once');
      }
      verifyReproducibilitySeen = true;
      options.verifyReproducibility = true;
    } else if (args[index] === '--help' || args[index] === '-h') {
      if (args.length !== 1) {
        throw new Error('help cannot be combined with other options');
      }
      options.help = true;
    } else {
      throw new Error(`Unknown option: ${args[index]}`);
    }
  }
  return options;
}

export function getDefaultJsonPath() {
  return path.join(
    os.tmpdir(),
    `luminicent-js-ts-benchmark-${BENCHMARK_VERSION}.json`
  );
}

export function serializeBenchmarkReport(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export class AtomicReportWriteError extends Error {
  constructor(stage, destination, cause) {
    super(`Atomic benchmark report write failed during ${stage}: ${cause?.message || String(cause)} (destination: ${destination})`);
    this.name = 'AtomicReportWriteError';
    this.stage = stage;
    this.destination = destination;
    this.cause = cause;
  }
}

export function validateReportDestination(destination, fsImpl = fs) {
  let stats;
  try {
    stats = fsImpl.lstatSync(destination);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw new AtomicReportWriteError('destination validation', destination, error);
  }
  if (stats.isDirectory()) {
    throw new AtomicReportWriteError(
      'destination validation',
      destination,
      new Error('destination is a directory')
    );
  }
  if (stats.isSymbolicLink()) {
    throw new AtomicReportWriteError(
      'destination validation',
      destination,
      new Error('destination is a symbolic link or junction/reparse point')
    );
  }
}

export function writeReportAtomically(destination, serializedReport, options = {}) {
  const fsImpl = options.fsImpl || fs;
  const tempNameFactory = options.tempNameFactory;
  validateReportDestination(destination, fsImpl);

  const parentDirectory = path.dirname(destination);
  try {
    fsImpl.mkdirSync(parentDirectory, { recursive: true });
  } catch (error) {
    throw new AtomicReportWriteError('parent directory creation', destination, error);
  }

  let tempPath = null;
  let fd = null;
  let closed = false;
  try {
    for (let attempt = 0; attempt < 32; attempt += 1) {
      const unique = tempNameFactory
        ? tempNameFactory(attempt)
        : randomBytes(12).toString('hex');
      tempPath = path.join(
        parentDirectory,
        `.${path.basename(destination)}.${process.pid}.${unique}.tmp`
      );
      try {
        fd = fsImpl.openSync(tempPath, 'wx', 0o600);
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') {
          throw new AtomicReportWriteError('temporary-file creation', destination, error);
        }
        tempPath = null;
      }
    }
    if (tempPath === null || fd === null) {
      throw new AtomicReportWriteError(
        'temporary-file creation',
        destination,
        new Error('could not allocate a unique temporary file')
      );
    }

    try {
      fsImpl.writeFileSync(fd, serializedReport, 'utf8');
      fsImpl.fsyncSync(fd);
    } catch (error) {
      throw new AtomicReportWriteError('temporary-file writing', destination, error);
    }

    try {
      fsImpl.closeSync(fd);
      fd = null;
      closed = true;
    } catch (error) {
      throw new AtomicReportWriteError('temporary-file close', destination, error);
    }

    try {
      fsImpl.renameSync(tempPath, destination);
      tempPath = null;
    } catch (error) {
      throw new AtomicReportWriteError('destination replacement', destination, error);
    }
  } finally {
    if (!closed && fd !== null) {
      try {
        fsImpl.closeSync(fd);
      } catch {}
    }
    if (tempPath !== null) {
      try {
        fsImpl.unlinkSync(tempPath);
      } catch (error) {
        if (error?.code !== 'ENOENT') {
          // The destination write helper has already selected the primary error.
        }
      }
    }
  }
}

function printHelp(stdout = console.log) {
  stdout([
    'Usage: node scripts/run-js-ts-benchmark.js [--json-out <path>] [--fail-on-mismatch] [--verify-reproducibility]',
    '',
    'Runs the checked-in JavaScript/TypeScript benchmark against analyzeProduction.',
    'Network access is disabled. JSON defaults to a versioned file in the OS temp directory.'
  ].join('\n'));
}

function printSummary(report, jsonPath, stdout = console.log) {
  stdout(`Luminicent JS/TS benchmark ${report.benchmark.version}: ${report.caseCount} cases`);
  for (const [category, outcomes] of Object.entries(report.categoryOutcomeCounts)) {
    const breakdown = Object.entries(outcomes)
      .map(([outcome, count]) => `${outcome}=${count}`)
      .join(', ');
    stdout(`  ${category}: ${breakdown}`);
  }
  const caseMetrics = report.metrics.caseLevel;
  const findingMetrics = report.metrics.findingLevel;
  stdout(
    `Case metrics: TP=${caseMetrics.truePositives} TN=${caseMetrics.trueNegatives} ` +
    `FP=${caseMetrics.falsePositives} FN=${caseMetrics.falseNegatives} ` +
    `precision=${caseMetrics.precision ?? 'unavailable'}(${caseMetrics.denominators.precision}) ` +
    `recall=${caseMetrics.recall ?? 'unavailable'}(${caseMetrics.denominators.recall})`
  );
  stdout(
    `Finding metrics: TP=${findingMetrics.truePositives} FP=${findingMetrics.falsePositives} ` +
    `FN=${findingMetrics.falseNegatives} precision=${findingMetrics.precision ?? 'unavailable'} ` +
    `recall=${findingMetrics.recall ?? 'unavailable'} ` +
    `denominators=${findingMetrics.denominators.precision}/${findingMetrics.denominators.recall}`
  );
  const detectionEvidence = report.metrics.detectionEvidence;
  stdout(
    `Verified sinks: expected=${detectionEvidence.verifiedExpectedSinks} ` +
    `identity-unverified-expectations=${detectionEvidence.identityUnverifiedExpectations} ` +
    `matched=${detectionEvidence.matchedDetections} missing=${detectionEvidence.missingDetections} ` +
    `identity-unverified-findings=${detectionEvidence.identityUnverifiedFindings}`
  );
  stdout(
    `Matched evidence: complete=${detectionEvidence.evidenceCompleteDetections} ` +
    `incomplete=${detectionEvidence.evidenceIncompleteDetections} ` +
    `denominator=${detectionEvidence.evidenceCompletenessDenominator}`
  );
  const evidence = report.metrics.evidenceCompleteness;
  stdout(
    `Evidence completeness: ${evidence.complete}/${evidence.expected} ` +
    `rate=${evidence.rate ?? 'unavailable'}`
  );
  stdout(
    `Analysis: complete=${report.metrics.analysis.completedSupportedCases}/` +
    `${report.metrics.analysis.supportedCaseCount} ` +
    `partial=${report.metrics.analysis.partialCases} ` +
    `failed=${report.metrics.analysis.statusCounts.failed} ` +
    `skipped=${report.metrics.analysis.statusCounts.skipped} ` +
    `unsupported-checks=${report.metrics.analysis.statusCounts.unsupported} ` +
    `unsupported-labels=${report.metrics.analysis.unsupportedCaseCount}`
  );
  const partialFindings = report.metrics.analysis.partialFindingLevel;
  stdout(
    `Partial-case findings (excluded from accuracy): TP=${partialFindings.truePositives} ` +
    `FP=${partialFindings.falsePositives} FN=${partialFindings.falseNegatives}`
  );
  stdout(`Expectation mismatches: ${report.mismatchCount}`);
  stdout(`JSON report: ${jsonPath}`);
}

export async function runCli(args, dependencies = {}) {
  let parsedArgs;
  try {
    parsedArgs = parseArgs(args);
  } catch (error) {
    (dependencies.stderr || console.error)(error.message);
    return 2;
  }
  if (parsedArgs.help) {
    printHelp(dependencies.stdout || console.log);
    return 0;
  }

  const jsonPath = parsedArgs.jsonOut || getDefaultJsonPath();
  const runBenchmarkFn = dependencies.runBenchmarkFn || runBenchmark;
  const validateBenchmarkReportFn =
    dependencies.validateBenchmarkReportFn || validateBenchmarkReport;
  const fsImpl = dependencies.fsImpl || fs;
  let report;
  let serializedReport;
  let reproducibilityHash = null;
  let reproducibilitySecondHash = null;

  if (parsedArgs.verifyReproducibility) {
    let firstReport;
    let firstSerialized;
    try {
      firstReport = await runBenchmarkFn();
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Reproducibility verification failed: benchmark execution failed on run 1 of 2: ${error.message}. No report destination was produced or replaced.`
      );
      return 1;
    }
    try {
      const validation = validateBenchmarkReportFn(firstReport);
      if (!validation.valid) {
        const details = validation.errors
          .map((item) => `${item.code} at ${item.path}`)
          .join('; ');
        (dependencies.stderr || console.error)(
          `Reproducibility verification failed: report validation failed on run 1 of 2: ${details}. No report destination was produced or replaced.`
        );
        return 1;
      }
      firstSerialized = serializeBenchmarkReport(firstReport);
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Reproducibility verification failed: report validation failed on run 1 of 2: ${error.message}. No report destination was produced or replaced.`
      );
      return 1;
    }

    let secondReport;
    let secondSerialized;
    try {
      secondReport = await runBenchmarkFn();
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Reproducibility verification failed: benchmark execution failed on run 2 of 2: ${error.message}. No report destination was produced or replaced.`
      );
      return 1;
    }
    try {
      const validation = validateBenchmarkReportFn(secondReport);
      if (!validation.valid) {
        const details = validation.errors
          .map((item) => `${item.code} at ${item.path}`)
          .join('; ');
        (dependencies.stderr || console.error)(
          `Reproducibility verification failed: report validation failed on run 2 of 2: ${details}. No report destination was produced or replaced.`
        );
        return 1;
      }
      secondSerialized = serializeBenchmarkReport(secondReport);
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Reproducibility verification failed: report validation failed on run 2 of 2: ${error.message}. No report destination was produced or replaced.`
      );
      return 1;
    }

    if (firstSerialized !== secondSerialized) {
      (dependencies.stderr || console.error)(
        'Reproducibility verification failed: complete serialized report bytes differ. No report destination was produced or replaced.'
      );
      return 1;
    }
    report = firstReport;
    serializedReport = firstSerialized;
    reproducibilityHash = createHash('sha256')
      .update(firstSerialized, 'utf8')
      .digest('hex');
    reproducibilitySecondHash = createHash('sha256')
      .update(secondSerialized, 'utf8')
      .digest('hex');
  } else {
    try {
      report = await runBenchmarkFn();
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Benchmark failed: ${error.message}. The existing destination was not produced or replaced by this run.`
      );
      return 1;
    }

    try {
      const validation = validateBenchmarkReportFn(report);
      if (!validation.valid) {
        const details = validation.errors
          .map((item) => `${item.code} at ${item.path}`)
          .join('; ');
        (dependencies.stderr || console.error)(
          `Benchmark failed: report validation failed: ${details}. The existing destination was not produced or replaced by this run.`
        );
        return 1;
      }
      serializedReport = serializeBenchmarkReport(report);
    } catch (error) {
      (dependencies.stderr || console.error)(
        `Benchmark failed: report validation or serialization failed: ${error.message}. The existing destination was not produced or replaced by this run.`
      );
      return 1;
    }
  }

  try {
    writeReportAtomically(jsonPath, serializedReport, {
      fsImpl,
      tempNameFactory: dependencies.tempNameFactory
    });
  } catch (error) {
    (dependencies.stderr || console.error)(
      `Benchmark failed: ${error.message}. Existing destination contents were preserved where the filesystem replacement guarantees allowed.`
    );
    return 1;
  }

  printSummary(report, jsonPath, dependencies.stdout || console.log);
  if (parsedArgs.verifyReproducibility) {
    (dependencies.stdout || console.log)(
      `Reproducibility verification passed: complete serialized report bytes matched (run 1 SHA-256: ${reproducibilityHash}; run 2 SHA-256: ${reproducibilitySecondHash}); report written successfully.`
    );
  }
  if (report.mismatchCount > 0) {
    if (parsedArgs.failOnMismatch) {
      (dependencies.stdout || console.log)(
        `Benchmark completed and report was written successfully; ${report.mismatchCount} expectation mismatch(es) remain. --fail-on-mismatch is enabled, so exit 1.`
      );
      return 1;
    }
    (dependencies.stdout || console.log)(
      `Benchmark completed with ${report.mismatchCount} expectation mismatch(es); --fail-on-mismatch is not enabled, so exit 0.`
    );
  }
  return 0;
}

async function main() {
  const exitCode = await runCli(process.argv.slice(2));
  if (exitCode !== 0) process.exitCode = exitCode;
}

if (process.argv[1] &&
    pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  await main();
}
