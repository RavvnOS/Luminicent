import fs from 'node:fs';
import path from 'node:path';
import semver from 'semver';
import { readProjectFile } from './projectFileReader.js';

const OSV_QUERY_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULNERABILITY_URL = 'https://api.osv.dev/v1/vulns/';
const MAX_LOCKFILE_BYTES = 10 * 1024 * 1024;
const MAX_PACKAGES = 1000;
const MAX_BATCH_SIZE = 100;
const MAX_ADVISORIES = 500;
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const MAX_INVENTORY_ENTRIES = 10000;
const MAX_INVENTORY_DEPTH = 32;
const MAX_TOTAL_DEPENDENCY_FILE_BYTES = 50 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10000;
const ANALYSIS_TIMEOUT_MS = 30000;

const NPM_SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const PYTHON_PEP440_PATTERN = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-._]?(a|b|c|rc|alpha|beta|preview|pre)[-._]?(\d+)?)?(?:[-._]?(post|rev|r)[-._]?(\d+)?)?(?:[-._]?(dev)[-._]?(\d+)?)?(?:\+([0-9a-zA-Z._-]+))?$/i;
const hasInvalidNumericSemVerPrerelease = (version) => {
  const publicVersion = version.split('+', 1)[0];
  const separator = publicVersion.indexOf('-');
  if (separator < 0) return false;
  return publicVersion.slice(separator + 1).split('.').some((identifier) =>
    /^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith('0')
  );
};

const NPM_FILES = new Set(['package.json', 'package-lock.json', 'npm-shrinkwrap.json']);
const PYTHON_LOCKFILES = new Set(['poetry.lock', 'Pipfile.lock', 'uv.lock']);
const PYTHON_MANIFESTS = new Set(['pyproject.toml', 'Pipfile']);
const isRequirementsTxt = (name) =>
  name === 'requirements.txt' ||
  /^requirements(?:-[^/]+|\.[^/]+)?\.txt$/i.test(name) ||
  name === 'requirements-dev.txt' ||
  name === 'requirements-prod.txt';

const IGNORED_DIRECTORIES = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__']);

const matchesUnsupportedManifest = (name) =>
  name === 'go.mod' || name === 'go.sum' ? 'Go'
    : name === 'Cargo.toml' || name === 'Cargo.lock' ? 'Rust'
      : name === 'setup.py' || name === 'setup.cfg' ? 'Python'
        : name === 'pom.xml' ? 'Maven'
          : ['gradle.lockfile', 'build.gradle', 'build.gradle.kts'].includes(name) ? 'Gradle'
            : name === 'Gemfile' || name === 'Gemfile.lock' ? 'Ruby'
              : name === 'composer.json' || name === 'composer.lock' ? 'PHP'
                : null;

const failure = (reason, metadata = {}) => ({
  status: 'failed',
  findings: [],
  metadata: { status: 'failed', reason, ...metadata }
});

const isContainedPath = (rootPath, candidatePath) => {
  const relativePath = path.relative(rootPath, candidatePath);
  return relativePath === '' ||
    (relativePath !== '..' && !relativePath.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(relativePath));
};

const readBoundedFile = (fileSystem, filePath, rootPath) => {
  return readProjectFile(fileSystem, filePath, {
    maxBytes: MAX_LOCKFILE_BYTES,
    rootPath
  }).content;
};

const discoverDependencyFiles = (fileSystem, projectRoot) => {
  let requestedRootStat;
  try {
    requestedRootStat = fileSystem.lstatSync(projectRoot);
  } catch {
    return {
      rootPath: projectRoot,
      files: [],
      unsupportedFormats: [],
      incompleteReason: 'dependency_inventory_incomplete',
      skippedSymlinkCount: 0
    };
  }
  if (!requestedRootStat.isDirectory() || requestedRootStat.isSymbolicLink()) {
    return {
      rootPath: projectRoot,
      files: [],
      unsupportedFormats: [],
      incompleteReason: requestedRootStat.isSymbolicLink()
        ? 'dependency_symlink_skipped'
        : 'dependency_inventory_incomplete',
      skippedSymlinkCount: requestedRootStat.isSymbolicLink() ? 1 : 0
    };
  }
  let rootPath;
  try {
    rootPath = fileSystem.realpathSync(projectRoot);
  } catch {
    return {
      rootPath: projectRoot,
      files: [],
      unsupportedFormats: [],
      incompleteReason: 'dependency_inventory_incomplete',
      skippedSymlinkCount: 0
    };
  }
  const rootStat = fileSystem.lstatSync(rootPath);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    return {
      rootPath,
      files: [],
      unsupportedFormats: [],
      incompleteReason: 'dependency_inventory_incomplete',
      skippedSymlinkCount: 0
    };
  }

  const files = [];
  const unsupportedFormats = new Set();
  const pending = [{ fullPath: rootPath, relativePath: '', depth: 0 }];
  let entriesVisited = 0;
  let totalFileBytes = 0;
  let skippedSymlinkCount = 0;
  let incompleteReason = null;

  while (pending.length > 0 && !incompleteReason) {
    const current = pending.pop();
    try {
      const currentStat = fileSystem.lstatSync(current.fullPath);
      const currentCanonicalPath = fileSystem.realpathSync(current.fullPath);
      if (!currentStat.isDirectory() || currentStat.isSymbolicLink() ||
          currentCanonicalPath !== current.fullPath ||
          !isContainedPath(rootPath, currentCanonicalPath)) {
        incompleteReason = currentStat.isSymbolicLink()
          ? 'dependency_symlink_skipped'
          : 'dependency_inventory_incomplete';
        if (currentStat.isSymbolicLink()) skippedSymlinkCount += 1;
        break;
      }
    } catch {
      incompleteReason = 'dependency_inventory_incomplete';
      break;
    }
    let entries;
    try {
      entries = fileSystem.readdirSync(current.fullPath, { withFileTypes: true });
    } catch {
      incompleteReason = 'dependency_inventory_incomplete';
      break;
    }
    for (const entry of entries) {
      entriesVisited += 1;
      if (entriesVisited > MAX_INVENTORY_ENTRIES) {
        incompleteReason = 'dependency_entry_limit_exceeded';
        break;
      }

      const fullPath = path.join(current.fullPath, entry.name);
      const relativePath = current.relativePath
        ? path.join(current.relativePath, entry.name)
        : entry.name;
      if (!isContainedPath(rootPath, fullPath)) {
        incompleteReason = 'dependency_inventory_incomplete';
        break;
      }
      if (entry.isSymbolicLink()) {
        skippedSymlinkCount += 1;
        incompleteReason = 'dependency_symlink_skipped';
        break;
      }
      if (entry.isDirectory()) {
        if (IGNORED_DIRECTORIES.has(entry.name)) continue;
        let directoryStat;
        try {
          directoryStat = fileSystem.lstatSync(fullPath);
        } catch {
          incompleteReason = 'dependency_inventory_incomplete';
          break;
        }
        if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) {
          if (directoryStat.isSymbolicLink()) {
            skippedSymlinkCount += 1;
            incompleteReason = 'dependency_symlink_skipped';
          } else {
            incompleteReason = 'dependency_inventory_incomplete';
          }
          break;
        }
        if (current.depth >= MAX_INVENTORY_DEPTH) {
          incompleteReason = 'dependency_depth_limit_exceeded';
          break;
        }
        pending.push({
          fullPath,
          relativePath,
          depth: current.depth + 1
        });
        continue;
      }

      const npmFile = NPM_FILES.has(entry.name);
      const pythonLock = PYTHON_LOCKFILES.has(entry.name);
      const pythonManifest = PYTHON_MANIFESTS.has(entry.name);
      const pythonReq = isRequirementsTxt(entry.name);
      const isPython = pythonLock || pythonManifest || pythonReq;
      const unsupportedEcosystem = matchesUnsupportedManifest(entry.name);
      if (!npmFile && !isPython && !unsupportedEcosystem) continue;

      let stat;
      try {
        stat = fileSystem.lstatSync(fullPath);
      } catch {
        incompleteReason = 'dependency_inventory_incomplete';
        break;
      }
      if (!stat.isFile() || stat.isSymbolicLink()) {
        skippedSymlinkCount += stat.isSymbolicLink() ? 1 : 0;
        incompleteReason = stat.isSymbolicLink()
          ? 'dependency_symlink_skipped'
          : 'dependency_inventory_incomplete';
        break;
      }
      totalFileBytes += stat.size;
      if (stat.size > MAX_LOCKFILE_BYTES ||
          totalFileBytes > MAX_TOTAL_DEPENDENCY_FILE_BYTES) {
        incompleteReason = stat.size > MAX_LOCKFILE_BYTES
          ? 'lockfile_exceeds_size_limit'
          : 'dependency_total_size_limit_exceeded';
        break;
      }
      files.push({
        fullPath,
        relativePath: relativePath.replace(/\\/g, '/'),
        directory: current.relativePath.replace(/\\/g, '/'),
        name: entry.name,
        kind: npmFile ? 'npm' : isPython ? 'python' : 'unsupported'
      });
      if (unsupportedEcosystem) unsupportedFormats.add(unsupportedEcosystem);
    }
  }

  return {
    rootPath,
    files,
    unsupportedFormats: [...unsupportedFormats].sort(),
    incompleteReason,
    skippedSymlinkCount,
    entriesVisited,
    totalFileBytes
  };
};

const packageNameFromLockPath = (lockPath) => {
  if (typeof lockPath !== 'string' || lockPath.includes('\\') ||
      lockPath.startsWith('/') || lockPath.split('/').includes('..')) {
    throw new Error('Invalid npm lockfile package path');
  }
  const marker = 'node_modules/';
  const markerIndex = lockPath.lastIndexOf(marker);
  if (markerIndex < 0) return null;
  const packagePath = lockPath.slice(markerIndex + marker.length);
  const parts = packagePath.split('/');
  if (parts[0]?.startsWith('@')) {
    if (parts.length < 2 || !parts[1]) throw new Error('Invalid scoped npm package path');
    return `${parts[0]}/${parts[1]}`;
  }
  if (!parts[0]) throw new Error('Invalid npm package path');
  return parts[0];
};

export const normalizePyPiName = (name) => {
  if (typeof name !== 'string') return '';
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
};

const addPackage = (packages, name, version, direct, ecosystem = 'npm', manifest = null) => {
  if (typeof name !== 'string' || !name.trim() ||
      typeof version !== 'string' || !version.trim()) {
    const error = new Error(`${ecosystem === 'PyPI' ? 'Python' : 'npm'} lockfile contains a dependency without a known version`);
    error.dependencyCounts = {
      discoveredCount: packages.size + 1,
      resolvedCount: packages.size,
      unresolvedCount: 1
    };
    throw error;
  }
  const rawName = name.trim();
  const rawVersion = version.trim();
  if (/[\u0000-\u001f\u007f]/.test(rawName + rawVersion)) {
    throw new Error(`${ecosystem === 'PyPI' ? 'Python' : 'npm'} lockfile contains invalid dependency metadata`);
  }

  let normalizedName = rawName;
  let normalizedVersion = rawVersion;

  if (ecosystem === 'npm') {
    if (!/^(@[^/@\s]+\/)?[^/@\s]+$/.test(normalizedName) ||
        !NPM_SEMVER_PATTERN.test(normalizedVersion) ||
        hasInvalidNumericSemVerPrerelease(normalizedVersion)) {
        const error = new Error('npm lockfile contains a dependency with an unsupported identity or version');
        if (typeof rawName === 'string' && rawName.trim()) {
          error.dependencyCounts = {
            discoveredCount: packages.size + 1,
            resolvedCount: packages.size,
            unresolvedCount: 1
          };
        }
        throw error;
    }
  } else if (ecosystem === 'PyPI') {
    normalizedName = normalizePyPiName(rawName);
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$/.test(rawName) ||
        !PYTHON_PEP440_PATTERN.test(normalizedVersion)) {
      throw new Error('Python lockfile contains a dependency with an unsupported identity or version');
    }
  } else {
    throw new Error(`Unsupported ecosystem: ${ecosystem}`);
  }

  const key = `${ecosystem}\u0000${normalizedName}\u0000${normalizedVersion}`;
  const existing = packages.get(key);
  if (existing) {
    existing.direct ||= direct;
    if (manifest && !existing.manifests.includes(manifest)) {
      existing.manifests.push(manifest);
    }
    return;
  }
  packages.set(key, {
    ecosystem,
    name: normalizedName,
    rawName,
    version: normalizedVersion,
    direct,
    manifests: manifest ? [manifest] : []
  });
  if (packages.size > MAX_PACKAGES) {
    const error = new Error(`${ecosystem === 'PyPI' ? 'Python' : 'npm'} lockfile dependency count exceeds its limit`);
    error.code = 'DEPENDENCY_PACKAGE_LIMIT';
    throw error;
  }
};

const parseV1Dependencies = (dependencies, packages) => {
  const pending = [{ dependencies, direct: true, depth: 0 }];
  while (pending.length > 0) {
    const current = pending.pop();
    if (current.dependencies === undefined) continue;
    if (!current.dependencies || typeof current.dependencies !== 'object' ||
        Array.isArray(current.dependencies)) {
      throw new Error('Invalid npm lockfile dependency tree');
    }
    if (current.depth > 64) {
      throw new Error('npm lockfile dependency nesting exceeds its limit');
    }
    for (const [name, record] of Object.entries(current.dependencies)) {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error('Invalid npm lockfile dependency record');
      }
      if (record.link !== true) addPackage(packages, name, record.version, current.direct, 'npm');
      if (record.dependencies !== undefined) {
        pending.push({
          dependencies: record.dependencies,
          direct: false,
          depth: current.depth + 1
        });
      }
    }
  }
};

const parseNpmLockfile = (lockfile, additionalDirectNames = []) => {
  if (!lockfile || typeof lockfile !== 'object' || Array.isArray(lockfile)) {
    throw new Error('Invalid npm lockfile');
  }
  const packages = new Map();
  if (lockfile.lockfileVersion === 1) {
    parseV1Dependencies(lockfile.dependencies, packages);
    const directNames = new Set(Object.keys(lockfile.dependencies || {}));
    const allDirectNames = new Set([...directNames, ...additionalDirectNames]);
    for (const dependency of packages.values()) {
      if (allDirectNames.has(dependency.name)) dependency.direct = true;
    }
    for (const name of directNames) {
      if (![...packages.values()].some((dependency) =>
        dependency.direct && dependency.name === name
      )) {
        throw new Error('npm lockfile is missing a direct dependency record');
      }
    }
    return {
      packages: [...packages.values()],
      directNames,
      allDirectNames,
      packageRecords: {}
    };
  }
  if (lockfile.lockfileVersion !== 2 && lockfile.lockfileVersion !== 3) {
    throw new Error('Unsupported or missing npm lockfile version');
  }
  if (!lockfile.packages || typeof lockfile.packages !== 'object' ||
      Array.isArray(lockfile.packages) ||
      !lockfile.packages[''] || typeof lockfile.packages[''] !== 'object' ||
      Array.isArray(lockfile.packages[''])) {
    throw new Error('npm lockfile is missing its root package metadata');
  }

  const root = lockfile.packages[''];
  const directNames = new Set([
    ...Object.keys(root.dependencies || {}),
    ...Object.keys(root.devDependencies || {}),
    ...Object.keys(root.optionalDependencies || {}),
    ...Object.keys(root.peerDependencies || {})
  ]);
  const allDirectNames = new Set([...directNames, ...additionalDirectNames]);
  if ([root.dependencies, root.devDependencies, root.optionalDependencies, root.peerDependencies]
    .some((value) => value !== undefined &&
      (!value || typeof value !== 'object' || Array.isArray(value)))) {
    throw new Error('npm lockfile contains invalid root dependency metadata');
  }

  const installedDirectNames = new Set();
  for (const [lockPath, record] of Object.entries(lockfile.packages)) {
    if (!lockPath) continue;
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      throw new Error('Invalid npm lockfile package record');
    }
    const lockName = packageNameFromLockPath(lockPath);
    if (record.link === true) {
      if (lockName && directNames.has(lockName)) installedDirectNames.add(lockName);
      continue;
    }
    if (!lockName) continue;
    if (record.name !== undefined && typeof record.name !== 'string') {
      throw new Error('npm lockfile contains an invalid package name');
    }
    addPackage(packages, record.name || lockName, record.version, allDirectNames.has(lockName), 'npm');
    if (directNames.has(lockName)) installedDirectNames.add(lockName);
  }

  if (packages.size > 0 && directNames.size === 0) {
    throw new Error('npm lockfile is missing direct dependency metadata');
  }
  for (const name of directNames) {
    if (!installedDirectNames.has(name)) {
      throw new Error('npm lockfile is missing a direct dependency record');
    }
  }
  return {
    packages: [...packages.values()],
    directNames,
    allDirectNames,
    packageRecords: lockfile.packages
  };
};

const readPackageManifest = (fileSystem, projectRoot, manifestPath) => {
  const manifest = JSON.parse(readBoundedFile(fileSystem, manifestPath, projectRoot));
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Invalid npm package manifest');
  }
  const manifestDirectNames = new Set();
  const directDeclarations = [];
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const dependencyMap = manifest[key];
    if (dependencyMap === undefined) continue;
    if (!dependencyMap || typeof dependencyMap !== 'object' || Array.isArray(dependencyMap)) {
      throw new Error('Invalid npm package manifest dependency metadata');
    }
    for (const [name, versionRange] of Object.entries(dependencyMap)) {
      if (typeof versionRange !== 'string' || !versionRange.trim()) {
        throw new Error('Invalid npm package manifest dependency range');
      }
      manifestDirectNames.add(name);
      directDeclarations.push({ name, range: versionRange });
    }
  }
  return { manifest, directNames: manifestDirectNames, directDeclarations };
};

const findNpmLockRecord = (lockfile, packageName, relativeDirectory = '') => {
  if (lockfile.lockfileVersion === 1) {
    return lockfile.dependencies?.[packageName] || null;
  }
  if (!lockfile.packages || typeof lockfile.packages !== 'object') return null;

  let directory = relativeDirectory;
  while (true) {
    const lockPath = `${directory ? `${directory}/` : ''}node_modules/${packageName}`;
    const record = lockfile.packages[lockPath];
    if (record) {
      if (record.link === true && typeof record.resolved === 'string') {
        return lockfile.packages[record.resolved] || record;
      }
      return record;
    }
    if (!directory) return null;
    const separator = directory.lastIndexOf('/');
    directory = separator < 0 ? '' : directory.slice(0, separator);
  }
};

const validateNpmDirectRanges = (
  directDeclarations,
  manifestPath,
  lockfile,
  relativeDirectory = ''
) => {
  const unresolvedRanges = [];
  for (const declaration of directDeclarations) {
    const range = declaration.range.trim();
    const alias = range.match(
      /^npm:((?:@[^/@\s]+\/)?[^/@\s]+)@(.+)$/
    );
    const semanticRange = alias ? alias[2] : range;
    const validRange = semver.validRange(semanticRange);
    if (validRange === null) {
      unresolvedRanges.push({
        name: declaration.name,
        range,
        ecosystem: 'npm',
        manifest: manifestPath
      });
      continue;
    }
    const lockRecord = findNpmLockRecord(lockfile, declaration.name, relativeDirectory);
    if (!lockRecord || typeof lockRecord.version !== 'string') {
      throw new Error('npm lockfile is missing a direct dependency version');
    }
    if (alias && lockRecord.name && lockRecord.name !== alias[1]) {
      throw new Error('npm alias target and lockfile package names are inconsistent');
    }
    if (!semver.satisfies(lockRecord.version, validRange)) {
      throw new Error('npm manifest and lockfile versions are inconsistent');
    }
  }
  return unresolvedRanges;
};

const validatePackageManifest = (
  fileSystem,
  projectRoot,
  lockDirectNames,
  manifestPath,
  lockfile,
  manifestRelativePath
) => {
  const selectedManifestPath = manifestPath || path.join(projectRoot, 'package.json');
  if (!fileSystem.existsSync(selectedManifestPath)) return null;
  const { manifest, directNames: manifestDirectNames, directDeclarations } = readPackageManifest(
    fileSystem,
    projectRoot,
    selectedManifestPath
  );
  if (manifestDirectNames.size !== lockDirectNames.size ||
      [...manifestDirectNames].some((name) => !lockDirectNames.has(name))) {
    throw new Error('npm manifest and lockfile direct dependencies are inconsistent');
  }
  return validateNpmDirectRanges(
    directDeclarations,
    manifestRelativePath,
    lockfile
  );
};

const workspacePatterns = (manifest) => {
  if (!Object.hasOwn(manifest, 'workspaces')) return [];
  let workspaces;
  if (Array.isArray(manifest.workspaces)) {
    workspaces = manifest.workspaces;
  } else if (manifest.workspaces && typeof manifest.workspaces === 'object' &&
      !Array.isArray(manifest.workspaces)) {
    workspaces = manifest.workspaces.packages;
  }
  if (!Array.isArray(workspaces) ||
      workspaces.some((pattern) => typeof pattern !== 'string' || !pattern.trim())) {
    throw new Error('npm workspace declaration is invalid');
  }
  return workspaces;
};

const workspacePatternRegex = (pattern) => {
  const normalized = pattern.replace(/\\/g, '/').replace(/^\.\/+/, '');
  if (!normalized || normalized.startsWith('/') || normalized.split('/').includes('..')) {
    throw new Error('npm workspace declaration is invalid');
  }
  const wildcard = normalized
    .replace(/\*\*/g, '\u0000')
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/]*')
    .replace(/\u0000/g, '.*');
  return new RegExp(`^${wildcard}/?$`);
};

const isDeclaredWorkspace = (patterns, relativeDirectory) => {
  let included = false;
  for (const pattern of patterns) {
    const excluded = pattern.startsWith('!');
    const candidate = excluded ? pattern.slice(1) : pattern;
    if (workspacePatternRegex(candidate).test(relativeDirectory)) {
      included = !excluded;
    }
  }
  return included;
};

const normalizedWorkspaceTarget = (value) => {
  if (typeof value !== 'string' || value.includes('\u0000')) return null;
  const normalized = value.replace(/^file:/, '').replace(/\\/g, '/').replace(/^\.\/+/, '');
  if (!normalized || normalized.startsWith('/') || normalized.split('/').includes('..')) {
    return null;
  }
  return path.posix.normalize(normalized);
};

const isLinkedWorkspace = (lockfile, relativeDirectory) => {
  if (!lockfile.packages?.[relativeDirectory]) return false;
  return Object.values(lockfile.packages).some((record) =>
    record?.link === true &&
    normalizedWorkspaceTarget(record.resolved) === relativeDirectory
  );
};

const validateWorkspaceManifest = (
  workspaceManifest,
  lockRecord,
  lockfile,
  relativeDirectory,
  manifestPath
) => {
  if (!lockRecord || typeof lockRecord !== 'object' || Array.isArray(lockRecord)) {
    throw new Error('npm lockfile is missing a declared workspace record');
  }
  const lockNames = new Set();
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const dependencies = lockRecord[key];
    if (dependencies === undefined) continue;
    if (!dependencies || typeof dependencies !== 'object' || Array.isArray(dependencies)) {
      throw new Error('npm lockfile contains invalid workspace dependency metadata');
    }
    for (const name of Object.keys(dependencies)) lockNames.add(name);
  }
  const manifestNames = new Set();
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const dependencies = workspaceManifest.manifest[key];
    if (dependencies === undefined) continue;
    for (const name of Object.keys(dependencies)) manifestNames.add(name);
  }
  if (manifestNames.size !== lockNames.size ||
      [...manifestNames].some((name) => !lockNames.has(name))) {
    throw new Error('npm workspace manifest and lockfile dependencies are inconsistent');
  }
  return validateNpmDirectRanges(
    workspaceManifest.directDeclarations,
    manifestPath,
    lockfile,
    relativeDirectory
  );
};

// ==========================================
// Python Manifest and Lockfile Parsers
// ==========================================

export const parsePoetryLock = (content, directNames = new Set()) => {
  if (typeof content !== 'string') {
    throw new Error('Python lockfile content must be a string');
  }
  const packages = [];
  const lines = content.split(/\r?\n/);
  let inPackage = false;
  let currentPkg = null;
  let inPackageDeps = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('#') || !trimmed) continue;

    if (trimmed === '[[package]]') {
      if (currentPkg) {
        if (!currentPkg.name || !currentPkg.version) {
          const error = new Error('Python lockfile contains a dependency without a known version');
          error.dependencyCounts = {
            discoveredCount: packages.length + 1,
            resolvedCount: packages.length,
            unresolvedCount: 1
          };
          throw error;
        }
        packages.push(currentPkg);
      }
      inPackage = true;
      inPackageDeps = false;
      currentPkg = { ecosystem: 'PyPI', direct: false };
      continue;
    }

    if (trimmed.startsWith('[') && trimmed !== '[[package]]') {
      inPackageDeps = (trimmed === '[package.dependencies]');
      continue;
    }

    if (inPackage && !inPackageDeps) {
      const match = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*=\s*(.*)$/);
      if (match) {
        const key = match[1];
        let val = match[2].trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (key === 'name') {
          currentPkg.name = val;
          const norm = normalizePyPiName(val);
          currentPkg.direct = directNames.has(val.toLowerCase()) || directNames.has(norm);
        } else if (key === 'version') {
          currentPkg.version = val;
        }
      }
    }
  }
  if (currentPkg) {
    if (!currentPkg.name || !currentPkg.version) {
      const error = new Error('Python lockfile contains a dependency without a known version');
      error.dependencyCounts = {
        discoveredCount: packages.length + 1,
        resolvedCount: packages.length,
        unresolvedCount: 1
      };
      throw error;
    }
    packages.push(currentPkg);
  }
  return packages;
};

export const parseUvLock = (content, directNames = new Set(), manifestPath = 'uv.lock') => {
  if (typeof content !== 'string') {
    throw new Error('Python uv.lock content must be a string');
  }
  const versionMatch = content.match(/^\s*version\s*=\s*(?:"(\d+)"|'(\d+)'|(\d+))\s*$/m);
  if (!versionMatch || Number(versionMatch[1] || versionMatch[2] || versionMatch[3]) !== 1) {
    const error = new Error('Python uv.lock uses an unsupported or missing format version');
    error.code = 'PYTHON_LOCKFILE_INVALID';
    throw error;
  }

  const packages = [];
  const unresolvedPackages = [];
  let current = null;
  const finishPackage = () => {
    if (!current) return;
    if (!current.name || !current.version) {
      const error = new Error('Python uv.lock contains a dependency without a known version');
      error.code = 'PYTHON_LOCKFILE_INVALID';
      error.dependencyCounts = {
        discoveredCount: packages.length + unresolvedPackages.length + 1,
        resolvedCount: packages.length,
        unresolvedCount: unresolvedPackages.length + 1
      };
      throw error;
    }

    const normalizedName = normalizePyPiName(current.name);
    const isDirect = directNames.has(current.name.toLowerCase()) ||
      directNames.has(normalizedName);
    if (current.sourceKind === 'editable' && !isDirect) return;
    const registry = current.registry?.replace(/\/+$/, '').toLowerCase();
    if (current.sourceKind !== 'registry' ||
        !/^https?:\/\/pypi\.org(?:\/simple)?$/.test(registry || '')) {
      unresolvedPackages.push({
        name: current.name,
        range: current.sourceKind === 'registry'
          ? `registry:${current.registry || 'unknown'}`
          : `${current.sourceKind || 'unknown'} source`,
        manifest: manifestPath
      });
      return;
    }
    packages.push({
      ecosystem: 'PyPI',
      name: current.name,
      version: current.version,
      direct: isDirect
    });
  };

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === '[[package]]') {
      finishPackage();
      current = {};
      continue;
    }
    if (!current || !trimmed || trimmed.startsWith('#') || trimmed.startsWith('[')) continue;
    const field = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*(.*)$/);
    if (!field) continue;
    const [, name, rawValue] = field;
    const value = rawValue.trim();
    const stringValue = value.match(/^(?:"([^"]*)"|'([^']*)')$/);
    if (name === 'name' && stringValue) {
      current.name = stringValue[1] ?? stringValue[2];
    } else if (name === 'version' && stringValue) {
      current.version = stringValue[1] ?? stringValue[2];
    } else if (name === 'source') {
      const sourceKind = value.match(/\b(registry|git|editable|directory|archive)\s*=/)?.[1];
      current.sourceKind = sourceKind || 'unknown';
      current.registry = sourceKind === 'registry'
        ? value.match(/\bregistry\s*=\s*["']([^"']+)["']/)?.[1]
        : null;
    }
  }
  finishPackage();
  if (!packages.length && !unresolvedPackages.length) {
    const error = new Error('Python uv.lock has no package records');
    error.code = 'PYTHON_LOCKFILE_INVALID';
    throw error;
  }
  return { packages, unresolvedPackages };
};

export const parsePyprojectToml = (content) => {
  const directNames = new Set();
  const declaredRanges = new Map();
  let isPoetryProject = false;
  let declaredDependenciesCount = 0;

  const lines = content.split(/\r?\n/);
  let currentSection = '';
  let inDependenciesArray = false;
  const addPypiDependency = (requirement) => {
    const depMatch = requirement.match(/^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?(.*)$/);
    if (!depMatch) return;
    const name = depMatch[1].trim();
    directNames.add(name.toLowerCase());
    directNames.add(normalizePyPiName(name));
    declaredRanges.set(name, depMatch[2].split(';', 1)[0].trim() || '*');
    declaredDependenciesCount++;
  };
  const readArrayLine = (line, startIndex) => {
    let quote = null;
    let escaped = false;
    for (let index = startIndex; index < line.length; index += 1) {
      const character = line[index];
      if (quote) {
        if (escaped) {
          escaped = false;
        } else if (character === '\\') {
          escaped = true;
        } else if (character === quote) {
          quote = null;
        }
      } else if (character === '"' || character === "'") {
        quote = character;
      } else if (character === ']') {
        return { content: line.slice(startIndex, index), closed: true };
      }
    }
    return { content: line.slice(startIndex), closed: false };
  };
  const addArrayRequirements = (arrayContent) => {
    const values = [];
    let quote = null;
    let escaped = false;
    let value = '';
    for (const character of arrayContent) {
      if (quote) {
        if (escaped) {
          value += character;
          escaped = false;
        } else if (character === '\\') {
          escaped = true;
        } else if (character === quote) {
          values.push(value);
          value = '';
          quote = null;
        } else {
          value += character;
        }
      } else if (character === '"' || character === "'") {
        quote = character;
      }
    }
    for (const requirement of values) addPypiDependency(requirement);
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('#') || !trimmed) continue;

    if (trimmed.startsWith('[')) {
      currentSection = trimmed.replace(/[\[\]]/g, '').trim().toLowerCase();
      inDependenciesArray = false;
      if (currentSection.startsWith('tool.poetry')) isPoetryProject = true;
      continue;
    }

    if (currentSection.startsWith('tool.poetry.dependencies') ||
        currentSection.startsWith('tool.poetry.dev-dependencies') ||
        currentSection.startsWith('tool.poetry.group.') ||
        currentSection.includes('dependencies')) {
      const kvMatch = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*=\s*(.*)$/);
      if (kvMatch) {
        const name = kvMatch[1].trim();
        if (name.toLowerCase() !== 'python') {
          directNames.add(name.toLowerCase());
          directNames.add(normalizePyPiName(name));
          declaredRanges.set(name, kvMatch[2].trim());
          declaredDependenciesCount++;
        }
      }
    }

    const dependencyArrayStart = currentSection === 'project'
      ? trimmed.match(/^dependencies\s*=\s*\[/)
      : null;
    if (dependencyArrayStart) {
      inDependenciesArray = true;
      const arrayLine = readArrayLine(trimmed, dependencyArrayStart[0].length);
      addArrayRequirements(arrayLine.content);
      if (arrayLine.closed) inDependenciesArray = false;
      continue;
    }
    if (inDependenciesArray) {
      const arrayLine = readArrayLine(trimmed, 0);
      addArrayRequirements(arrayLine.content);
      if (arrayLine.closed) inDependenciesArray = false;
    }
  }
  return { directNames, declaredRanges, isPoetryProject, declaredDependenciesCount };
};

export const parsePipfileLock = (content, directNames = new Set(), manifestPath = 'Pipfile.lock') => {
  let lock;
  try {
    lock = JSON.parse(content);
  } catch {
    throw new Error('Python Pipfile.lock contains malformed JSON');
  }
  if (!lock || typeof lock !== 'object' || Array.isArray(lock)) {
    throw new Error('Python Pipfile.lock is invalid');
  }
  const packages = [];
  const unresolvedPackages = [];
  const sections = ['default', 'develop'];
  let validSectionCount = 0;
  for (const section of sections) {
    const entries = lock[section];
    if (entries === undefined) continue;
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
      throw new Error('Python Pipfile.lock package section is invalid');
    }
    validSectionCount += 1;
    for (const [name, record] of Object.entries(entries)) {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error('Python Pipfile.lock package record is invalid');
      }
      const norm = normalizePyPiName(name);
      const isDirect = directNames.size > 0
        ? (directNames.has(name.toLowerCase()) || directNames.has(norm))
        : true;
      const rawVersion = typeof record.version === 'string' ? record.version.trim() : '';
      const exactVersion = rawVersion.match(/^==\s*(\S+)$/)?.[1];
      if (!exactVersion || !PYTHON_PEP440_PATTERN.test(exactVersion)) {
        unresolvedPackages.push({
          name,
          range: rawVersion || '*',
          manifest: manifestPath
        });
        continue;
      }
      packages.push({
        name,
        version: exactVersion,
        ecosystem: 'PyPI',
        direct: isDirect
      });
    }
  }
  if (validSectionCount === 0) {
    throw new Error('Python Pipfile.lock has no dependency sections');
  }
  return { packages, unresolvedPackages };
};

export const parsePipfile = (content) => {
  const directNames = new Set();
  const declaredRanges = new Map();
  const lines = content.split(/\r?\n/);
  let inPackages = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('#') || !trimmed) continue;
    if (trimmed.startsWith('[')) {
      const section = trimmed.replace(/[\[\]]/g, '').trim().toLowerCase();
      inPackages = section === 'packages' || section === 'dev-packages';
      continue;
    }
    if (inPackages) {
      const match = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*=/);
      if (match) {
        const name = match[1].trim();
        directNames.add(name.toLowerCase());
        directNames.add(normalizePyPiName(name));
        declaredRanges.set(name, trimmed.slice(match[0].length).trim() || '*');
      }
    }
  }
  return { directNames, declaredRanges };
};

const extractPythonConstraint = (rawConstraint) => {
  if (typeof rawConstraint !== 'string') return null;
  const objectVersion = rawConstraint.match(/(?:^|[,{]\s*)version\s*=\s*(['"])(.*?)\1/);
  if (rawConstraint.trim().startsWith('{')) {
    return objectVersion ? objectVersion[2].trim() : null;
  }
  const value = rawConstraint.trim();
  if ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))) {
    return value.slice(1, -1).trim();
  }
  return value;
};

const nextPep440Release = (version, index) => {
  const parsed = parsePep440(version);
  if (!parsed) return null;
  const release = [...parsed.release];
  release[index] = (release[index] || 0) + 1;
  for (let position = index + 1; position < release.length; position += 1) {
    release[position] = 0;
  }
  return `${parsed.epoch ? `${parsed.epoch}!` : ''}${release.join('.')}`;
};

const evaluatePep440Specifier = (installedVersion, specifier) => {
  const installed = parsePep440(installedVersion);
  if (!installed) return null;

  const wildcardMatch = specifier.match(/^(==|!=|=)?\s*(\d+(?:\.\d+)*)\.\*$/);
  if (wildcardMatch) {
    const prefix = wildcardMatch[2].split('.').map(Number);
    const matches = prefix.every((part, index) => installed.release[index] === part);
    return wildcardMatch[1] === '!=' ? !matches : matches;
  }

  const match = specifier.match(/^(===|~=|==|!=|<=|>=|<|>|=|\^|~)?\s*(\S+)$/);
  if (!match) return null;
  const operator = match[1] || '==';
  const target = match[2];
  const parsedTarget = parsePep440(target);
  if (!parsedTarget) return null;
  const comparison = comparePep440(installedVersion, target);

  if (operator === '^' || operator === '~' || operator === '~=') {
    let upperIndex;
    if (operator === '^') {
      upperIndex = parsedTarget.release.findIndex((part) => part !== 0);
      if (upperIndex < 0) upperIndex = parsedTarget.release.length - 1;
    } else if (operator === '~=') {
      upperIndex = Math.max(0, parsedTarget.release.length - 2);
    } else {
      upperIndex = parsedTarget.release.length - 1;
    }
    const upperBound = nextPep440Release(target, upperIndex);
    if (!upperBound) return null;
    return comparison >= 0 && comparePep440(installedVersion, upperBound) < 0;
  }

  if (operator === '===') return null;
  if (operator === '==' || operator === '=') return comparison === 0;
  if (operator === '!=') return comparison !== 0;
  if (operator === '<') return comparison < 0;
  if (operator === '<=') return comparison <= 0;
  if (operator === '>') return comparison > 0;
  if (operator === '>=') return comparison >= 0;
  return null;
};

const matchesPep440Constraint = (installedVersion, rawConstraint) => {
  const constraint = extractPythonConstraint(rawConstraint);
  if (constraint === null) return null;
  if (!constraint || constraint === '*') return true;

  const installed = parsePep440(installedVersion);
  if (!installed) return null;
  const explicitlyMentionsPrerelease = /(?:a|b|rc|alpha|beta|pre|preview|dev)[-._]?\d*/i.test(constraint);
  if ((installed.preType || (installed.postNum === null && installed.devNum !== null)) &&
      !explicitlyMentionsPrerelease) {
    return null;
  }
  if (installed.local && !constraint.includes('+')) return null;

  const alternatives = constraint.split('||').map((part) => part.trim());
  let hasUnknownAlternative = false;
  for (const alternative of alternatives) {
    const specifiers = alternative.split(',').map((part) => part.trim()).filter(Boolean);
    let matches = true;
    for (const specifier of specifiers) {
      const result = evaluatePep440Specifier(installedVersion, specifier);
      if (result === null) {
        hasUnknownAlternative = true;
        matches = false;
        break;
      }
      if (!result) {
        matches = false;
        break;
      }
    }
    if (matches) return true;
  }
  return hasUnknownAlternative ? null : false;
};

const validatePythonLockDirectDependencies = (
  directNames,
  packages,
  unresolved = [],
  declaredRanges = null,
  manifestPath = null
) => {
  const expected = new Set([...directNames].map(normalizePyPiName).filter(Boolean));
  const found = new Set([
    ...packages.map((pkg) => normalizePyPiName(pkg.name)),
    ...unresolved.map((pkg) => normalizePyPiName(pkg.name))
  ]);
  const resolved = new Set(packages.map((pkg) => normalizePyPiName(pkg.name)));
  const missing = [...expected].filter((name) =>
    !found.has(name)
  );
  if (missing.length > 0) {
    const error = new Error('Python lockfile is missing a declared direct dependency');
    error.code = 'PYTHON_LOCKFILE_INVALID';
    error.dependencyCounts = {
      discoveredCount: Math.max(expected.size, resolved.size + unresolved.length + missing.length),
      resolvedCount: resolved.size,
      unresolvedCount: unresolved.length + missing.length
    };
    throw error;
  }

  const unresolvedConstraints = [];
  if (declaredRanges) {
    for (const name of expected) {
      const matchingPackages = packages.filter((pkg) =>
        pkg.direct && normalizePyPiName(pkg.name) === name
      );
      if (matchingPackages.length === 0) continue;
      const rawConstraint = declaredRanges.get(name);
      for (const pkg of matchingPackages) {
        const matches = matchesPep440Constraint(pkg.version, rawConstraint);
        if (matches === false) {
          const error = new Error('Python lockfile version does not satisfy its declared constraint');
          error.code = 'PYTHON_LOCKFILE_INVALID';
          throw error;
        }
        if (matches === null) {
          unresolvedConstraints.push({
            name,
            range: rawConstraint || '*',
            ecosystem: 'PyPI',
            manifest: manifestPath
          });
          break;
        }
      }
    }
  }
  return unresolvedConstraints;
};

export const parseRequirementsTxt = (content, manifestPath = 'requirements.txt') => {
  if (typeof content !== 'string') {
    throw new Error('Python requirements.txt content must be a string');
  }
  const packages = [];
  const unresolvedRanges = [];
  const lines = content.split(/\r?\n/);

  for (const line of lines) {
    let cleaned = line.replace(/#.*$/, '').trim();
    if (!cleaned) continue;
    if (/^(?:-r|--requirement|-c|--constraint)(?:\s+|=|$)/.test(cleaned) ||
        /^-(?:r|c)\S+/.test(cleaned)) {
      unresolvedRanges.push({
        name: 'requirements-include',
        range: 'included requirements or constraints file not resolved',
        manifest: manifestPath
      });
      continue;
    }
    if (/^(?:-e|--editable)(?:\s+|=|$)/.test(cleaned) ||
        /^-e\S+/.test(cleaned)) {
      unresolvedRanges.push({
        name: 'editable-requirement',
        range: 'editable dependency source not resolved',
        manifest: manifestPath
      });
      continue;
    }
    // Other pip options configure indexes or hashes rather than declare packages.
    if (cleaned.startsWith('-')) continue;
    // Strip environment markers: e.g. ; python_version >= '3.8'
    cleaned = cleaned.replace(/;.*$/, '').trim();
    if (!cleaned) continue;
    // Strip package extras: package[security]==1.2.3 -> package==1.2.3
    cleaned = cleaned.replace(/\[[^\]]+\]/, '').trim();

    // Check exact pin: package==1.2.3 or package===1.2.3
    const pinMatch = cleaned.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*===?\s*([A-Za-z0-9._+-]+)$/);
    if (pinMatch) {
      packages.push({
        name: pinMatch[1],
        version: pinMatch[2],
        ecosystem: 'PyPI',
        direct: true,
        manifest: manifestPath
      });
      continue;
    }

    // Unpinned package or non-exact range: package>=1.0, package~=2.0, package!=1.1, package
    const rangeMatch = cleaned.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$/);
    if (rangeMatch) {
      unresolvedRanges.push({
        name: rangeMatch[1],
        range: rangeMatch[2].trim() || '*',
        manifest: manifestPath
      });
    }
  }
  return { packages, unresolvedRanges };
};

// ==========================================
// Ecosystem-Aware Version Comparison
// ==========================================

export const parseSemVer = (version) => {
  const match = version.match(/^(?:v)?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : null
  };
};

export const parsePep440 = (version) => {
  const match = version.match(/^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-._]?(a|b|c|rc|alpha|beta|preview|pre)[-._]?(\d+)?)?(?:[-._]?(post|rev|r)[-._]?(\d+)?)?(?:[-._]?(dev)[-._]?(\d+)?)?(?:\+([0-9a-zA-Z._-]+))?$/i);
  if (!match) return null;
  const epoch = match[1] ? Number(match[1]) : 0;
  const release = match[2].split('.').map(Number);
  const rawPreType = match[3] ? match[3].toLowerCase() : null;
  const preType = rawPreType === 'alpha' ? 'a'
    : rawPreType === 'beta' ? 'b'
      : ['c', 'pre', 'preview'].includes(rawPreType) ? 'rc'
        : rawPreType;
  const preNum = match[4] ? Number(match[4]) : 0;
  const postNum = match[6] ? Number(match[6]) : (match[5] ? 0 : null);
  const devNum = match[8] ? Number(match[8]) : (match[7] ? 0 : null);
  const local = match[9]
    ? match[9].toLowerCase().split(/[._-]/).map((part) =>
      /^\d+$/.test(part) ? Number(part) : part
    )
    : null;
  return { epoch, release, preType, preNum, postNum, devNum, local };
};

export const compareSemVer = (v1, v2) => {
  const p1 = parseSemVer(v1);
  const p2 = parseSemVer(v2);
  if (!p1 || !p2) return v1.localeCompare(v2);
  if (p1.major !== p2.major) return p1.major - p2.major;
  if (p1.minor !== p2.minor) return p1.minor - p2.minor;
  if (p1.patch !== p2.patch) return p1.patch - p2.patch;

  if (p1.prerelease && !p2.prerelease) return -1;
  if (!p1.prerelease && p2.prerelease) return 1;
  if (!p1.prerelease && !p2.prerelease) return 0;

  const len = Math.max(p1.prerelease.length, p2.prerelease.length);
  for (let i = 0; i < len; i++) {
    const id1 = p1.prerelease[i];
    const id2 = p2.prerelease[i];
    if (id1 === undefined) return -1;
    if (id2 === undefined) return 1;
    const num1 = Number(id1);
    const num2 = Number(id2);
    if (!isNaN(num1) && !isNaN(num2)) {
      if (num1 !== num2) return num1 - num2;
    } else {
      if (id1 !== id2) return id1.localeCompare(id2);
    }
  }
  return 0;
};

export const comparePep440 = (v1, v2) => {
  const p1 = parsePep440(v1);
  const p2 = parsePep440(v2);
  if (!p1 || !p2) return v1.localeCompare(v2);
  if (p1.epoch !== p2.epoch) return p1.epoch - p2.epoch;

  const maxLen = Math.max(p1.release.length, p2.release.length);
  for (let i = 0; i < maxLen; i++) {
    const r1 = p1.release[i] || 0;
    const r2 = p2.release[i] || 0;
    if (r1 !== r2) return r1 - r2;
  }

  const preOrder = { a: 0, b: 1, rc: 2 };
  const preKey = (version) => {
    if (version.preType) return [preOrder[version.preType], version.preNum];
    if (version.postNum === null && version.devNum !== null) return [-1, 0];
    return [3, 0];
  };
  const pre1 = preKey(p1);
  const pre2 = preKey(p2);
  if (pre1[0] !== pre2[0]) return pre1[0] - pre2[0];
  if (pre1[1] !== pre2[1]) return pre1[1] - pre2[1];

  const post1 = p1.postNum ?? -1;
  const post2 = p2.postNum ?? -1;
  if (post1 !== post2) return post1 - post2;

  const dev1 = p1.devNum ?? Infinity;
  const dev2 = p2.devNum ?? Infinity;
  if (dev1 !== dev2) return dev1 - dev2;

  if (!p1.local && p2.local) return -1;
  if (p1.local && !p2.local) return 1;
  if (p1.local && p2.local) {
    const length = Math.max(p1.local.length, p2.local.length);
    for (let index = 0; index < length; index += 1) {
      const part1 = p1.local[index];
      const part2 = p2.local[index];
      if (part1 === undefined) return -1;
      if (part2 === undefined) return 1;
      const numeric1 = typeof part1 === 'number';
      const numeric2 = typeof part2 === 'number';
      if (numeric1 && numeric2 && part1 !== part2) return part1 - part2;
      if (numeric1 !== numeric2) return numeric1 ? 1 : -1;
      if (part1 !== part2) return part1 < part2 ? -1 : 1;
    }
  }

  return 0;
};

export const compareVersions = (v1, v2, ecosystem = 'npm') => {
  if (ecosystem.toLowerCase() === 'pypi') return comparePep440(v1, v2);
  return compareSemVer(v1, v2);
};

// ==========================================
// OSV Network & Response Handling
// ==========================================

const boundedJson = async (response) => {
  const declaredLength = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    const error = new Error('OSV response exceeds its size limit');
    error.code = 'OSV_RESPONSE_LIMIT';
    throw error;
  }

  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          await reader.cancel();
          const error = new Error('OSV response exceeds its size limit');
          error.code = 'OSV_RESPONSE_LIMIT';
          throw error;
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock();
    }
    return JSON.parse(Buffer.concat(chunks, totalBytes).toString('utf8'));
  }

  const text = await response.text();
  if (Buffer.byteLength(text) > MAX_RESPONSE_BYTES) {
    const error = new Error('OSV response exceeds its size limit');
    error.code = 'OSV_RESPONSE_LIMIT';
    throw error;
  }
  return JSON.parse(text);
};

const requestJson = async (
  fetchImpl,
  url,
  init,
  signal,
  timeoutMs = REQUEST_TIMEOUT_MS
) => {
  const controller = new AbortController();
  const onAbort = () => controller.abort(signal.reason);
  if (signal?.aborted) {
    controller.abort(signal.reason);
  } else {
    signal?.addEventListener('abort', onAbort, { once: true });
  }
  const timer = setTimeout(() => {
    const error = new Error('OSV request timed out');
    error.code = 'OSV_TIMEOUT';
    controller.abort(error);
  }, timeoutMs);
  try {
    const response = await fetchImpl(url, {
      ...init,
      redirect: 'error',
      signal: controller.signal
    });
    if (response.status === 429) {
      const error = new Error('OSV rate limit exceeded');
      error.code = 'OSV_RATE_LIMIT';
      throw error;
    }
    if (!response.ok) {
      const error = new Error(`OSV request failed with status ${response.status}`);
      error.code = 'OSV_HTTP_ERROR';
      throw error;
    }
    return await boundedJson(response);
  } catch (error) {
    if (controller.signal.aborted && controller.signal.reason?.code === 'OSV_TIMEOUT') {
      throw controller.signal.reason;
    }
    if (signal?.aborted) {
      const cancelled = new Error('Dependency analysis cancelled');
      cancelled.code = 'ABORT_ERR';
      throw cancelled;
    }
    if (error instanceof SyntaxError) {
      const malformed = new Error('OSV returned malformed JSON');
      malformed.code = 'OSV_MALFORMED_RESPONSE';
      throw malformed;
    }
    if (!error.code) {
      const unavailable = new Error('OSV request could not be completed');
      unavailable.code = 'OSV_REQUEST_FAILED';
      throw unavailable;
    }
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
};

const withAnalysisDeadline = async (
  signal,
  operation,
  timeoutMs = ANALYSIS_TIMEOUT_MS
) => {
  const controller = new AbortController();
  const onAbort = () => controller.abort(signal.reason);
  if (signal?.aborted) controller.abort(signal.reason);
  else signal?.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => {
    const error = new Error('Dependency analysis timed out');
    error.code = 'DEPENDENCY_TIMEOUT';
    controller.abort(error);
  }, timeoutMs);
  try {
    return await operation(controller.signal);
  } catch (error) {
    if (controller.signal.reason?.code === 'DEPENDENCY_TIMEOUT') {
      throw controller.signal.reason;
    }
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
};

const normalizeSeverity = (vulnerability, affected) => {
  const raw = affected?.database_specific?.severity ||
    affected?.ecosystem_specific?.severity ||
    vulnerability.database_specific?.severity ||
    vulnerability.ecosystem_specific?.severity;
  if (typeof raw === 'string') {
    const normalized = raw.trim().toLowerCase();
    if (normalized === 'critical') return 'Critical';
    if (normalized === 'high') return 'High';
    if (normalized === 'moderate' || normalized === 'medium') return 'Medium';
    if (normalized === 'low') return 'Low';
  }
  for (const severity of vulnerability.severity || []) {
    const score = Number(severity.score);
    if (Number.isFinite(score) && score >= 0 && score <= 10) {
      if (score >= 9) return 'Critical';
      if (score >= 7) return 'High';
      if (score >= 4) return 'Medium';
      return 'Low';
    }
  }
  return 'Unknown';
};

const conciseSummary = (vulnerability) => {
  const summary = typeof vulnerability.summary === 'string' ? vulnerability.summary : '';
  return summary.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 400);
};

const fixedVersionFor = (affectedRecords) => {
  const rangeVersions = [];
  for (const affected of affectedRecords) {
    if (!Array.isArray(affected.ranges) || affected.ranges.length === 0) return null;
    for (const range of affected.ranges || []) {
      const versions = new Set();
      for (const event of range.events || []) {
        if (typeof event.fixed === 'string' && event.fixed.trim()) versions.add(event.fixed.trim());
      }
      if (versions.size !== 1) return null;
      rangeVersions.push([...versions][0]);
    }
  }
  const uniqueVersions = new Set(rangeVersions);
  return rangeVersions.length > 0 && uniqueVersions.size === 1
    ? [...uniqueVersions][0]
    : null;
};

const extractAliases = (vulnerability) => {
  const cveIds = new Set();
  const ghsaIds = new Set();
  const allIds = [vulnerability.id, ...(Array.isArray(vulnerability.aliases) ? vulnerability.aliases : [])];
  for (const id of allIds) {
    if (typeof id === 'string') {
      const trimmed = id.trim();
      if (/^CVE-\d{4}-\d+$/i.test(trimmed)) cveIds.add(trimmed.toUpperCase());
      else if (/^GHSA-[2-9a-z]{4}-[2-9a-z]{4}-[2-9a-z]{4}$/i.test(trimmed)) ghsaIds.add(trimmed);
    }
  }
  return {
    cveIds: [...cveIds].sort(),
    ghsaIds: [...ghsaIds].sort()
  };
};

const extractCvss = (vulnerability) => {
  let cvssVector = null;
  let cvssScore = null;
  for (const item of vulnerability.severity || []) {
    if (typeof item.score === 'string') {
      const scoreStr = item.score.trim();
      if (scoreStr.startsWith('CVSS:')) {
        cvssVector = scoreStr;
      } else {
        const num = Number(scoreStr);
        if (Number.isFinite(num) && num >= 0 && num <= 10) {
          cvssScore = num;
        }
      }
    } else if (typeof item.score === 'number' && Number.isFinite(item.score)) {
      cvssScore = item.score;
    }
  }
  return { cvssVector, cvssScore };
};

const formatAffectedRange = (affectedRecords) => {
  const parts = [];
  for (const affected of affectedRecords) {
    for (const range of affected.ranges || []) {
      for (const event of range.events || []) {
        if (event.introduced && event.introduced !== '0') parts.push(`>= ${event.introduced}`);
        if (event.fixed) parts.push(`< ${event.fixed}`);
        if (event.last_affected) parts.push(`<= ${event.last_affected}`);
      }
    }
  }
  return parts.length > 0 ? parts.join(', ') : null;
};

const lookupAdvisories = async (
  packages,
  fetchImpl,
  signal,
  requestTimeoutMs,
  onBatchInspected = () => {},
  onBatchSubmitted = () => {}
) => {
  const matches = [];
  for (let offset = 0; offset < packages.length; offset += MAX_BATCH_SIZE) {
    const batch = packages.slice(offset, offset + MAX_BATCH_SIZE);
    onBatchSubmitted(batch.length);
    const response = await requestJson(fetchImpl, OSV_QUERY_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: batch.map(({ name, version, ecosystem }) => ({
          package: { name, ecosystem: ecosystem || 'npm' },
          version
        }))
      })
    }, signal, requestTimeoutMs);

    if (!response || !Array.isArray(response.results) ||
        response.results.length !== batch.length) {
      const error = new Error('OSV returned an incomplete query response');
      error.code = 'OSV_MALFORMED_RESPONSE';
      throw error;
    }
    response.results.forEach((result, index) => {
      if (!result || typeof result !== 'object' || Array.isArray(result) ||
          (result.vulns !== undefined && !Array.isArray(result.vulns))) {
        const error = new Error('OSV returned an invalid package result');
        error.code = 'OSV_MALFORMED_RESPONSE';
        throw error;
      }
      if (result.next_page_token) {
        const error = new Error('OSV advisory results were paginated beyond the supported bound');
        error.code = 'OSV_PAGINATION_LIMIT';
        throw error;
      }
      for (const vuln of result.vulns || []) {
        if (!vuln || typeof vuln.id !== 'string' || !vuln.id.trim() ||
            typeof vuln.modified !== 'string' || !Number.isFinite(Date.parse(vuln.modified))) {
          const error = new Error('OSV returned an invalid advisory reference');
          error.code = 'OSV_MALFORMED_RESPONSE';
          throw error;
        }
        matches.push({
          package: batch[index],
          id: vuln.id,
          modified: new Date(vuln.modified).toISOString()
        });
        if (matches.length > MAX_ADVISORIES) {
          const error = new Error('OSV advisory count exceeds its limit');
          error.code = 'OSV_ADVISORY_LIMIT';
          throw error;
        }
      }
    });
    onBatchInspected(batch.length);
  }
  return matches;
};

const fetchVulnerabilityDetails = async (
  matches,
  fetchImpl,
  signal,
  requestTimeoutMs
) => {
  const results = [];
  for (let offset = 0; offset < matches.length; offset += 8) {
    const batch = matches.slice(offset, offset + 8);
    const details = await Promise.all(batch.map(async (match) => {
      const vulnerability = await requestJson(
        fetchImpl,
        `${OSV_VULNERABILITY_URL}${encodeURIComponent(match.id)}`,
        { method: 'GET' },
        signal,
        requestTimeoutMs
      );
      if (!vulnerability || vulnerability.id !== match.id ||
          !Array.isArray(vulnerability.affected)) {
        const error = new Error('OSV returned malformed vulnerability details');
        error.code = 'OSV_MALFORMED_RESPONSE';
        throw error;
      }
      const affectedRecords = vulnerability.affected.filter((item) => {
        const itemEcosystem = (item?.package?.ecosystem || '').toLowerCase();
        const targetEcosystem = match.package.ecosystem.toLowerCase();
        if (itemEcosystem !== targetEcosystem) return false;
        if (targetEcosystem === 'pypi') {
          const itemNorm = normalizePyPiName(item?.package?.name || '');
          const targetNorm = normalizePyPiName(match.package.name);
          return itemNorm === targetNorm;
        }
        return item?.package?.name === match.package.name;
      });
      if (affectedRecords.length === 0) {
        const error = new Error('OSV advisory did not match its queried package');
        error.code = 'OSV_MALFORMED_RESPONSE';
        throw error;
      }
      const affected = affectedRecords[0];
      const { cveIds, ghsaIds } = extractAliases(vulnerability);
      const { cvssVector, cvssScore } = extractCvss(vulnerability);
      const fixedVersion = fixedVersionFor(affectedRecords);
      const affectedVersionRange = formatAffectedRange(affectedRecords);
      const severity = normalizeSeverity(vulnerability, affected);
      const summary = conciseSummary(vulnerability) ||
        'OSV identifies this installed package version as affected.';
      const remediation = fixedVersion
        ? `Upgrade ${match.package.name} to ${fixedVersion} or later.`
        : `Review advisory ${match.id} and update ${match.package.name} to a version confirmed as unaffected.`;

      return {
        severity,
        summary,
        fixedVersion,
        affectedVersionRange,
        advisoryModified: match.modified,
        cveIds,
        ghsaIds,
        cvssScore,
        cvssVector,
        remediation,
        dependency: {
          ecosystem: match.package.ecosystem,
          package: match.package.name,
          installedVersion: match.package.version,
          relationship: match.package.direct ? 'direct' : 'transitive',
          advisoryId: match.id,
          cveIds,
          ghsaIds,
          cvssScore,
          cvssVector,
          affectedVersionRange,
          source: 'OSV',
          manifest: match.package.manifests?.[0] || null
        }
      };
    }));
    results.push(...details);
  }
  return results;
};

const deduplicateAdvisories = (advisories) => {
  const seen = new Map();
  for (const item of advisories) {
    const primaryId = item.cveIds?.[0] || item.ghsaIds?.[0] || item.dependency.advisoryId;
    const key = `${item.dependency.ecosystem}\u0000${item.dependency.package}\u0000${item.dependency.installedVersion}\u0000${primaryId}`;
    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, { ...item });
    } else {
      if (item.dependency.relationship === 'direct') {
        existing.dependency.relationship = 'direct';
      }
      if (item.dependency.manifest && !existing.dependency.manifests?.includes(item.dependency.manifest)) {
        existing.dependency.manifests = existing.dependency.manifests || [existing.dependency.manifest].filter(Boolean);
        existing.dependency.manifests.push(item.dependency.manifest);
      }
    }
  }
  return [...seen.values()];
};

// ==========================================
// Main Dependency Analysis Orchestrator
// ==========================================

export async function analyzeDependencies(
  projectRoot,
  {
    fs: fileSystem = fs,
    fetch: fetchImpl = globalThis.fetch,
    signal,
    now = () => new Date(),
    enabled = true,
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    analysisTimeoutMs = ANALYSIS_TIMEOUT_MS
  } = {}
) {
  const inventory = discoverDependencyFiles(fileSystem, projectRoot);
  const packageFiles = inventory.files.filter((file) => file.name === 'package.json');
  const packageLocks = inventory.files.filter((file) =>
    file.name === 'package-lock.json' || file.name === 'npm-shrinkwrap.json'
  );

  const pythonFiles = inventory.files.filter((file) => file.kind === 'python');
  const pythonLocks = pythonFiles.filter((file) => PYTHON_LOCKFILES.has(file.name));
  const pythonReqs = pythonFiles.filter((file) => isRequirementsTxt(file.name));
  const pythonManifests = pythonFiles.filter((file) => PYTHON_MANIFESTS.has(file.name));

  const npmDirectories = new Map();
  for (const file of inventory.files.filter((entry) => entry.kind === 'npm')) {
    const group = npmDirectories.get(file.directory) || { manifests: [], locks: [] };
    if (file.name === 'package.json') group.manifests.push(file);
    else group.locks.push(file);
    npmDirectories.set(file.directory, group);
  }

  const pythonDirectories = new Map();
  for (const file of pythonFiles) {
    const group = pythonDirectories.get(file.directory) || {
      poetryLocks: [],
      pipfileLocks: [],
      pyprojects: [],
      pipfiles: [],
      requirements: []
    };
    if (file.name === 'poetry.lock' || file.name === 'uv.lock') group.poetryLocks.push(file);
    else if (file.name === 'Pipfile.lock') group.pipfileLocks.push(file);
    else if (file.name === 'pyproject.toml') group.pyprojects.push(file);
    else if (file.name === 'Pipfile') group.pipfiles.push(file);
    else if (isRequirementsTxt(file.name)) group.requirements.push(file);
    pythonDirectories.set(file.directory, group);
  }

  const unsupportedFormats = new Set(inventory.unsupportedFormats);
  const queriedAt = now().toISOString();
  const baseMetadata = {
    source: 'OSV',
    queriedAt,
    freshness: 'No local advisory cache is used; OSV does not expose a database-wide freshness timestamp. Per-advisory modified times are reported.',
    unsupportedFormats: [...unsupportedFormats].sort(),
    inventory: {
      entriesVisited: inventory.entriesVisited ?? 0,
      skippedSymlinkCount: inventory.skippedSymlinkCount,
      totalDependencyFileBytes: inventory.totalFileBytes ?? 0,
      limits: {
        entries: MAX_INVENTORY_ENTRIES,
        depth: MAX_INVENTORY_DEPTH,
        totalDependencyFileBytes: MAX_TOTAL_DEPENDENCY_FILE_BYTES
      }
    }
  };
  let advisoryLookupStarted = false;

  if (signal?.aborted) {
    return failure('analysis_cancelled', baseMetadata);
  }
  if (inventory.incompleteReason) {
    return failure(inventory.incompleteReason, baseMetadata);
  }

  const hasNode = packageFiles.length > 0 || packageLocks.length > 0;
  const hasPython = pythonFiles.length > 0;

  if (!hasNode && !hasPython) {
    return {
      status: 'unsupported',
      findings: [],
      metadata: {
        ...baseMetadata,
        status: 'unsupported',
        reason: unsupportedFormats.size
          ? 'unsupported_dependency_formats'
          : 'no_supported_dependency_manifest'
      }
    };
  }

  const packagesByIdentity = new Map();
  const allUnresolvedRanges = [];
  const declarations = new Set();
  const recordDeclarations = (manifest, ecosystem, names) => {
    for (const rawName of names) {
      const name = ecosystem === 'PyPI'
        ? normalizePyPiName(rawName)
        : String(rawName).toLowerCase();
      if (name) declarations.add(`${manifest}\u0000${ecosystem}\u0000${name}`);
    }
  };
  let submittedPackageCount = 0;
  let inspectedPackageCount = 0;
  let npmLockfileMissing = false;
  let pythonLockfileMissing = false;
  const dependencyCountMetadata = (additional = {}) => {
    const resolvedCount = packagesByIdentity.size + (additional.resolvedCount || 0);
    const unresolvedCount = allUnresolvedRanges.length + (additional.unresolvedCount || 0);
    const skippedCount = unresolvedCount + Math.max(0, resolvedCount - submittedPackageCount);
    const discoveredCount = Math.max(
      resolvedCount + unresolvedCount,
      (additional.discoveredCount || 0) +
        packagesByIdentity.size + allUnresolvedRanges.length
    );
    return {
      discoveredCount,
      declarationsDiscoveredCount: declarations.size,
      resolvedCount,
      unresolvedCount,
      submittedCount: submittedPackageCount,
      inspectedCount: inspectedPackageCount,
      skippedCount,
      packageVersionsResolvedCount: resolvedCount,
      packagesSubmittedToOsvCount: submittedPackageCount,
      packagesSuccessfullyInspectedCount: inspectedPackageCount,
      packagesUnresolvedCount: unresolvedCount,
      packagesSkippedCount: skippedCount,
      advisoriesFoundCount: additional.advisoryCount ?? null,
      packageCount: resolvedCount,
      queriedPackageCount: submittedPackageCount
    };
  };
  let analyzedLockCount = 0;

  try {
    const coveredWorkspaceDirectories = new Set();
    const analyzedLockDirectories = new Set();
    const analyzedManifestNames = [];
    let completeTransitiveCoverage = true;

    // ----------------------------------------------------
    // Process Node.js packages
    // ----------------------------------------------------
    for (const directory of [...npmDirectories.keys()].sort((left, right) =>
      left.split('/').length - right.split('/').length || left.localeCompare(right)
    )) {
      const group = npmDirectories.get(directory);
      if (coveredWorkspaceDirectories.has(directory)) continue;
      if (group.locks.length > 1) {
        return failure('multiple_npm_lockfiles', {
          ...baseMetadata,
          manifestCount: analyzedLockCount
        });
      }
      if (group.locks.length === 0) continue;

      const lockFile = group.locks[0];
      const lockPath = path.join(inventory.rootPath, ...lockFile.relativePath.split('/'));
      const lock = JSON.parse(readBoundedFile(fileSystem, lockPath, inventory.rootPath));
      const rootManifestFile = group.manifests[0];
      const rootManifestPath = rootManifestFile
        ? path.join(inventory.rootPath, ...rootManifestFile.relativePath.split('/'))
        : null;
      const rootManifestResult = rootManifestPath
        ? readPackageManifest(fileSystem, inventory.rootPath, rootManifestPath)
        : null;
      if (rootManifestResult) {
        recordDeclarations(rootManifestFile.relativePath, 'npm', rootManifestResult.directNames);
      }
      const patterns = rootManifestResult ? workspacePatterns(rootManifestResult.manifest) : [];
      const workspaceManifests = [];
      const additionalDirectNames = new Set();
      for (const childFile of packageFiles) {
        const childDirectory = childFile.directory;
        if (!childDirectory ||
            (directory && !childDirectory.startsWith(`${directory}/`))) continue;
        const relativeDirectory = path.posix.relative(directory, childDirectory);
        if (!isDeclaredWorkspace(patterns, relativeDirectory) ||
            !isLinkedWorkspace(lock, relativeDirectory)) continue;
        const manifestPath = path.join(
          inventory.rootPath,
          ...childFile.relativePath.split('/')
        );
        const workspaceManifest = readPackageManifest(
          fileSystem,
          inventory.rootPath,
          manifestPath
        );
        recordDeclarations(childFile.relativePath, 'npm', workspaceManifest.directNames);
        allUnresolvedRanges.push(...validateWorkspaceManifest(
          workspaceManifest,
          lock.packages[relativeDirectory],
          lock,
          relativeDirectory,
          childFile.relativePath
        ));
        workspaceManifests.push({ directory: childDirectory, relativeDirectory });
        for (const name of workspaceManifest.directNames) additionalDirectNames.add(name);
      }

      const parsed = parseNpmLockfile(lock, [...additionalDirectNames]);
      if (!rootManifestResult) {
        recordDeclarations(lockFile.relativePath, 'npm', parsed.directNames);
      }
      if (rootManifestResult) {
        allUnresolvedRanges.push(...validatePackageManifest(
          fileSystem,
          inventory.rootPath,
          parsed.directNames,
          rootManifestPath,
          lock,
          rootManifestFile.relativePath
        ));
      }
      for (const workspace of workspaceManifests) {
        coveredWorkspaceDirectories.add(workspace.directory);
      }
      analyzedLockDirectories.add(directory);
      analyzedLockCount += 1;
      analyzedManifestNames.push(lockFile.name);
      for (const dependency of parsed.packages) {
        const identity = `npm\u0000${dependency.name}\u0000${dependency.version}`;
        const existing = packagesByIdentity.get(identity);
        if (existing) {
          existing.direct ||= dependency.direct;
        } else {
          packagesByIdentity.set(identity, {
            ...dependency,
            ecosystem: 'npm',
            manifests: [lockFile.relativePath]
          });
        }
      }
    }

    for (const [directory, group] of npmDirectories) {
      if (group.manifests.length > 0 &&
          !analyzedLockDirectories.has(directory) &&
          !coveredWorkspaceDirectories.has(directory)) {
        npmLockfileMissing = true;
        for (const manifestFile of group.manifests) {
          const manifestPath = path.join(
            inventory.rootPath,
            ...manifestFile.relativePath.split('/')
          );
          const manifest = readPackageManifest(fileSystem, inventory.rootPath, manifestPath);
          recordDeclarations(manifestFile.relativePath, 'npm', manifest.directNames);
          for (const declaration of manifest.directDeclarations) {
            allUnresolvedRanges.push({
              ...declaration,
              ecosystem: 'npm',
              manifest: manifestFile.relativePath
            });
          }
        }
      }
    }

    // ----------------------------------------------------
    // Process Python packages
    // ----------------------------------------------------
    for (const [directory, group] of pythonDirectories) {
      if (group.poetryLocks.length > 1 ||
          (group.poetryLocks.length > 0 && group.pipfileLocks.length > 0)) {
        return failure('multiple_python_lockfiles', {
          ...baseMetadata,
          manifestCount: analyzedLockCount
        });
      }

      if (group.poetryLocks.length > 0) {
        const lockFile = group.poetryLocks[0];
        const lockPath = path.join(inventory.rootPath, ...lockFile.relativePath.split('/'));
        const lockContent = readBoundedFile(fileSystem, lockPath, inventory.rootPath);

        let directNames = new Set();
        let declaredRanges = null;
        let pyprojectManifestPath = null;
        if (group.pyprojects.length > 0) {
          const pyprojectFile = group.pyprojects[0];
          const pyprojectPath = path.join(inventory.rootPath, ...pyprojectFile.relativePath.split('/'));
          const pyprojectContent = readBoundedFile(fileSystem, pyprojectPath, inventory.rootPath);
          const parsed = parsePyprojectToml(pyprojectContent);
          directNames = parsed.directNames;
          declaredRanges = new Map([...parsed.declaredRanges]
            .map(([name, range]) => [normalizePyPiName(name), range]));
          pyprojectManifestPath = pyprojectFile.relativePath;
          recordDeclarations(pyprojectFile.relativePath, 'PyPI', directNames);
        } else if (lockFile.name === 'uv.lock') {
          completeTransitiveCoverage = false;
        }

        const parsedLock = lockFile.name === 'uv.lock'
          ? parseUvLock(lockContent, directNames, lockFile.relativePath)
          : { packages: parsePoetryLock(lockContent, directNames), unresolvedPackages: [] };
        const pkgs = parsedLock.packages;
        if (group.pyprojects.length === 0) {
          recordDeclarations(
            lockFile.relativePath,
            'PyPI',
            pkgs.filter((pkg) => pkg.direct).map((pkg) => pkg.name)
          );
        }
        allUnresolvedRanges.push(...validatePythonLockDirectDependencies(
          directNames,
          pkgs,
          parsedLock.unresolvedPackages,
          declaredRanges,
          pyprojectManifestPath
        ));
        allUnresolvedRanges.push(...parsedLock.unresolvedPackages);
        analyzedLockCount += 1;
        analyzedLockDirectories.add(directory);
        analyzedManifestNames.push(lockFile.name);

        for (const pkg of pkgs) {
          const identity = `PyPI\u0000${normalizePyPiName(pkg.name)}\u0000${pkg.version}`;
          const existing = packagesByIdentity.get(identity);
          if (existing) {
            existing.direct ||= pkg.direct;
          } else {
            packagesByIdentity.set(identity, {
              ecosystem: 'PyPI',
              name: normalizePyPiName(pkg.name),
              rawName: pkg.name,
              version: pkg.version,
              direct: pkg.direct,
              manifests: [lockFile.relativePath]
            });
          }
        }
      } else if (group.pipfileLocks.length > 0) {
        const lockFile = group.pipfileLocks[0];
        const lockPath = path.join(inventory.rootPath, ...lockFile.relativePath.split('/'));
        const lockContent = readBoundedFile(fileSystem, lockPath, inventory.rootPath);

        let directNames = new Set();
        let declaredRanges = null;
        let pipfileManifestPath = null;
        if (group.pipfiles.length > 0) {
          const pipfile = group.pipfiles[0];
          const pipfilePath = path.join(inventory.rootPath, ...pipfile.relativePath.split('/'));
          const pipfileContent = readBoundedFile(fileSystem, pipfilePath, inventory.rootPath);
          const parsedPipfile = parsePipfile(pipfileContent);
          directNames = parsedPipfile.directNames;
          declaredRanges = new Map([...parsedPipfile.declaredRanges]
            .map(([name, range]) => [normalizePyPiName(name), range]));
          pipfileManifestPath = pipfile.relativePath;
          recordDeclarations(pipfile.relativePath, 'PyPI', directNames);
        }

        const parsedLock = parsePipfileLock(lockContent, directNames, lockFile.relativePath);
        allUnresolvedRanges.push(...validatePythonLockDirectDependencies(
          directNames,
          parsedLock.packages,
          parsedLock.unresolvedPackages,
          declaredRanges,
          pipfileManifestPath
        ));
        allUnresolvedRanges.push(...parsedLock.unresolvedPackages);
        if (group.pipfiles.length === 0) {
          recordDeclarations(
            lockFile.relativePath,
            'PyPI',
            [
              ...parsedLock.packages.filter((pkg) => pkg.direct).map((pkg) => pkg.name),
              ...parsedLock.unresolvedPackages.map((pkg) => pkg.name)
            ]
          );
        }
        analyzedLockCount += 1;
        analyzedLockDirectories.add(directory);
        analyzedManifestNames.push(lockFile.name);

        for (const pkg of parsedLock.packages) {
          const identity = `PyPI\u0000${normalizePyPiName(pkg.name)}\u0000${pkg.version}`;
          const existing = packagesByIdentity.get(identity);
          if (existing) {
            existing.direct ||= pkg.direct;
          } else {
            packagesByIdentity.set(identity, {
              ecosystem: 'PyPI',
              name: normalizePyPiName(pkg.name),
              rawName: pkg.name,
              version: pkg.version,
              direct: pkg.direct,
              manifests: [lockFile.relativePath]
            });
          }
        }
      } else if (group.requirements.length > 0) {
        completeTransitiveCoverage = false;
        for (const reqFile of group.requirements) {
          const reqPath = path.join(inventory.rootPath, ...reqFile.relativePath.split('/'));
          const reqContent = readBoundedFile(fileSystem, reqPath, inventory.rootPath);
          const { packages: reqPkgs, unresolvedRanges: reqRanges } = parseRequirementsTxt(reqContent, reqFile.relativePath);

          recordDeclarations(
            reqFile.relativePath,
            'PyPI',
            [...reqPkgs, ...reqRanges].map((pkg) => pkg.name)
          );
          allUnresolvedRanges.push(...reqRanges);
          analyzedLockCount += 1;
          analyzedLockDirectories.add(directory);
          analyzedManifestNames.push(reqFile.name);

          for (const pkg of reqPkgs) {
            const identity = `PyPI\u0000${normalizePyPiName(pkg.name)}\u0000${pkg.version}`;
            const existing = packagesByIdentity.get(identity);
            if (existing) {
              existing.direct ||= pkg.direct;
            } else {
              packagesByIdentity.set(identity, {
                ecosystem: 'PyPI',
                name: normalizePyPiName(pkg.name),
                rawName: pkg.name,
                version: pkg.version,
                direct: pkg.direct,
                manifests: [reqFile.relativePath]
              });
            }
          }
        }
      } else if (group.pipfiles.length > 0) {
        const pipfile = group.pipfiles[0];
        const pipfilePath = path.join(inventory.rootPath, ...pipfile.relativePath.split('/'));
        const pipfileContent = readBoundedFile(fileSystem, pipfilePath, inventory.rootPath);
        const parsedPipfile = parsePipfile(pipfileContent);
        const declaredNames = [...new Set([...parsedPipfile.directNames]
          .map(normalizePyPiName).filter(Boolean))];
        recordDeclarations(pipfile.relativePath, 'PyPI', declaredNames);
        const unresolved = declaredNames.map((name) => ({
          name,
          range: '*',
          manifest: pipfile.relativePath
        }));
        allUnresolvedRanges.push(...unresolved);
        pythonLockfileMissing = true;
      } else if (group.pyprojects.length > 0) {
        const pyprojectFile = group.pyprojects[0];
        const pyprojectPath = path.join(inventory.rootPath, ...pyprojectFile.relativePath.split('/'));
        const pyprojectContent = readBoundedFile(fileSystem, pyprojectPath, inventory.rootPath);
        const parsed = parsePyprojectToml(pyprojectContent);
        if (parsed.isPoetryProject || parsed.declaredDependenciesCount > 0) {
          const rangesByName = new Map([...parsed.declaredRanges]
            .map(([name, range]) => [normalizePyPiName(name), range]));
          const declaredNames = [...new Set([...parsed.directNames]
            .map(normalizePyPiName).filter(Boolean))];
          const unresolved = declaredNames.map((name) => ({
            name,
            range: rangesByName.get(name) || '*',
            manifest: pyprojectFile.relativePath
          }));
          recordDeclarations(pyprojectFile.relativePath, 'PyPI', declaredNames);
          allUnresolvedRanges.push(...unresolved);
          pythonLockfileMissing = true;
        }
        unsupportedFormats.add('Python');
      }
    }

    // Check if any Python manifests were discovered without lockfiles in other directories
    for (const [directory, group] of pythonDirectories) {
      if (!analyzedLockDirectories.has(directory)) {
        if (group.pipfiles.length > 0) {
          pythonLockfileMissing = true;
        }
        if (group.pyprojects.length > 0) {
          const pyprojectFile = group.pyprojects[0];
          const pyprojectPath = path.join(inventory.rootPath, ...pyprojectFile.relativePath.split('/'));
          const pyprojectContent = readBoundedFile(fileSystem, pyprojectPath, inventory.rootPath);
          const parsed = parsePyprojectToml(pyprojectContent);
          if (parsed.isPoetryProject || parsed.declaredDependenciesCount > 0) {
            pythonLockfileMissing = true;
          }
          unsupportedFormats.add('Python');
        }
      }
    }

    const packages = [...packagesByIdentity.values()];
    const manifestName = analyzedManifestNames.length === 1
      ? analyzedManifestNames[0]
      : analyzedManifestNames.length > 1
        ? 'multiple'
        : null;

    if (!enabled && packages.length > 0) {
      return failure('advisory_query_disabled', {
        ...baseMetadata,
        unsupportedFormats: [...unsupportedFormats].sort(),
        manifest: manifestName,
        manifestCount: analyzedLockCount,
        ...dependencyCountMetadata(),
        advisoryCount: null
      });
    }

    if (typeof fetchImpl !== 'function' && packages.length > 0) {
      const error = new Error('OSV client is unavailable');
      error.code = 'OSV_UNAVAILABLE';
      throw error;
    }

    advisoryLookupStarted = packages.length > 0;
    const advisories = packages.length === 0
      ? []
      : await withAnalysisDeadline(signal, async (analysisSignal) => {
        const matches = await lookupAdvisories(
          packages,
          fetchImpl,
          analysisSignal,
          requestTimeoutMs,
          (count) => { inspectedPackageCount += count; },
          (count) => { submittedPackageCount += count; }
        );
        const detailed = await fetchVulnerabilityDetails(
          matches,
          fetchImpl,
          analysisSignal,
          requestTimeoutMs
        );
        return deduplicateAdvisories(detailed);
      }, analysisTimeoutMs);

    const hasUnsupportedFormats = unsupportedFormats.size > 0;
    const hasUnresolvedRanges = allUnresolvedRanges.length > 0;
    const hasPartialCoverage = hasUnsupportedFormats || hasUnresolvedRanges ||
      npmLockfileMissing || pythonLockfileMissing || !completeTransitiveCoverage;
    const dependencyCounts = dependencyCountMetadata();

    let partialReason = null;
    if (npmLockfileMissing) {
      partialReason = 'npm_lockfile_missing';
    } else if (pythonLockfileMissing) {
      partialReason = 'python_lockfile_missing';
    } else if (hasUnsupportedFormats) {
      partialReason = 'unsupported_dependency_formats';
    } else if (hasUnresolvedRanges) {
      partialReason = 'unresolved_dependency_ranges';
    } else if (!completeTransitiveCoverage) {
      partialReason = 'transitive_coverage_incomplete';
    }

    return {
      status: hasPartialCoverage ? 'failed' : 'completed',
      findings: advisories,
      metadata: {
        ...baseMetadata,
        unsupportedFormats: [...unsupportedFormats].sort(),
        manifest: manifestName,
        manifestCount: analyzedLockCount,
        status: hasPartialCoverage ? 'partial' : 'completed',
        ...dependencyCounts,
        advisoryCount: advisories.length,
        advisoriesFoundCount: advisories.length,
        transitiveCoverage: completeTransitiveCoverage,
        ...(partialReason ? { reason: partialReason } : {}),
        ...(hasUnresolvedRanges ? { unresolvedRanges: allUnresolvedRanges } : {})
      }
    };
  } catch (error) {
    const isPython = error.message?.toLowerCase().includes('python') ||
      error.code === 'PYTHON_LOCKFILE_INVALID';
    const reason = error.code === 'OSV_TIMEOUT' || error.code === 'DEPENDENCY_TIMEOUT'
      ? 'advisory_query_timeout'
      : error.code === 'ABORT_ERR'
        ? 'analysis_cancelled'
        : error.code?.startsWith('OSV_') || advisoryLookupStarted
          ? 'advisory_data_unavailable_or_invalid'
          : error.code === 'PROJECT_FILE_TOO_LARGE'
            ? 'lockfile_exceeds_size_limit'
            : error.code === 'PROJECT_FILE_INVALID_UTF8' ||
                error.code === 'PROJECT_FILE_UNSUPPORTED_ENCODING'
                ? 'dependency_file_invalid_encoding'
              : error.code === 'PROJECT_FILE_BINARY'
                ? 'dependency_file_binary'
                : [
                    'PROJECT_FILE_UNREADABLE',
                    'PROJECT_FILE_NOT_REGULAR',
                    'PROJECT_FILE_OUTSIDE_ROOT'
                  ].includes(error.code)
                  ? 'dependency_file_unreadable'
                  : error.code === 'DEPENDENCY_PACKAGE_LIMIT'
                    ? 'dependency_count_exceeds_limit'
                    : isPython
                      ? 'python_lockfile_invalid'
                      : 'npm_lockfile_invalid';

    const hasDependencyDiscovery = packagesByIdentity.size > 0 ||
      allUnresolvedRanges.length > 0 || Boolean(error.dependencyCounts);
    const dependencyCounts = hasDependencyDiscovery
      ? dependencyCountMetadata(error.dependencyCounts)
      : {
          discoveredCount: null,
          declarationsDiscoveredCount: null,
          resolvedCount: null,
          unresolvedCount: null,
          submittedCount: submittedPackageCount,
          inspectedCount: inspectedPackageCount,
          skippedCount: null,
          packageVersionsResolvedCount: null,
          packagesSubmittedToOsvCount: submittedPackageCount,
          packagesSuccessfullyInspectedCount: inspectedPackageCount,
          packagesUnresolvedCount: null,
          packagesSkippedCount: null,
          advisoriesFoundCount: null,
          packageCount: null,
          queriedPackageCount: submittedPackageCount
        };
    return failure(reason, {
      ...baseMetadata,
      ...(error.relativePath ? { file: error.relativePath } : {}),
      unsupportedFormats: [...unsupportedFormats].sort(),
      manifest: packageLocks.length === 1 ? packageLocks[0].name : 'multiple',
      manifestCount: null,
      ...dependencyCounts,
      advisoryCount: null
    });
  }
}
