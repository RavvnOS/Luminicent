import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { analyzeDependencies, compareVersions } from './dependencyAnalyzer.js';

const makeProject = (files) => {
  const projectPath = fs.mkdtempSync(path.join(os.tmpdir(), 'luminicent-dependencies-'));
  for (const [name, content] of Object.entries(files)) {
    const filePath = path.join(projectPath, name);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, content);
  }
  return projectPath;
};

const writeLock = (projectPath, lock, name = 'package-lock.json') =>
  fs.writeFileSync(path.join(projectPath, name), JSON.stringify(lock));

const writeNestedFile = (projectPath, relativePath, content) => {
  const filePath = path.join(projectPath, relativePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content);
};

const response = (value, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json' }
  });

const lockV3 = (packages, rootDependencies) => {
  const directDependencies = rootDependencies || Object.fromEntries(
    Object.keys(packages)
      .filter((name) => name.startsWith('node_modules/') && !name.includes('/node_modules/'))
      .map((name) => [name.slice('node_modules/'.length).split('/')[0], '*'])
  );
  return ({
  name: 'fixture',
  lockfileVersion: 3,
  packages: {
    '': { name: 'fixture', version: '1.0.0', dependencies: directDependencies },
    ...packages
  }
  });
};

const advisory = (name = 'transitive') => ({
  id: 'GHSA-test-1234',
  summary: 'A concise package vulnerability description',
  modified: '2025-01-02T03:04:05Z',
  affected: [{
    package: { ecosystem: 'npm', name },
    ranges: [{
      type: 'SEMVER',
      events: [{ introduced: '1.0.0' }, { fixed: '2.0.0' }]
    }],
    database_specific: { severity: 'HIGH' }
  }]
});

const osvMock = (onQueries) => async (url, options) => {
  if (url.endsWith('/v1/querybatch')) {
    const payload = JSON.parse(options.body);
    return response({ results: onQueries(payload.queries) });
  }
  const id = decodeURIComponent(url.split('/').at(-1));
  assert.equal(id, 'GHSA-test-1234');
  return response(advisory());
};

test('parses npm lockfile v3 and reports direct and transitive vulnerable packages', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/direct': { version: '1.2.0' },
    'node_modules/direct/node_modules/transitive': { version: '1.9.9' }
  }, { direct: '^1.0.0' }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: osvMock((queries) => {
      queried.push(...queries);
      return queries.map((query) => query.package.name === 'transitive'
        ? { vulns: [{ id: 'GHSA-test-1234', modified: '2025-01-02T03:04:05Z' }] }
        : {});
    })
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(result.metadata.discoveredCount, 2);
  assert.equal(result.metadata.resolvedCount, 2);
  assert.equal(result.metadata.unresolvedCount, 0);
  assert.equal(result.metadata.inspectedCount, 2);
  assert.equal(result.metadata.submittedCount, 2);
  assert.equal(result.metadata.declarationsDiscoveredCount, 1);
  assert.equal(result.metadata.skippedCount, 0);
  assert.equal(queried.length, 2);
  assert.deepEqual(result.findings.map((item) => item.dependency.relationship), ['transitive']);
  assert.equal(result.findings[0].dependency.package, 'transitive');
  assert.equal(result.findings[0].dependency.installedVersion, '1.9.9');
  assert.equal(result.findings[0].severity, 'High');
  assert.equal(result.findings[0].fixedVersion, '2.0.0');
});

test('supports npm lockfile v1 direct and nested dependency records', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, {
    lockfileVersion: 1,
    dependencies: {
      direct: {
        version: '1.2.0',
        dependencies: { transitive: { version: '3.4.0' } }
      }
    }
  });
  const result = await analyzeDependencies(project, {
    fetch: osvMock(() => [{}, {}])
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 2);
});

test('supports npm shrinkwrap with lockfile version 2 and verifies manifest consistency', async (t) => {
  const project = makeProject({
    'package.json': '{"dependencies":{"direct":"^1.0.0"}}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, {
    lockfileVersion: 2,
    packages: {
      '': { dependencies: { direct: '^1.0.0' } },
      'node_modules/direct': { version: '1.2.3' }
    }
  }, 'npm-shrinkwrap.json');
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      assert.equal(options.redirect, 'error');
      return response({ results: [{}] });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.manifest, 'npm-shrinkwrap.json');
  assert.equal(result.metadata.packageCount, 1);
});

test('fails closed when the npm manifest and lockfile direct dependency sets differ', async (t) => {
  const project = makeProject({
    'package.json': '{"dependencies":{"private-lib":"^1.0.0"}}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3(
    { 'node_modules/other-lib': { version: '1.0.0' } },
    { 'other-lib': '^1.0.0' }
  ));
  const result = await analyzeDependencies(project);

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /private-lib|other-lib/);
});

test('rejects npm lockfile versions outside supported manifest semver ranges', async (t) => {
  const project = makeProject({
    'package.json': '{"dependencies":{"direct":"^1.0.0"}}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3(
    { 'node_modules/direct': { version: '2.0.0' } },
    { direct: '^1.0.0' }
  ));
  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an inconsistent lockfile must fail before OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /direct/);
});

test('matches common npm comparator, tilde, and disjunctive semver ranges', async (t) => {
  const examples = [
    { range: '~1.2.0', version: '1.2.9' },
    { range: '>=1.0.0 <2.0.0', version: '1.9.9' },
    { range: '1.2.x || 2.0.x', version: '2.0.4' }
  ];

  for (const { range, version } of examples) {
    const project = makeProject({
      'package.json': JSON.stringify({ dependencies: { direct: range } })
    });
    t.after(() => fs.rmSync(project, { recursive: true, force: true }));
    writeLock(project, lockV3(
      { 'node_modules/direct': { version } },
      { direct: range }
    ));
    const result = await analyzeDependencies(project, {
      fetch: async (_url, options) => response({
        results: JSON.parse(options.body).queries.map(() => ({}))
      })
    });
    assert.equal(result.status, 'completed', `${version} should satisfy ${range}`);
  }
});

test('resolves npm alias ranges against their target package identity and lockfile version', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({
      dependencies: { alias: 'npm:@scope/real-package@^1.0.0' }
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3(
    {
      'node_modules/alias': {
        name: '@scope/real-package',
        version: '1.2.3'
      }
    },
    { alias: 'npm:@scope/real-package@^1.0.0' }
  ));
  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      const payload = JSON.parse(options.body);
      queried.push(...payload.queries);
      return response({ results: payload.queries.map(() => ({})) });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 1);
  assert.deepEqual(queried.map(({ package: pkg, version }) => ({
    name: pkg.name,
    version
  })), [{ name: '@scope/real-package', version: '1.2.3' }]);

  const inconsistent = makeProject({
    'package.json': JSON.stringify({
      dependencies: { alias: 'npm:@scope/real-package@^1.0.0' }
    })
  });
  t.after(() => fs.rmSync(inconsistent, { recursive: true, force: true }));
  writeLock(inconsistent, lockV3(
    {
      'node_modules/alias': {
        name: '@scope/different-package',
        version: '1.2.3'
      }
    },
    { alias: 'npm:@scope/real-package@^1.0.0' }
  ));
  const mismatch = await analyzeDependencies(inconsistent, {
    fetch: async () => assert.fail('an inconsistent npm alias must fail before OSV')
  });
  assert.equal(mismatch.status, 'failed');
  assert.equal(mismatch.metadata.reason, 'npm_lockfile_invalid');
});

test('reports non-semver npm dependency specifiers as unresolved', async (t) => {
  const project = makeProject({
    'package.json': '{"dependencies":{"direct":"git+https://example.test/direct.git"}}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3(
    { 'node_modules/direct': { version: '1.2.3' } },
    { direct: 'git+https://example.test/direct.git' }
  ));
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => response({
      results: JSON.parse(options.body).queries.map(() => ({}))
    })
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.resolvedCount, 1);
  assert.equal(result.metadata.unresolvedCount, 1);
  assert.deepEqual(result.metadata.unresolvedRanges, [{
    name: 'direct',
    range: 'git+https://example.test/direct.git',
    ecosystem: 'npm',
    manifest: 'package.json'
  }]);
});

test('marks linked npm workspace dependencies unresolved when their identity is not queryable', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({
      workspaces: ['packages/*'],
      dependencies: { 'workspace-app': 'workspace:*' }
    }),
    'packages/app/package.json': JSON.stringify({
      name: 'workspace-app',
      version: '1.0.0'
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, {
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { 'workspace-app': 'workspace:*' } },
      'node_modules/workspace-app': { resolved: 'packages/app', link: true },
      'packages/app': { name: 'workspace-app', version: '1.0.0' }
    }
  });

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an unresolved workspace identity must not query OSV')
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.unresolvedCount, 1);
});

test('allows an explicit privacy opt-out without treating dependencies as clean', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/private-library': { version: '1.2.3' }
  }));
  let fetchCalled = false;
  const result = await analyzeDependencies(project, {
    enabled: false,
    fetch: async () => {
      fetchCalled = true;
      throw new Error('network must be disabled');
    }
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'advisory_query_disabled');
  assert.equal(result.metadata.queriedPackageCount, 0);
  assert.equal(fetchCalled, false);
});

test('treats unsupported ecosystems and absent manifests as unsupported, not clean', async (t) => {
  const project = makeProject({ 'go.mod': 'module example.invalid/app\n' });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  let fetchCalled = false;
  const result = await analyzeDependencies(project, {
    fetch: async () => {
      fetchCalled = true;
      throw new Error('unexpected network request');
    }
  });

  assert.equal(result.status, 'unsupported');
  assert.equal(result.metadata.status, 'unsupported');
  assert.deepEqual(result.metadata.unsupportedFormats, ['Go']);
  assert.equal(fetchCalled, false);
});

test('marks npm manifest without a lockfile incomplete', async (t) => {
  const project = makeProject({ 'package.json': '{"dependencies":{"private-lib":"^1.0.0"}}' });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project, { fetch: async () => assert.fail() });
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_missing');
  assert.equal(result.metadata.discoveredCount, 1);
  assert.equal(result.metadata.declarationsDiscoveredCount, 1);
  assert.equal(result.metadata.resolvedCount, 0);
  assert.equal(result.metadata.unresolvedCount, 1);
  assert.equal(result.metadata.submittedCount, 0);
  assert.equal(result.metadata.inspectedCount, 0);
  assert.equal(result.metadata.skippedCount, 1);
});

test('counts npm dependency declarations across manifests when lockfiles are missing', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({
      dependencies: { 'root-one': '^1.0.0' },
      devDependencies: { 'root-two': '~2.0.0' }
    }),
    'packages/app/package.json': JSON.stringify({
      dependencies: { 'app-one': 'workspace:*' }
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project, { fetch: async () => assert.fail() });
  assert.equal(result.metadata.reason, 'npm_lockfile_missing');
  assert.equal(result.metadata.discoveredCount, 3);
  assert.equal(result.metadata.declarationsDiscoveredCount, 3);
  assert.equal(result.metadata.resolvedCount, 0);
  assert.equal(result.metadata.unresolvedCount, 3);
  assert.equal(result.metadata.skippedCount, 3);
});

test('continues querying resolved Python packages when npm declarations have no lockfile', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({ dependencies: { 'missing-lock-lib': '^1.0.0' } }),
    'requirements.txt': 'requests==2.31.0\n'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const queries = [];
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      const batch = JSON.parse(options.body).queries;
      queries.push(...batch);
      return response({ results: batch.map(() => ({})) });
    }
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'npm_lockfile_missing');
  assert.equal(result.metadata.declarationsDiscoveredCount, 2);
  assert.equal(result.metadata.resolvedCount, 1);
  assert.equal(result.metadata.submittedCount, 1);
  assert.equal(result.metadata.inspectedCount, 1);
  assert.equal(result.metadata.unresolvedCount, 1);
  assert.equal(result.metadata.skippedCount, 1);
  assert.deepEqual(queries.map((query) => query.package.name), ['requests']);
});

test('marks malformed lockfiles and unknown dependency versions incomplete without path disclosure', async (t) => {
  const project = makeProject({
    'package-lock.json': '{"lockfileVersion":3,"packages":{"":{},"node_modules/private-lib":{}}}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project);
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), new RegExp(project.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('rejects npm prerelease versions with leading-zero numeric identifiers', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/library': { version: '1.2.3-01' }
  }, { library: '*' }));
  let fetchCalled = false;
  const result = await analyzeDependencies(project, {
    fetch: async () => {
      fetchCalled = true;
      return response({ results: [] });
    }
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_invalid');
  assert.equal(fetchCalled, false);
});

test('uses OSV version matching across the fixed-version boundary', async (t) => {
  const vulnerableProject = makeProject({});
  const fixedProject = makeProject({});
  t.after(() => fs.rmSync(vulnerableProject, { recursive: true, force: true }));
  t.after(() => fs.rmSync(fixedProject, { recursive: true, force: true }));
  writeLock(vulnerableProject, lockV3({
    'node_modules/transitive': { version: '1.9.9' }
  }));
  writeLock(fixedProject, lockV3({
    'node_modules/transitive': { version: '2.0.0' }
  }));

  const query = async (_url, options) => {
    const version = JSON.parse(options.body).queries[0].version;
    return response({
      results: [version === '1.9.9'
        ? { vulns: [{ id: 'GHSA-test-1234', modified: '2025-01-02T03:04:05Z' }] }
        : {}]
    });
  };
  const vulnerable = await analyzeDependencies(vulnerableProject, {
    fetch: async (url, options) => url.endsWith('/v1/querybatch')
      ? query(url, options)
      : response(advisory())
  });
  const fixed = await analyzeDependencies(fixedProject, { fetch: query });

  assert.equal(vulnerable.findings.length, 1);
  assert.equal(fixed.findings.length, 0);
});

test('deduplicates duplicate name/version records before querying OSV', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/parent': { version: '1.0.0' },
    'node_modules/parent/node_modules/duplicate': { version: '2.0.0' },
    'node_modules/duplicate': { version: '2.0.0' }
  }));
  let queryCount = 0;
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        queryCount += JSON.parse(options.body).queries.length;
        return response({ results: [{}, {}] });
      }
      return response(advisory());
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(queryCount, 2);
});

test('sends only package identity and exact version to OSV, never project content or paths', async (t) => {
  const project = makeProject({
    'src/private.js': 'const TOKEN = "must-not-leave-this-directory";'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/public-library': { version: '1.2.3' }
  }));
  let requestBody;
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      requestBody = JSON.parse(options.body);
      return response({ results: [{}] });
    }
  });

  assert.equal(result.status, 'completed');
  assert.deepEqual(requestBody, {
    queries: [{
      package: { name: 'public-library', ecosystem: 'npm' },
      version: '1.2.3'
    }]
  });
  assert.doesNotMatch(JSON.stringify(requestBody), /must-not-leave|private\.js|luminicent-dependencies-/);
});

test('marks malformed and paginated advisory data incomplete', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({ 'node_modules/transitive': { version: '1.0.0' } }));
  const malformed = await analyzeDependencies(project, {
    fetch: async () => response({ unexpected: [] })
  });
  const paginated = await analyzeDependencies(project, {
    fetch: async () => response({
      results: [{ vulns: [], next_page_token: 'more-results' }]
    })
  });

  assert.equal(malformed.status, 'failed');
  assert.equal(malformed.metadata.reason, 'advisory_data_unavailable_or_invalid');
  assert.equal(paginated.status, 'failed');
  assert.equal(paginated.metadata.reason, 'advisory_data_unavailable_or_invalid');
});

test('reports old advisory modification timestamps without claiming upstream freshness', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({ 'node_modules/transitive': { version: '1.0.0' } }));
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        return response({
          results: [{ vulns: [{ id: 'GHSA-test-1234', modified: '2018-01-02T03:04:05Z' }] }]
        });
      }
      return response(advisory());
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.findings[0].advisoryModified, '2018-01-02T03:04:05.000Z');
  assert.match(result.metadata.freshness, /does not expose a database-wide freshness timestamp/);
});

test('network errors and request timeouts fail closed', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({ 'node_modules/transitive': { version: '1.0.0' } }));
  const networkFailure = await analyzeDependencies(project, {
    fetch: async () => {
      throw new Error('service unavailable');
    }
  });
  const timeout = await analyzeDependencies(project, {
    requestTimeoutMs: 5,
    analysisTimeoutMs: 100,
    fetch: (_url, options) => new Promise((_resolve, reject) => {
      options.signal.addEventListener('abort', () => reject(options.signal.reason), { once: true });
    })
  });

  assert.equal(networkFailure.status, 'failed');
  assert.equal(timeout.status, 'failed');
  assert.equal(timeout.metadata.reason, 'advisory_query_timeout');
  assert.equal(networkFailure.metadata.submittedCount, 1);
  assert.equal(networkFailure.metadata.inspectedCount, 0);
  assert.equal(networkFailure.metadata.skippedCount, 0);
  assert.equal(networkFailure.metadata.advisoryCount, null);
  assert.equal(timeout.metadata.submittedCount, 1);
  assert.equal(timeout.metadata.inspectedCount, 0);
});

test('unsupported severity is preserved as Unknown rather than guessed', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({ 'node_modules/transitive': { version: '1.0.0' } }));
  const result = await analyzeDependencies(project, {
    fetch: async (url) => url.endsWith('/v1/querybatch')
      ? response({ results: [{ vulns: [{ id: 'GHSA-test-1234', modified: '2025-01-02T03:04:05Z' }] }] })
      : response({ ...advisory(), affected: [{ package: { ecosystem: 'npm', name: 'transitive' } }] })
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.findings[0].severity, 'Unknown');
  assert.equal(result.findings[0].fixedVersion, null);
});

test('omits fixed-version guidance when OSV affected ranges disagree', async (t) => {
  const project = makeProject({});
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, lockV3({
    'node_modules/transitive': { version: '1.0.0' }
  }));
  const result = await analyzeDependencies(project, {
    fetch: async (url) => url.endsWith('/v1/querybatch')
      ? response({ results: [{ vulns: [{ id: 'GHSA-test-1234', modified: '2025-01-02T03:04:05Z' }] }] })
      : response({
        ...advisory(),
        affected: [{
          package: { ecosystem: 'npm', name: 'transitive' },
          ranges: [
            { events: [{ introduced: '1.0.0' }, { fixed: '2.0.0' }] },
            { events: [{ introduced: '1.0.0' }, { fixed: '3.0.0' }] }
          ],
          database_specific: { severity: 'HIGH' }
        }]
      })
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.findings[0].fixedVersion, null);
});

test('discovers npm workspace dependencies once from the root lockfile', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({
      workspaces: ['packages/*'],
      dependencies: { rootDependency: '^1.0.0' }
    }),
    'packages/app/package.json': JSON.stringify({
      name: 'workspace-app',
      dependencies: { workspaceDependency: '^2.0.0' }
    }),
    'packages/app/package-lock.json': '{malformed but covered by the root lock}'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, {
    name: 'fixture',
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { rootDependency: '^1.0.0' } },
      'node_modules/rootDependency': { version: '1.2.0' },
      'node_modules/workspaceDependency': { version: '2.3.0' },
      'node_modules/workspace-app': {
        resolved: 'packages/app',
        link: true
      },
      'packages/app': {
        name: 'workspace-app',
        version: '1.0.0',
        dependencies: { workspaceDependency: '^2.0.0' }
      }
    }
  });

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      const queries = JSON.parse(options.body).queries;
      queried.push(...queries);
      return response({ results: queries.map(() => ({})) });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.manifestCount, 1);
  assert.equal(result.metadata.packageCount, 2);
  assert.deepEqual(queried.map((query) => query.package.name).sort(), [
    'rootDependency',
    'workspaceDependency'
  ]);
});

test('does not assume unsupported workspace glob patterns are covered', async (t) => {
  const project = makeProject({
    'package.json': JSON.stringify({ workspaces: ['packages/{app,cli}'] }),
    'packages/app/package.json': JSON.stringify({ name: 'workspace-app' })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  writeLock(project, {
    name: 'fixture',
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/workspace-app': { resolved: 'packages/app', link: true },
      'packages/app': { name: 'workspace-app', version: '1.0.0' }
    }
  });

  const result = await analyzeDependencies(project);
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_missing');
});

test('deduplicates identical dependencies across independent nested npm projects', async (t) => {
  const lock = lockV3({
    'node_modules/shared-library': { version: '1.2.3' }
  }, { 'shared-library': '^1.0.0' });
  const project = makeProject({
    'apps/one/package.json': JSON.stringify({ dependencies: { 'shared-library': '^1.0.0' } }),
    'apps/one/package-lock.json': JSON.stringify(lock),
    'apps/two/package.json': JSON.stringify({ dependencies: { 'shared-library': '^1.0.0' } }),
    'apps/two/package-lock.json': JSON.stringify(lock)
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  let queriedCount = 0;
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      queriedCount += JSON.parse(options.body).queries.length;
      return response({ results: [{}] });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.manifestCount, 2);
  assert.equal(result.metadata.packageCount, 1);
  assert.equal(queriedCount, 1);
});

test('detects unsupported ecosystems nested alongside supported npm projects', async (t) => {
  const project = makeProject({
    'package-lock.json': JSON.stringify(lockV3({
      'node_modules/library-a': { version: '1.2.3' }
    })),
    'services/api/go.mod': 'module example.invalid/api\n',
    'tools/worker/pyproject.toml': '[project]\nname = "worker"\n',
    'mobile/Cargo.toml': '[package]\nname = "mobile"\n'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => response({
      results: JSON.parse(options.body).queries.map(() => ({}))
    })
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unsupported_dependency_formats');
  assert.deepEqual(result.metadata.unsupportedFormats, ['Python', 'Rust', 'Go'].sort());
});

test('marks malformed nested npm manifests incomplete without leaking paths', async (t) => {
  const project = makeProject({
    'services/api/package.json': '{malformed',
    'services/api/package-lock.json': JSON.stringify(lockV3({
      'node_modules/library-a': { version: '1.2.3' }
    }))
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('invalid nested manifests must fail before OSV')
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), new RegExp(project.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('marks nested npm manifests without lockfiles incomplete even when the root has a lockfile', async (t) => {
  const project = makeProject({
    'package-lock.json': JSON.stringify(lockV3({})),
    'apps/service/package.json': JSON.stringify({
      dependencies: { 'nested-library': '^1.0.0' }
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('unlocked nested dependencies must fail before OSV')
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'npm_lockfile_missing');
});

test('does not follow dependency symlinks and reports incomplete inventory', async (t) => {
  const project = makeProject({
    'package-lock.json': JSON.stringify(lockV3({
      'node_modules/library-a': { version: '1.2.3' }
    }))
  });
  const outside = makeProject({ 'go.mod': 'module example.invalid/outside\n' });
  t.after(() => {
    fs.rmSync(project, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  });
  fs.symlinkSync(
    outside,
    path.join(project, 'linked-project'),
    process.platform === 'win32' ? 'junction' : 'dir'
  );

  let fetchCalled = false;
  const result = await analyzeDependencies(project, {
    fetch: async () => { fetchCalled = true; return response({ results: [] }); }
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'dependency_symlink_skipped');
  assert.equal(result.metadata.inventory.skippedSymlinkCount, 1);
  assert.equal(fetchCalled, false);
});

test('fails closed at inventory depth, entry-count, and total-byte limits', async (t) => {
  const deepProject = makeProject({});
  t.after(() => fs.rmSync(deepProject, { recursive: true, force: true }));
  const deepDirectory = Array.from({ length: 33 }, (_value, index) => `d${index}`).join(path.sep);
  writeNestedFile(deepProject, path.join(deepDirectory, 'go.mod'), 'module deep\n');
  const depthResult = await analyzeDependencies(deepProject);
  assert.equal(depthResult.status, 'failed');
  assert.equal(depthResult.metadata.reason, 'dependency_depth_limit_exceeded');

  const entryProject = makeProject({});
  t.after(() => fs.rmSync(entryProject, { recursive: true, force: true }));
  for (let index = 0; index < 10001; index += 1) {
    fs.writeFileSync(path.join(entryProject, `untracked-${index}.txt`), '');
  }
  const entryResult = await analyzeDependencies(entryProject);
  assert.equal(entryResult.status, 'failed');
  assert.equal(entryResult.metadata.reason, 'dependency_entry_limit_exceeded');

  const sizeProject = makeProject({});
  t.after(() => fs.rmSync(sizeProject, { recursive: true, force: true }));
  for (let index = 0; index < 6; index += 1) {
    writeNestedFile(
      sizeProject,
      `modules/${index}/go.mod`,
      Buffer.alloc(9 * 1024 * 1024, 0x61)
    );
  }
  const sizeResult = await analyzeDependencies(sizeProject);
  assert.equal(sizeResult.status, 'failed');
  assert.equal(sizeResult.metadata.reason, 'dependency_total_size_limit_exceeded');
});

test('parses poetry.lock with pyproject.toml distinguishing direct and transitive dependencies', async (t) => {
  const project = makeProject({
    'poetry.lock': `
[[package]]
name = "requests"
version = "2.31.0"
description = "HTTP library"
optional = false
python-versions = ">=3.7"

[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "urllib3"
version = "1.26.15"
description = "HTTP library"
optional = false
python-versions = ">=3.7"
`,
    'pyproject.toml': `
[tool.poetry]
name = "my-service"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.10"
requests = "^2.31.0"
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        const payload = JSON.parse(options.body);
        queried.push(...payload.queries);
        return response({
          results: payload.queries.map((q) =>
            q.package.name === 'urllib3'
              ? { vulns: [{ id: 'GHSA-test-urllib3', modified: '2025-01-02T03:04:05Z' }] }
              : {}
          )
        });
      }
      return response({
        id: 'GHSA-test-urllib3',
        summary: 'Urllib3 redirect leak',
        aliases: ['CVE-2023-45803'],
        modified: '2025-01-02T03:04:05Z',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
        affected: [{
          package: { ecosystem: 'PyPI', name: 'urllib3' },
          ranges: [{
            type: 'ECOSYSTEM',
            events: [{ introduced: '1.26.0' }, { fixed: '1.26.18' }]
          }],
          database_specific: { severity: 'HIGH' }
        }]
      });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(result.metadata.queriedPackageCount, 2);
  assert.equal(result.metadata.advisoryCount, 1);
  assert.equal(result.metadata.transitiveCoverage, true);
  assert.equal(queried.length, 2);
  assert.equal(queried[0].package.ecosystem, 'PyPI');

  const finding = result.findings[0];
  assert.equal(finding.dependency.package, 'urllib3');
  assert.equal(finding.dependency.ecosystem, 'PyPI');
  assert.equal(finding.dependency.relationship, 'transitive');
  assert.equal(finding.dependency.installedVersion, '1.26.15');
  assert.equal(finding.severity, 'High');
  assert.equal(finding.fixedVersion, '1.26.18');
  assert.deepEqual(finding.cveIds, ['CVE-2023-45803']);
  assert.equal(finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
  assert.equal(finding.remediation, 'Upgrade urllib3 to 1.26.18 or later.');
});

test('parses uv.lock with pyproject.toml and preserves direct/transitive PyPI identities', async (t) => {
  const project = makeProject({
    'uv.lock': `
version = 1
requires-python = ">=3.10"

[[package]]
name = "fixture"
version = "1.0.0"
source = { editable = "." }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "1.26.15"
source = { registry = "https://pypi.org/simple" }
`,
    'pyproject.toml': `
[project]
name = "fixture"
version = "1.0.0"
dependencies = ["requests>=2.31,<3"]
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        const queries = JSON.parse(options.body).queries;
        queried.push(...queries);
        return response({
          results: queries.map((query) =>
            query.package.name === 'urllib3'
              ? { vulns: [{ id: 'GHSA-uv-lock-test', modified: '2025-01-02T03:04:05Z' }] }
              : {}
          )
        });
      }
      return response({
        id: 'GHSA-uv-lock-test',
        summary: 'Synthetic urllib3 advisory for lockfile integration testing',
        modified: '2025-01-02T03:04:05Z',
        affected: [{
          package: { ecosystem: 'PyPI', name: 'urllib3' },
          ranges: [{
            type: 'ECOSYSTEM',
            events: [{ introduced: '1.26.0' }, { fixed: '1.27.0' }]
          }],
          database_specific: { severity: 'HIGH' }
        }]
      });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.manifest, 'uv.lock');
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(result.metadata.transitiveCoverage, true);
  assert.equal(result.metadata.declarationsDiscoveredCount, 1);
  assert.deepEqual(queried.map((query) => query.package.name).sort(), [
    'requests',
    'urllib3'
  ]);
  assert.deepEqual(
    result.findings.map((finding) => [
      finding.dependency.package,
      finding.dependency.relationship
    ]),
    [['urllib3', 'transitive']]
  );
});

test('marks uv.lock without pyproject.toml as incomplete transitive coverage', async (t) => {
  const project = makeProject({
    'uv.lock': `
version = 1
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      assert.ok(url.endsWith('/v1/querybatch'));
      const queries = JSON.parse(options.body).queries;
      return response({ results: queries.map(() => ({})) });
    }
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'transitive_coverage_incomplete');
  assert.equal(result.metadata.transitiveCoverage, false);
});

test('marks non-PyPI uv.lock sources unresolved instead of querying by a guessed identity', async (t) => {
  const project = makeProject({
    'uv.lock': `
version = 1
[[package]]
name = "private-package"
version = "1.2.3"
source = { registry = "https://packages.example/simple" }
`,
    'pyproject.toml': `
[project]
name = "fixture"
version = "1.0.0"
dependencies = ["private-package==1.2.3"]
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('unresolved private package identity must not query OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.unresolvedCount, 1);
});

test('rejects unsupported uv.lock format versions before advisory queries', async (t) => {
  const project = makeProject({
    'uv.lock': `
version = 2
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
`,
    'pyproject.toml': `
[project]
name = "fixture"
version = "1.0.0"
dependencies = ["requests==2.31.0"]
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('unsupported uv.lock versions must not query OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
});

test('checks PEP 621 dependency ranges against Poetry locked versions', async (t) => {
  const project = makeProject({
    'poetry.lock': '[[package]]\nname = "requests"\nversion = "2.30.0"\n',
    'pyproject.toml': `
[project]
name = "fixture"
version = "1.0.0"
dependencies = [
  "requests>=2.31,<3.0",
]
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an inconsistent lockfile must fail before OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /requests/);
});

test('checks inline PEP 621 dependency arrays against Poetry locked versions', async (t) => {
  const project = makeProject({
    'poetry.lock': '[[package]]\nname = "requests"\nversion = "2.30.0"\n',
    'pyproject.toml': `
[project]
name = "fixture"
version = "1.0.0"
dependencies = ["requests>=2.31,<3.0"]
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an inconsistent lockfile must fail before OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /requests/);
});

test('rejects Poetry lock versions that violate a supported PyPI constraint', async (t) => {
  const project = makeProject({
    'poetry.lock': `
[[package]]
name = "requests"
version = "2.30.0"
`,
    'pyproject.toml': `
[tool.poetry.dependencies]
python = "^3.10"
requests = "^2.31.0"
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an inconsistent lockfile must fail before OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /requests/);
});

test('matches supported PEP 440 and Poetry range forms against locked versions', async (t) => {
  const examples = [
    { constraint: '>=2.30,<2.32', version: '2.31.4' },
    { constraint: '~2.31', version: '2.31.4' },
    { constraint: '^0.2.0', version: '0.2.9' },
    { constraint: '~=2.31.0', version: '2.31.4' }
  ];

  for (const { constraint, version } of examples) {
    const project = makeProject({
      'poetry.lock': `[[package]]\nname = "requests"\nversion = "${version}"\n`,
      'pyproject.toml': `[tool.poetry.dependencies]\nrequests = { version = "${constraint}" }\n`
    });
    t.after(() => fs.rmSync(project, { recursive: true, force: true }));
    const result = await analyzeDependencies(project, {
      fetch: async (_url, options) => response({
        results: JSON.parse(options.body).queries.map(() => ({}))
      })
    });
    assert.equal(result.status, 'completed', `${version} should satisfy ${constraint}`);
  }
});

test('reports unsupported Poetry dependency sources as unresolved', async (t) => {
  const project = makeProject({
    'poetry.lock': `
[[package]]
name = "requests"
version = "2.31.0"
`,
    'pyproject.toml': `
[tool.poetry.dependencies]
python = "^3.10"
requests = { git = "source" }
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => response({
      results: JSON.parse(options.body).queries.map(() => ({}))
    })
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.unresolvedCount, 1);
  assert.equal(result.metadata.unresolvedRanges[0].range, '{ git = "source" }');
});

test('marks prerelease and local Poetry versions unresolved when constraints omit those labels', async (t) => {
  const examples = ['2.31.0rc1', '2.31.0+build.1'];

  for (const version of examples) {
    const project = makeProject({
      'poetry.lock': `[[package]]\nname = "requests"\nversion = "${version}"\n`,
      'pyproject.toml': '[tool.poetry.dependencies]\nrequests = ">=2.30.0"\n'
    });
    t.after(() => fs.rmSync(project, { recursive: true, force: true }));
    const result = await analyzeDependencies(project, {
      fetch: async (_url, options) => response({
        results: JSON.parse(options.body).queries.map(() => ({}))
      })
    });
    assert.equal(result.metadata.status, 'partial', version);
    assert.equal(result.metadata.reason, 'unresolved_dependency_ranges', version);
  }
});

test('rejects Pipfile.lock versions that violate a supported PyPI constraint', async (t) => {
  const project = makeProject({
    'Pipfile': '[packages]\nrequests = ">=2.31,<3.0"\n',
    'Pipfile.lock': JSON.stringify({
      default: { requests: { version: '==2.30.0' } },
      develop: {}
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('an inconsistent lockfile must fail before OSV')
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), /requests/);
});

test('parses Pipfile.lock with Pipfile distinguishing direct and transitive dependencies', async (t) => {
  const project = makeProject({
    'Pipfile.lock': JSON.stringify({
      default: {
        flask: { version: '==2.2.5' },
        jinja2: { version: '==3.1.2' }
      },
      develop: {
        pytest: { version: '==7.4.0' }
      }
    }),
    'Pipfile': `
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
flask = "*"

[dev-packages]
pytest = "*"
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        const payload = JSON.parse(options.body);
        return response({
          results: payload.queries.map((q) =>
            q.package.name === 'flask'
              ? { vulns: [{ id: 'GHSA-flask-vuln', modified: '2025-01-02T03:04:05Z' }] }
              : q.package.name === 'jinja2'
                ? { vulns: [{ id: 'GHSA-jinja-vuln', modified: '2025-01-02T03:04:05Z' }] }
                : {}
          )
        });
      }
      const id = decodeURIComponent(url.split('/').at(-1));
      const pkg = id.includes('flask') ? 'flask' : 'jinja2';
      return response({
        id,
        summary: `${pkg} vulnerability`,
        aliases: [`CVE-2023-${pkg}`],
        modified: '2025-01-02T03:04:05Z',
        severity: [{ type: 'CVSS_V3', score: '7.5' }],
        affected: [{
          package: { ecosystem: 'PyPI', name: pkg },
          ranges: [{
            type: 'ECOSYSTEM',
            events: [{ introduced: '2.0.0' }, { fixed: '3.0.0' }]
          }],
          database_specific: { severity: 'HIGH' }
        }]
      });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 3);
  assert.equal(result.metadata.advisoryCount, 2);

  const flaskFinding = result.findings.find((f) => f.dependency.package === 'flask');
  const jinjaFinding = result.findings.find((f) => f.dependency.package === 'jinja2');
  assert.equal(flaskFinding.dependency.relationship, 'direct');
  assert.equal(jinjaFinding.dependency.relationship, 'transitive');
});

test('parses requirements.txt exact pins as resolved dependencies and reports incomplete transitive coverage', async (t) => {
  const project = makeProject({
    'requirements.txt': `
# Core pinned dependencies
requests==2.28.0
urllib3 == 1.26.5 ; python_version >= '3.8'
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        const payload = JSON.parse(options.body);
        queried.push(...payload.queries);
        return response({ results: payload.queries.map(() => ({})) });
      }
      return response({});
    }
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'transitive_coverage_incomplete');
  assert.equal(result.metadata.transitiveCoverage, false);
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(queried.length, 2);
  assert.equal(queried[0].package.name, 'requests');
  assert.equal(queried[0].package.ecosystem, 'PyPI');
  assert.equal(queried[1].package.name, 'urllib3');
});

test('detects unpinned ranges in requirements.txt and reports unresolved_dependency_ranges', async (t) => {
  const project = makeProject({
    'requirements.txt': `
requests >= 2.0.0
flask ~= 2.2
gunicorn
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => response({
      results: JSON.parse(options.body).queries.map(() => ({}))
    })
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.packageCount, 0);
  assert.equal(result.metadata.discoveredCount, 3);
  assert.equal(result.metadata.declarationsDiscoveredCount, 3);
  assert.equal(result.metadata.resolvedCount, 0);
  assert.equal(result.metadata.unresolvedCount, 3);
  assert.equal(result.metadata.inspectedCount, 0);
  assert.equal(result.metadata.submittedCount, 0);
  assert.equal(result.metadata.skippedCount, 3);
  assert.equal(result.metadata.queriedPackageCount, 0);
  assert.equal(result.metadata.advisoryCount, 0);
  assert.equal(result.metadata.unresolvedRanges.length, 3);
  assert.equal(result.metadata.unresolvedRanges[0].name, 'requests');
});

test('reports unresolved requirements includes and editable dependencies without exposing source paths', async (t) => {
  const project = makeProject({
    'requirements.txt': `
-r private-constraints.txt
-e git+https://private.example/repository.git
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('unresolved requirements must not query OSV')
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.unresolvedCount, 2);
  assert.deepEqual(result.metadata.unresolvedRanges.map(({ name }) => name), [
    'requirements-include',
    'editable-requirement'
  ]);
  assert.doesNotMatch(JSON.stringify(result), /private-constraints|private\.example/);
});

test('does not normalize Pipfile.lock version ranges into exact package versions', async (t) => {
  const project = makeProject({
    'Pipfile.lock': JSON.stringify({
      default: {
        requests: { version: '==2.31.0' },
        unresolved: { version: '>=1.0.0' }
      },
      develop: {}
    })
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (_url, options) => {
      const queries = JSON.parse(options.body).queries;
      queried.push(...queries);
      return response({ results: queries.map(() => ({})) });
    }
  });

  assert.equal(result.metadata.status, 'partial');
  assert.equal(result.metadata.reason, 'unresolved_dependency_ranges');
  assert.equal(result.metadata.discoveredCount, 2);
  assert.equal(result.metadata.declarationsDiscoveredCount, 2);
  assert.equal(result.metadata.resolvedCount, 1);
  assert.equal(result.metadata.unresolvedCount, 1);
  assert.equal(result.metadata.inspectedCount, 1);
  assert.equal(result.metadata.submittedCount, 1);
  assert.equal(result.metadata.skippedCount, 1);
  assert.deepEqual(queried.map((query) => query.package.name), ['requests']);
  assert.equal(result.metadata.unresolvedRanges[0].name, 'unresolved');
});

test('decodes BOM-prefixed npm lockfiles and reports invalid lockfile encoding with its relative path', async (t) => {
  const project = makeProject({
    'package-lock.json': Buffer.concat([
      Buffer.from([0xEF, 0xBB, 0xBF]),
      Buffer.from(JSON.stringify(lockV3({
        'node_modules/library-a': { version: '1.2.3' }
      })), 'utf8')
    ])
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const completed = await analyzeDependencies(project, {
    fetch: async (_url, options) => response({
      results: JSON.parse(options.body).queries.map(() => ({}))
    })
  });
  assert.equal(completed.metadata.packageCount, 1);
  assert.equal(completed.status, 'completed');

  const invalidProject = makeProject({
    'package-lock.json': Buffer.from([0x7B, 0xFF, 0x7D])
  });
  t.after(() => fs.rmSync(invalidProject, { recursive: true, force: true }));
  const invalid = await analyzeDependencies(invalidProject, {
    fetch: async () => assert.fail('invalid UTF-8 must fail before OSV')
  });

  assert.equal(invalid.status, 'failed');
  assert.equal(invalid.metadata.reason, 'dependency_file_invalid_encoding');
  assert.equal(invalid.metadata.file, 'package-lock.json');
  assert.equal(invalid.metadata.packageCount, null);
});

test('marks missing python lockfile when pyproject.toml or Pipfile is unpinned and unfulfilled', async (t) => {
  const poetryProject = makeProject({
    'pyproject.toml': `
[tool.poetry]
name = "service"
version = "0.1.0"

[tool.poetry.dependencies]
requests = "^2.28.0"
`
  });
  t.after(() => fs.rmSync(poetryProject, { recursive: true, force: true }));

  const poetryResult = await analyzeDependencies(poetryProject, {
    fetch: async () => assert.fail('should not query OSV')
  });
  assert.equal(poetryResult.status, 'failed');
  assert.equal(poetryResult.metadata.reason, 'python_lockfile_missing');

  const pipfileProject = makeProject({
    'Pipfile': `
[packages]
requests = "*"
`
  });
  t.after(() => fs.rmSync(pipfileProject, { recursive: true, force: true }));

  const pipfileResult = await analyzeDependencies(pipfileProject, {
    fetch: async () => assert.fail('should not query OSV')
  });
  assert.equal(pipfileResult.status, 'failed');
  assert.equal(pipfileResult.metadata.reason, 'python_lockfile_missing');
});

test('marks malformed python lockfiles as python_lockfile_invalid without leaking paths', async (t) => {
  const project = makeProject({
    'Pipfile.lock': '{malformed-json'
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => assert.fail('should not query OSV')
  });
  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'python_lockfile_invalid');
  assert.doesNotMatch(JSON.stringify(result), new RegExp(project.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('non-lexicographic ecosystem-aware version comparison for SemVer and PEP 440', () => {
  // SemVer: numeric vs lexicographic
  assert.equal(compareVersions('1.10.0', '1.2.0', 'npm') > 0, true);
  assert.equal(compareVersions('1.2.0', '1.10.0', 'npm') < 0, true);
  assert.equal(compareVersions('1.0.0-rc.1', '1.0.0', 'npm') < 0, true);
  assert.equal(compareVersions('1.0.0', '1.0.0-rc.1', 'npm') > 0, true);
  assert.equal(compareVersions('1.0.0', '1.0.0', 'npm'), 0);

  // PEP 440: numeric vs lexicographic
  assert.equal(compareVersions('2.10.0', '2.2.0', 'PyPI') > 0, true);
  assert.equal(compareVersions('2.2.0', '2.10.0', 'PyPI') < 0, true);
  assert.equal(compareVersions('1.0.0a1', '1.0.0', 'PyPI') < 0, true);
  assert.equal(compareVersions('1.0.0.post1', '1.0.0', 'PyPI') > 0, true);
  assert.equal(compareVersions('1.0.0.dev1', '1.0.0', 'PyPI') < 0, true);
  assert.equal(compareVersions('2.0.0', '2.0.0', 'PyPI'), 0);
});

test('orders PEP 440 aliases, development releases, and local versions correctly', () => {
  assert.equal(compareVersions('1.0.0alpha1', '1.0.0a1', 'PyPI'), 0);
  assert.equal(compareVersions('1.0.0beta1', '1.0.0b1', 'PyPI'), 0);
  assert.equal(compareVersions('1.0.0preview1', '1.0.0rc1', 'PyPI'), 0);
  assert.equal(compareVersions('1.0.0dev1', '1.0.0a1.dev1', 'PyPI') < 0, true);
  assert.equal(compareVersions('1.0.0a1.dev1', '1.0.0a1', 'PyPI') < 0, true);
  assert.equal(compareVersions('1.0.0.post0.dev1', '1.0.0', 'PyPI') > 0, true);
  assert.equal(compareVersions('1.0.0+abc', '1.0.0', 'PyPI') > 0, true);
  assert.equal(compareVersions('1.0.0+1', '1.0.0+abc', 'PyPI') > 0, true);
});

test('multi-ecosystem polyglot repository queries both npm and PyPI in batch', async (t) => {
  const project = makeProject({
    'package-lock.json': JSON.stringify(lockV3({
      'node_modules/library-a': { version: '1.2.3' }
    })),
    'poetry.lock': `
[[package]]
name = "requests"
version = "2.31.0"
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const queried = [];
  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        const payload = JSON.parse(options.body);
        queried.push(...payload.queries);
        return response({ results: payload.queries.map(() => ({})) });
      }
      return response({});
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 2);
  assert.equal(result.metadata.queriedPackageCount, 2);
  assert.equal(result.metadata.manifestCount, 2);
  assert.equal(result.metadata.manifest, 'multiple');

  assert.equal(queried.length, 2);
  assert.equal(queried.some((q) => q.package.ecosystem === 'npm' && q.package.name === 'library-a'), true);
  assert.equal(queried.some((q) => q.package.ecosystem === 'PyPI' && q.package.name === 'requests'), true);
});

test('deduplicates repeated advisories across multiple manifests while preserving references', async (t) => {
  const project = makeProject({
    'services/api/package-lock.json': JSON.stringify(lockV3({
      'node_modules/shared-pkg': { version: '1.0.0' }
    })),
    'services/web/package-lock.json': JSON.stringify(lockV3({
      'node_modules/shared-pkg': { version: '1.0.0' }
    }))
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        return response({
          results: [{ vulns: [{ id: 'GHSA-shared-vuln', modified: '2025-01-02T03:04:05Z' }] }]
        });
      }
      return response({
        id: 'GHSA-shared-vuln',
        summary: 'Shared vulnerability',
        aliases: ['CVE-2024-9999'],
        modified: '2025-01-02T03:04:05Z',
        affected: [{
          package: { ecosystem: 'npm', name: 'shared-pkg' },
          ranges: [{
            type: 'SEMVER',
            events: [{ introduced: '1.0.0' }, { fixed: '1.0.1' }]
          }]
        }]
      });
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.metadata.packageCount, 1);
  assert.equal(result.metadata.advisoryCount, 1);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].dependency.package, 'shared-pkg');
});

test('handles empty successful advisory responses without creating findings', async (t) => {
  const project = makeProject({
    'poetry.lock': `
[[package]]
name = "secure-pkg"
version = "3.0.0"
`
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async (url, options) => {
      if (url.endsWith('/v1/querybatch')) {
        return response({ results: [{ vulns: [] }] });
      }
      return response({});
    }
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.findings.length, 0);
  assert.equal(result.metadata.advisoryCount, 0);
  assert.equal(result.metadata.packageCount, 1);
  assert.equal(result.metadata.queriedPackageCount, 1);
});

test('handles OSV rate limit HTTP 429 safely failing closed', async (t) => {
  const project = makeProject({
    'package-lock.json': JSON.stringify(lockV3({
      'node_modules/library-a': { version: '1.0.0' }
    }))
  });
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));

  const result = await analyzeDependencies(project, {
    fetch: async () => response({ message: 'Rate limit exceeded' }, 429)
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.metadata.reason, 'advisory_data_unavailable_or_invalid');
  assert.equal(result.findings.length, 0);
});
