import {
  getNodeLocation,
  getMemberExpressionPath,
  isStringLiteral,
  getStringValue,
  isCallTo,
  isNewExpression
} from '../traversal.js';
import { SINK_CONTEXTS } from './taintSanitizers.js';

const CHILD_PROCESS_API_NAMES = new Set([
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync'
]);
const PROTOTYPE_MUTATION_APIS = new Set([
  'Object.assign',
  'Object.setPrototypeOf',
  'Object.defineProperty',
  'Object.defineProperties',
  'Reflect.setPrototypeOf',
  'Reflect.set',
  'Reflect.defineProperty'
]);
const FILE_SYSTEM_MODULES = new Set([
  'fs',
  'node:fs',
  'fs/promises',
  'node:fs/promises'
]);
const FILE_SYSTEM_PATH_APIS = new Set([
  'access',
  'accessSync',
  'appendFile',
  'appendFileSync',
  'copyFile',
  'copyFileSync',
  'createReadStream',
  'createWriteStream',
  'existsSync',
  'lstat',
  'lstatSync',
  'mkdir',
  'mkdirSync',
  'open',
  'openSync',
  'readFile',
  'readFileSync',
  'readdir',
  'readdirSync',
  'rename',
  'rm',
  'rmSync',
  'stat',
  'statSync',
  'unlink',
  'unlinkSync',
  'writeFile',
  'writeFileSync'
]);
const NETWORK_MODULES = new Set([
  'http',
  'node:http',
  'https',
  'node:https',
  'axios',
  'got',
  'node-fetch'
]);
const HTTP_REQUEST_APIS = new Set(['get', 'request']);
const HTTP_CLIENT_APIS = new Set([
  'default',
  'delete',
  'get',
  'head',
  'options',
  'patch',
  'post',
  'put'
]);
const REDIRECT_RESPONSE_RECEIVERS = new Set(['res', 'response', 'reply']);
const NOSQL_MODULES = new Set(['mongodb', 'mongoose']);
const NOSQL_APIS = new Set([
  'find',
  'findOne',
  'findMany',
  'aggregate',
  'count',
  'countDocuments',
  'deleteOne',
  'deleteMany',
  'updateOne',
  'updateMany',
  'replaceOne'
]);
const LDAP_MODULES = new Set(['ldapjs']);
const LDAP_APIS = new Set(['search']);
const XPATH_MODULES = new Set(['xpath']);

/**
 * Extracts options properties from an ObjectExpression AST node.
 */
export function extractOptionsFromObjectNode(optionsNode) {
  if (!optionsNode || optionsNode.type !== 'ObjectExpression') return null;
  const opts = {};
  for (const prop of optionsNode.properties || []) {
    if (prop.type === 'Property' || prop.type === 'ObjectProperty') {
      const keyName = prop.key.type === 'Identifier' ? prop.key.name : getStringValue(prop.key);
      if (keyName === 'shell') {
        if (prop.value.type === 'BooleanLiteral') {
          opts.shell = prop.value.value;
        } else if (prop.value.type === 'StringLiteral') {
          opts.shell = prop.value.value.length > 0;
        } else if (prop.value.type === 'Literal') {
          opts.shell = Boolean(prop.value.value);
        } else if (prop.value.type === 'Identifier') {
          if (prop.value.name === 'true') opts.shell = true;
          else if (prop.value.name === 'false') opts.shell = false;
          else opts.shell = 'ambiguous';
        } else {
          opts.shell = 'ambiguous';
        }
      } else if (keyName) {
        opts[keyName] = true;
      }
    }
  }
  return opts;
}

/**
 * Resolves an options descriptor from an AST node (inline ObjectExpression or Identifier via lexical scope).
 */
export function extractOptionsFromNode(optionsNode, scope = null) {
  if (!optionsNode) return null;
  if (optionsNode.type === 'ObjectExpression') {
    return extractOptionsFromObjectNode(optionsNode);
  }
  if (optionsNode.type === 'Identifier' && scope && typeof scope.getOption === 'function') {
    return scope.getOption(optionsNode.name);
  }
  return null;
}

/**
 * Inspects an AST CallExpression or NewExpression to determine if it is a security-sensitive sink.
 *
 * @param {Object} node - AST node (CallExpression or NewExpression)
 * @param {string} sourceCode - Raw source code
 * @param {Map|null} aliases - Aliased imports map
 * @param {TaintScope|null} scope - Current lexical scope for variable-backed options resolution
 * @returns {Object|null} Sink descriptor or null
 */
export function inspectSecuritySink(
  node,
  sourceCode = '',
  aliases = null,
  scope = null,
  sinkProvenanceResolver = null
) {
  if (!node) return null;

  const loc = getNodeLocation(node);
  const args = node.arguments || [];
  const sinkProvenance = sinkProvenanceResolver?.resolveCall(node) || {
    status: 'unknown',
    resolution: 'provenance_not_available'
  };
  const sinkSpan = Number.isInteger(node.start) && Number.isInteger(node.end)
    ? { start: node.start, end: node.end }
    : null;
  const sinkExpression = node.callee?.start !== undefined && node.callee?.end !== undefined
    ? sourceCode.slice(node.callee.start, node.callee.end)
    : null;

  const prototypeMutationApi = getMemberExpressionPath(node.callee);
  if (node.type === 'CallExpression' &&
    PROTOTYPE_MUTATION_APIS.has(prototypeMutationApi) &&
    sinkProvenanceResolver?.hasLexicalBinding?.(
      prototypeMutationApi.startsWith('Reflect.') ? 'Reflect' : 'Object',
      node.callee
    ) !== true &&
    getMemberExpressionPath(args[0]) === 'Object.prototype' &&
    sinkProvenanceResolver?.hasLexicalBinding?.('Object', args[0]) !== true &&
    args.length > 1) {
    const targetArgIndices = prototypeMutationApi === 'Object.assign'
      ? args.slice(1).map((_, index) => index + 1)
      : ['Object.defineProperty', 'Reflect.set', 'Reflect.defineProperty']
        .includes(prototypeMutationApi)
        ? [1, 2]
        : prototypeMutationApi === 'Object.defineProperties'
          ? [1]
          : [1];
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.PROTOTYPE_POLLUTION,
      requiresFrameworkSource: false,
      ruleId: 'LUM-PROT-001',
      checkId: 'prototype_pollution_pattern_search',
      category: 'prototype_pollution',
      cwe: ['CWE-1321'],
      severity: 'High',
      confidence: 'medium',
      title: 'Untrusted data mutates Object.prototype',
      description: 'Untrusted data is passed to an API that mutates Object.prototype, allowing attacker-controlled properties to affect unrelated objects.',
      remediation: 'Avoid merging untrusted objects into Object.prototype. Validate and copy only explicitly allowed own properties into isolated objects.',
      recommendation: 'Avoid merging untrusted objects into Object.prototype. Validate and copy only explicitly allowed own properties into isolated objects.',
      targetArgIndices,
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      evidence: 'untrusted input passed to Object.prototype mutation (<redacted>)',
      severityRationale: 'High: attacker-controlled properties are applied to the global Object.prototype, but runtime reachability is not established.'
    };
  }

  if (node.type === 'CallExpression' &&
    sinkProvenance.module === 'ejs' &&
    sinkProvenance.api === 'render' &&
    sinkProvenance.status !== 'locally_defined' &&
    args.length > 0) {
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.TEMPLATE,
      requiresFrameworkSource: false,
      ruleId: 'LUM-TPL-002',
      checkId: 'server_side_template_injection_pattern_search',
      category: 'server_side_template_injection',
      cwe: ['CWE-1336'],
      severity: 'High',
      confidence: 'medium',
      title: 'Untrusted input reaches an EJS template source',
      description: 'Untrusted data reaches EJS template rendering, where template expressions may be evaluated.',
      remediation: 'Render trusted template files and pass untrusted values as template data.',
      recommendation: 'Render trusted template files and pass untrusted values as template data.',
      targetArgIndices: [0],
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : 'ejs.render(...)'
    };
  }

  if (node.type === 'JSXAttribute' &&
    node.name?.type === 'JSXIdentifier' &&
    node.name.name === 'dangerouslySetInnerHTML') {
    const value = node.value?.type === 'JSXExpressionContainer'
      ? node.value.expression
      : null;
    const htmlProperty = value?.type === 'ObjectExpression'
      ? value.properties?.find((property) => {
        const key = property.key?.type === 'Identifier'
          ? property.key.name
          : getStringValue(property.key);
        return key === '__html';
      })
      : null;
    if (!htmlProperty) return null;
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.HTML,
      ruleId: 'LUM-XSS-001',
      checkId: 'unsafe_html_output_pattern_search',
      category: 'cross_site_scripting',
      cwe: ['CWE-79'],
      severity: 'High',
      confidence: 'high',
      title: 'Untrusted data reaches React dangerouslySetInnerHTML',
      description: 'React renders the __html value as HTML; untrusted data can become executable markup.',
      remediation: 'Avoid dangerouslySetInnerHTML when possible. Otherwise sanitize the HTML with a verified sanitizer before rendering.',
      recommendation: 'Avoid dangerouslySetInnerHTML when possible. Otherwise sanitize the HTML with a verified sanitizer before rendering.',
      targetExpression: htmlProperty.value,
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression: 'dangerouslySetInnerHTML',
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : 'dangerouslySetInnerHTML={{ __html: ... }}'
    };
  }

  if (node.type === 'CallExpression' &&
    FILE_SYSTEM_MODULES.has(sinkProvenance.module) &&
    FILE_SYSTEM_PATH_APIS.has(sinkProvenance.api) &&
    sinkProvenance.status !== 'locally_defined' &&
    args.length > 0) {
    const targetArgIndices = sinkProvenance.api === 'rename' ? [0, 1] : [0];
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.FILE_PATH,
      ruleId: 'LUM-PTH-001',
      checkId: 'path_traversal_pattern_search',
      category: 'path_traversal',
      cwe: ['CWE-22'],
      severity: 'Medium',
      confidence: 'medium',
      title: 'Untrusted data reaches a filesystem path',
      description: 'Untrusted data reaches a Node.js filesystem path argument. Without a verified containment check, the resolved path may escape its intended directory.',
      remediation: 'Resolve paths against a fixed base directory and verify the final path remains within that directory before filesystem access.',
      recommendation: 'Resolve paths against a fixed base directory and verify the final path remains within that directory before filesystem access.',
      targetArgIndices,
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : `${sinkProvenance.api}(...)`
    };
  }

  const isGlobalFetch = node.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    node.callee.name === 'fetch' &&
    sinkProvenanceResolver?.hasLexicalBinding?.('fetch', node.callee) !== true;
  const isImportedNetworkCall = NETWORK_MODULES.has(sinkProvenance.module) &&
    (['http', 'node:http', 'https', 'node:https'].includes(sinkProvenance.module)
      ? HTTP_REQUEST_APIS.has(sinkProvenance.api)
      : HTTP_CLIENT_APIS.has(sinkProvenance.api));
  if (node.type === 'CallExpression' && args.length > 0 &&
    sinkProvenance.status !== 'locally_defined' &&
    (isGlobalFetch || isImportedNetworkCall)) {
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.SSRF,
      requiresFrameworkSource: false,
      ruleId: 'LUM-SSRF-001',
      checkId: 'ssrf_pattern_search',
      category: 'server_side_request_forgery',
      cwe: ['CWE-918'],
      severity: 'High',
      confidence: 'medium',
      title: 'Request-controlled URL reaches a server-side network client',
      description: 'Request-controlled data reaches a network request target in a verified server route. The destination may be attacker-controlled unless hosts and resolved addresses are constrained.',
      remediation: 'Use an allowlist of permitted hosts, reject loopback and private address ranges after DNS resolution, and revalidate every redirect target.',
      recommendation: 'Use an allowlist of permitted hosts, reject loopback and private address ranges after DNS resolution, and revalidate every redirect target.',
      targetArgIndices: [0],
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : `${sinkProvenance.api || 'fetch'}(...)`
    };
  }

  const isNextResponseRedirect =
    node.type === 'CallExpression' &&
    node.callee?.type === 'MemberExpression' &&
    node.callee.object?.type === 'Identifier' &&
    node.callee.object.name === 'NextResponse' &&
    node.callee.property?.type === 'Identifier' &&
    node.callee.property.name === 'redirect' &&
    sinkProvenance.status === 'external_unresolved' &&
    sinkProvenance.module === 'next/server' &&
    sinkProvenance.api === 'redirect';
  const isNextNavigationRedirect =
    node.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    sinkProvenance.status === 'external_unresolved' &&
    sinkProvenance.module === 'next/navigation' &&
    sinkProvenance.api === 'redirect';
  if (node.type === 'CallExpression' &&
    ((node.callee?.type === 'MemberExpression' &&
      node.callee.property?.type === 'Identifier' &&
      node.callee.property.name === 'redirect' &&
      node.callee.object?.type === 'Identifier' &&
      (REDIRECT_RESPONSE_RECEIVERS.has(node.callee.object.name) ||
        isNextResponseRedirect)) ||
      isNextNavigationRedirect) &&
    sinkProvenance.status !== 'locally_defined' &&
    args.length > 0) {
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.URL_REDIRECT,
      requiresFrameworkSource: false,
      ruleId: 'LUM-REDIR-001',
      checkId: 'insecure_redirect_pattern_search',
      category: 'open_redirect',
      cwe: ['CWE-601'],
      severity: 'Medium',
      confidence: 'medium',
      title: 'Request-controlled destination reaches a redirect response',
      description: 'Request-controlled data reaches an HTTP redirect destination in a verified server route. Without an explicit same-origin or trusted-host check, the redirect may send users to an untrusted site.',
      remediation: 'Allowlist trusted redirect destinations or restrict redirects to validated same-origin relative paths.',
      recommendation: 'Allowlist trusted redirect destinations or restrict redirects to validated same-origin relative paths.',
      targetArgIndices: [0],
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : `${node.callee.object.name}.redirect(...)`
    };
  }

  if (node.type === 'AssignmentExpression' && node.operator === '=' &&
    node.left?.type === 'MemberExpression') {
    const propertyName = node.left.computed
      ? getStringValue(node.left.property)
      : node.left.property?.name;
    if (['innerHTML', 'outerHTML'].includes(propertyName)) {
      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.HTML,
        ruleId: 'LUM-XSS-001',
        checkId: 'unsafe_html_output_pattern_search',
        category: 'cross_site_scripting',
        cwe: ['CWE-79'],
        severity: 'High',
        confidence: 'high',
        title: 'Untrusted data reaches an HTML DOM sink',
        description: 'Untrusted data is assigned to innerHTML or outerHTML, where the browser parses it as HTML.',
        remediation: 'Use textContent for text, or sanitize HTML with a verified sanitizer before assigning it to a DOM HTML sink.',
        recommendation: 'Use textContent for text, or sanitize HTML with a verified sanitizer before assigning it to a DOM HTML sink.',
        targetArgIndices: [0],
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression: propertyName,
        sinkProvenance,
        expression: sourceCode && node.start !== undefined && node.end !== undefined
          ? sourceCode.slice(node.start, node.end).trim()
          : `${propertyName} = ...`
      };
    }
  }

  if (node.type === 'CallExpression' &&
    node.callee?.type === 'MemberExpression' &&
    ((node.callee.property?.type === 'Identifier' &&
      node.callee.property.name === 'insertAdjacentHTML') ||
      (node.callee.computed &&
        getStringValue(node.callee.property) === 'insertAdjacentHTML')) &&
    sinkProvenance.status !== 'locally_defined' &&
    args.length > 1) {
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.HTML,
      ruleId: 'LUM-XSS-001',
      checkId: 'unsafe_html_output_pattern_search',
      category: 'cross_site_scripting',
      cwe: ['CWE-79'],
      severity: 'High',
      confidence: 'high',
      title: 'Untrusted data reaches insertAdjacentHTML',
      description: 'Untrusted data is passed to insertAdjacentHTML, where the browser parses it as HTML.',
      remediation: 'Use insertAdjacentText for text, or sanitize HTML with a verified sanitizer before inserting it.',
      recommendation: 'Use insertAdjacentText for text, or sanitize HTML with a verified sanitizer before inserting it.',
      targetArgIndices: [1],
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : 'insertAdjacentHTML(...)'
    };
  }

  if (node.type === 'CallExpression' &&
    node.callee?.type === 'MemberExpression' &&
    node.callee.property?.type === 'Identifier' &&
    node.callee.property.name === 'send' &&
    args.length > 0) {
    return {
      isSink: true,
      sinkType: SINK_CONTEXTS.HTML,
      ruleId: 'LUM-XSS-001',
      checkId: 'unsafe_html_output_pattern_search',
      category: 'cross_site_scripting',
      cwe: ['CWE-79'],
      severity: 'High',
      confidence: 'medium',
      title: 'Untrusted data reaches an HTML response',
      description: 'Request-controlled data is returned as a response that may be rendered or interpreted as HTML.',
      remediation: 'Use context-appropriate HTML escaping or a text-only response API.',
      recommendation: 'Use context-appropriate HTML escaping or a text-only response API.',
      targetArgIndices: [0],
      line: loc.line,
      column: loc.column,
      sourceSpan: sinkSpan,
      sinkExpression,
      sinkProvenance,
      expression: sourceCode && node.start !== undefined && node.end !== undefined
        ? sourceCode.slice(node.start, node.end).trim()
        : 'res.send(...)'
    };
  }

  if (node.type === 'CallExpression' && args.length > 0) {
    const calleePath = getMemberExpressionPath(node.callee);
    const isDocumentWriter = /^(?:document|window\.document)\.(?:write|writeln)$/.test(
      calleePath || ''
    );
    const documentIsShadowed =
      sinkProvenanceResolver?.hasLexicalBinding?.('document', node.callee) === true ||
      ((calleePath || '').startsWith('window.document.') &&
        sinkProvenanceResolver?.hasLexicalBinding?.('window', node.callee) === true);
    if (isDocumentWriter && !documentIsShadowed &&
      sinkProvenance.status !== 'locally_defined') {
      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.HTML,
        ruleId: 'LUM-XSS-001',
        checkId: 'unsafe_html_output_pattern_search',
        category: 'cross_site_scripting',
        cwe: ['CWE-79'],
        severity: 'High',
        confidence: 'high',
        title: 'Untrusted data reaches document.write',
        description: 'Untrusted data is passed to document.write or document.writeln, where the browser parses it as HTML.',
        remediation: 'Avoid document.write. Use textContent for text, or sanitize HTML with a verified sanitizer before rendering.',
        recommendation: 'Avoid document.write. Use textContent for text, or sanitize HTML with a verified sanitizer before rendering.',
        targetArgIndices: args.map((_, index) => index),
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: sourceCode && node.start !== undefined && node.end !== undefined
          ? sourceCode.slice(node.start, node.end).trim()
          : `${calleePath}(...)`
      };
    }
  }

  // ==========================================
  // 1. NOSQL, LDAP, AND XPATH INJECTION SINKS
  // ==========================================
  if (node.type === 'CallExpression' && node.callee) {
    const calleePath = getMemberExpressionPath(node.callee) || '';
    const methodName = node.callee.property
      ? (node.callee.property.type === 'Identifier'
        ? node.callee.property.name
        : getStringValue(node.callee.property))
      : node.callee.name;
    const externalModuleProvenance = [
      'supported_external_api',
      'external_unresolved'
    ].includes(sinkProvenance.status);
    const noSqlCall = NOSQL_APIS.has(methodName) &&
      NOSQL_MODULES.has(sinkProvenance.module) && externalModuleProvenance;
    const ldapCall = LDAP_APIS.has(methodName) &&
      LDAP_MODULES.has(sinkProvenance.module) &&
      sinkProvenance.resolution === 'verified_ldap_client_method';
    const xpathCall = ['select', 'useNamespaces', 'evaluate'].includes(methodName) &&
      XPATH_MODULES.has(sinkProvenance.module) && externalModuleProvenance;

    if (!sinkProvenance || sinkProvenance.status === 'locally_defined') {
      // Local implementations are never trusted as external injection sinks.
    } else if ((noSqlCall || ldapCall || xpathCall) && args.length > 0) {
      const isNoSql = noSqlCall;
      const isLdap = ldapCall;
      const sinkContext = isNoSql
        ? SINK_CONTEXTS.NOSQL
        : isLdap
          ? SINK_CONTEXTS.LDAP
          : SINK_CONTEXTS.XPATH;
      const targetArgIndices = isLdap
        ? [0, 1]
        : isNoSql
          ? [0]
          : [0];
      const ruleId = isNoSql
        ? 'LUM-NOSQL-001'
        : isLdap
          ? 'LUM-LDAP-001'
          : 'LUM-XPATH-001';
      const category = isNoSql
        ? 'nosql_injection'
        : isLdap
          ? 'ldap_injection'
          : 'xpath_injection';
      const cwe = isNoSql ? ['CWE-943'] : isLdap ? ['CWE-90'] : ['CWE-643'];
      const title = isNoSql
        ? 'Potentially unsafe NoSQL query construction'
        : isLdap
          ? 'Potentially unsafe LDAP filter construction'
          : 'Potentially unsafe XPath expression construction';
      return {
        isSink: true,
        sinkType: sinkContext,
        ruleId,
        checkId: isNoSql
          ? 'nosql_injection_pattern_search'
          : isLdap
            ? 'ldap_injection_pattern_search'
            : 'xpath_injection_pattern_search',
        category,
        cwe,
        severity: 'High',
        confidence: 'medium',
        title,
        description: 'A request-controlled value reaches a selected query or expression API. The finding is bounded and does not establish exploitability.',
        remediation: isNoSql
          ? 'Use typed MongoDB operators and allowlist filter fields and values; reject operators and $-prefixed keys supplied by users.'
          : isLdap
            ? 'Construct LDAP filters with an escaping API and allowlist filter attributes and values.'
            : 'Use parameterized XPath APIs where available and escape or allowlist attacker-controlled XPath values.',
        recommendation: isNoSql
          ? 'Validate filter structure and use explicit typed queries instead of merging untrusted objects.'
          : isLdap
            ? 'Escape LDAP filter metacharacters and restrict the filter shape.'
            : 'Avoid concatenating untrusted XPath expressions.',
        targetArgIndices,
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: sourceCode && node.start !== undefined && node.end !== undefined
          ? sourceCode.slice(node.start, node.end).trim()
          : `${calleePath || methodName || 'query'}(...)`
      };
    }
  }

  // ==========================================
  // 2. SQL INJECTION SINKS
  // ==========================================
  if (node.type === 'CallExpression' && node.callee) {
    const calleePath = getMemberExpressionPath(node.callee);
    let propName = null;
    if (node.callee.property) {
      propName = node.callee.property.type === 'Identifier'
        ? node.callee.property.name
        : getStringValue(node.callee.property);
    }

    const isSqlMethod = /^(?:query|execute|executemany|raw|\$queryRawUnsafe|\$executeRawUnsafe)$/i.test(propName || '') ||
      (calleePath && /\.(?:query|execute|executemany|raw|\$queryRawUnsafe|\$executeRawUnsafe)$/i.test(calleePath));

    if (isSqlMethod && args.length > 0 && sinkProvenance.status !== 'locally_defined') {
      const queryArg = args[0];
      // Check if parameterized: static SQL string with a separate parameters argument
      const isStaticQueryString = isStringLiteral(queryArg);
      const hasParametersArg = args.length > 1;

      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.SQL,
        ruleId: 'LUM-INJ-001',
        checkId: 'sql_injection_pattern_search',
        category: 'injection',
        cwe: ['CWE-89'],
        severity: 'High',
        confidence: 'medium',
        title: 'Potentially unsafe dynamic SQL construction',
        description: 'A SQL statement appears to be dynamically constructed and passed to a database execution API. This pattern alone does not establish attacker control or exploitability.',
        remediation: 'Use a parameterized query with values supplied separately; avoid interpolating or concatenating values into SQL syntax.',
        recommendation: 'Use a parameterized query with values supplied separately; avoid interpolating or concatenating values into SQL syntax.',
        targetArgIndices: [0], // Only the SQL statement itself (index 0) is vulnerable to injection
        isParameterized: isStaticQueryString && hasParametersArg,
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: sourceCode && node.start !== undefined && node.end !== undefined
          ? sourceCode.slice(node.start, node.end).trim()
          : `${calleePath || propName || 'db.query'}(...)`
      };
    }
  }

  // ==========================================
  // 2. OS COMMAND INJECTION SINKS
  // ==========================================
  if (node.type === 'CallExpression' && node.callee) {
    const calleePath = getMemberExpressionPath(node.callee) || '';
    let methodName = null;
    if (node.callee.type === 'Identifier') {
      const resolvedChildProcessApi = [
        'supported_external_api',
        'external_unresolved'
      ].includes(sinkProvenance.status) &&
        CHILD_PROCESS_API_NAMES.has(sinkProvenance.api)
        ? sinkProvenance.api
        : null;
      methodName = resolvedChildProcessApi ||
        (aliases && aliases.get(node.callee.name)) ||
        node.callee.name;
    } else if (node.callee.property) {
      methodName = node.callee.property.type === 'Identifier'
        ? node.callee.property.name
        : getStringValue(node.callee.property);
    }

    const isChildProcessCall =
      /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(methodName || '') ||
      /(?:child_process|childProcess)\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(calleePath);

    if (isChildProcessCall && args.length > 0 &&
      sinkProvenance.status !== 'locally_defined') {
      const isShellDirect = /^(?:exec|execSync)$/.test(methodName);
      const isSpawnLike = /^(?:spawn|spawnSync|execFile|execFileSync)$/.test(methodName);
      let optionsArg = null;
      let hasShell = false;
      let targetArgIndices = [0];
      let isSecondArgOptions = false;

      if (isShellDirect) {
        optionsArg = args[1];
        const opts = extractOptionsFromNode(optionsArg, scope);
        // By default, exec/execSync invoke a shell (/bin/sh or cmd.exe)
        hasShell = opts && opts.shell === false ? false : true;
        targetArgIndices = [0];
      } else if (isSpawnLike) {
        if (args.length >= 3) {
          optionsArg = args[2];
          const opts = extractOptionsFromNode(optionsArg, scope);
          hasShell = opts ? (opts.shell === true) : false;
          targetArgIndices = [0, 1];
        } else if (args.length === 2) {
          const secondArg = args[1];
          let isOptions = false;
          let opts = null;
          if (secondArg.type === 'ObjectExpression') {
            isOptions = true;
            opts = extractOptionsFromObjectNode(secondArg);
          } else if (secondArg.type === 'Identifier' && scope && typeof scope.getOption === 'function' && scope.getOption(secondArg.name)) {
            isOptions = true;
            opts = scope.getOption(secondArg.name);
          }

          if (isOptions) {
            hasShell = opts ? (opts.shell === true) : false;
            targetArgIndices = [0];
            isSecondArgOptions = true;
          } else {
            hasShell = false;
            targetArgIndices = [0, 1];
          }
        } else {
          hasShell = false;
          targetArgIndices = [0];
        }
      }

      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.COMMAND,
        ruleId: 'LUM-INJ-002',
        checkId: 'os_command_injection_pattern_search',
        category: 'injection',
        cwe: hasShell ? ['CWE-78'] : ['CWE-88'],
        severity: 'High',
        confidence: 'medium',
        title: hasShell
          ? 'Potentially unsafe command construction via shell execution'
          : 'Potentially unsafe command construction',
        description: hasShell
          ? 'A shell-based command execution API receives a value associated with user input. This pattern alone does not establish attacker control or exploitability.'
          : 'A process execution API receives a value associated with user input. This pattern alone does not establish attacker control or exploitability.',
        remediation: 'Avoid shell command strings; use an argument-array API with a fixed executable and validate each argument against an allowlist.',
        recommendation: 'Avoid shell command strings; use an argument-array API with a fixed executable and validate each argument against an allowlist.',
        targetArgIndices,
        isShellDirect,
        isSpawnLike,
        hasShell,
        isSecondArgOptions,
        methodName,
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: sourceCode && node.start !== undefined && node.end !== undefined
          ? sourceCode.slice(node.start, node.end).trim()
          : `${methodName || 'child_process'}(...)`
      };
    }
  }

  // ==========================================
  // 3. DYNAMIC EXECUTION SINKS
  // ==========================================
  // Direct or indirect eval()
  if (node.type === 'CallExpression' && node.callee) {
    if (args.length > 0 &&
      sinkProvenance.status === 'global_builtin' &&
      sinkProvenance.api === 'eval') {
      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.DYNAMIC_CODE,
        ruleId: 'LUM-DYN-001',
        checkId: 'dynamic_code_execution_pattern_search',
        category: 'dynamic_execution',
        cwe: ['CWE-95'],
        severity: 'High',
        title: 'Tainted input reaches eval()',
        description: 'Potentially untrusted user input flows into eval(), triggering arbitrary code execution in the caller scope.',
        remediation: 'Eliminate eval(). Parse data with JSON.parse() or use explicit lookup tables instead of dynamic code evaluation.',
        targetArgIndices: [0],
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: 'eval(...)'
      };
    }
  }

  // Function constructor: new Function(...) or Function(...)
  if (isNewExpression(node, 'Function') || (isCallTo(node, 'Function') && node.callee.name === 'Function')) {
    if (args.length > 0) {
      // Any argument to Function constructor can supply function code
      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.DYNAMIC_CODE,
        ruleId: 'LUM-DYN-002',
        checkId: 'dynamic_code_execution_pattern_search',
        category: 'dynamic_execution',
        cwe: ['CWE-95'],
        severity: 'High',
        title: 'Tainted input reaches Function constructor',
        description: 'Potentially untrusted user input flows into Function(), compiling dynamic code at runtime.',
        remediation: 'Avoid dynamic function compilation. Use static function declarations, arrow functions, or mapped handlers.',
        targetArgIndices: args.map((_, i) => i),
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: 'Function(...)'
      };
    }
  }

  // Node.js vm API
  if (node.type === 'CallExpression' && node.callee) {
    const calleePath = getMemberExpressionPath(node.callee);
    if (calleePath && /^vm\.(?:runInContext|runInNewContext|runInThisContext|compileFunction|Script)$/.test(calleePath)) {
      if (args.length > 0) {
        return {
          isSink: true,
          sinkType: SINK_CONTEXTS.DYNAMIC_CODE,
          ruleId: 'LUM-DYN-003',
          checkId: 'dynamic_code_execution_pattern_search',
          category: 'dynamic_execution',
          cwe: ['CWE-95'],
          severity: 'High',
          title: 'Tainted input reaches Node.js vm execution API',
          description: 'Potentially untrusted user input flows into a Node.js vm execution function.',
          remediation: 'Avoid evaluating untrusted input in vm contexts; Node.js vm is not a security boundary.',
          targetArgIndices: [0],
          line: loc.line,
          column: loc.column,
          sourceSpan: sinkSpan,
          sinkExpression,
          sinkProvenance,
          expression: `${calleePath}(...)`
        };
      }
    }
  }

  // Timer APIs with string argument: setTimeout(codeString, ...)
  if (node.type === 'CallExpression' && node.callee) {
    const calleeName = node.callee.type === 'Identifier' ? node.callee.name : getMemberExpressionPath(node.callee);
    if (/^(?:setTimeout|setInterval|setImmediate)$/.test(calleeName || '') && args.length > 0) {
      const firstArg = args[0];
      // Only string arguments trigger code evaluation
      if (firstArg.type !== 'FunctionExpression' && firstArg.type !== 'ArrowFunctionExpression') {
        return {
          isSink: true,
          sinkType: SINK_CONTEXTS.DYNAMIC_CODE,
          ruleId: 'LUM-DYN-004',
          checkId: 'dynamic_code_execution_pattern_search',
          category: 'dynamic_execution',
          cwe: ['CWE-95'],
          severity: 'High',
          title: 'Tainted input passed to timer API as code',
          description: 'Potentially untrusted user input flows to a timer API (setTimeout/setInterval) as a code string.',
          remediation: 'Pass a function or arrow function callback to timer APIs instead of a string.',
          targetArgIndices: [0],
          line: loc.line,
          column: loc.column,
          sourceSpan: sinkSpan,
          sinkExpression,
          sinkProvenance,
          expression: `${calleeName}(...)`
        };
      }
    }
  }

  // ==========================================
  // 4. UNSAFE DESERIALIZATION SINKS
  // ==========================================
  if (node.type === 'CallExpression' && node.callee) {
    const calleePath = getMemberExpressionPath(node.callee);
    const isUnserialize = (calleePath && /(?:nodeSerialize|serialize)\.unserialize$/i.test(calleePath)) ||
      (node.callee.type === 'Identifier' && node.callee.name === 'unserialize');
    if (isUnserialize && args.length > 0) {
      return {
        isSink: true,
        sinkType: SINK_CONTEXTS.DESERIALIZATION,
        ruleId: 'LUM-DES-005',
        checkId: 'unsafe_deserialization_pattern_search',
        category: 'deserialization',
        cwe: ['CWE-502'],
        severity: 'High',
        title: 'Tainted input reaches unsafe object deserialization',
        description: 'Potentially untrusted user input flows into an unsafe deserialization function.',
        remediation: 'Use JSON.parse() with strict schema validation instead of arbitrary object deserialization.',
        targetArgIndices: [0],
        line: loc.line,
        column: loc.column,
        sourceSpan: sinkSpan,
        sinkExpression,
        sinkProvenance,
        expression: `${calleePath || 'unserialize'}(...)`
      };
    }
  }

  return null;
}
