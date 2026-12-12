import {
  getNodeLocation,
  isStringLiteral,
  getStringValue,
  getMemberExpressionPath
} from '../traversal.js';
import {
  inspectTaintSource,
  inspectDestructuredSources,
  REQUEST_ROOT_IDENTIFIERS,
  TAINT_PROPERTIES
} from './taintSources.js';
import { inspectSecuritySink, extractOptionsFromObjectNode } from './taintSinks.js';
import {
  evaluateSanitizer,
  isTaintSanitized,
  evaluatePostSanitizationTransform,
  SINK_CONTEXTS
} from './taintSanitizers.js';
import { TaintScope, TaintRecord, TAINT_STATE_LIMITS } from './taintState.js';
import { createSinkProvenanceResolver } from '../sinkProvenance.js';
import { createSinkIdentity } from '../../findingIdentity.js';
import {
  CALL_GRAPH_LIMITS,
  FunctionDescriptor,
  buildFunctionRegistry,
  extractParamNames,
  findReturnStatements,
  isStaticallyTruthy,
  isStaticallyFalsy
} from './callGraph.js';

export const TAINT_ANALYZER_LIMITS = Object.freeze({
  maxFunctionsPerFile: 100,
  maxNodesPerFunction: 5_000,
  maxFindingsPerFile: 100
});

function hasSameFindingIdentity(left, right) {
  return typeof left._dedupeKey === 'string' &&
    left._dedupeKey === right._dedupeKey;
}

function recordBudgetFailure(result, options = {}) {
  if (result?.allowed || !result?.code) return;
  const limitations = options.limitations;
  if (limitations && !limitations.includes(result.code)) limitations.push(result.code);
  if (options.globalState) {
    options.globalState.limitsExceeded = true;
    options.globalState.budgetExhausted = true;
  }
}

function collectDestructuredBindings(pattern, path = [], bindings = [], details = {}, scope = null) {
  if (!pattern) return bindings;
  if (pattern.type === 'Identifier') {
    bindings.push({ name: pattern.name, node: pattern, path, ...details });
  } else if (pattern.type === 'RestElement') {
    collectDestructuredBindings(pattern.argument, [...path, '*'], bindings, {
      ...details,
      rest: details.rest || { kind: 'unknown' }
    }, scope);
  } else if (pattern.type === 'AssignmentPattern') {
    collectDestructuredBindings(pattern.left, path, bindings, {
      ...details,
      defaultValue: pattern.right
    }, scope);
  } else if (pattern.type === 'ObjectPattern') {
    const excludedKeys = (pattern.properties || [])
      .filter((property) => property.type !== 'RestElement')
      .map((property) => getStaticPropertyKey(property.key, property.computed, scope))
      .filter((key) => key !== null)
      .map(String);
    for (const property of pattern.properties || []) {
      if (property.type === 'RestElement') {
        collectDestructuredBindings(property.argument, path, bindings, {
          ...details,
          rest: { kind: 'object', excludedKeys }
        }, scope);
        continue;
      }
      if (property.type !== 'Property' && property.type !== 'ObjectProperty') continue;
      const key = getStaticPropertyKey(property.key, property.computed, scope);
      if (key !== null && key !== undefined) {
        collectDestructuredBindings(property.value, [...path, String(key)], bindings, details, scope);
      }
    }
  } else if (pattern.type === 'ArrayPattern') {
    pattern.elements?.forEach((element, index) => {
      if (element?.type === 'RestElement') {
        collectDestructuredBindings(element.argument, path, bindings, {
          ...details,
          rest: { kind: 'array', startIndex: index }
        }, scope);
      } else {
        collectDestructuredBindings(element, [...path, String(index)], bindings, details, scope);
      }
    });
  }
  return bindings;
}

function getStaticPropertyKey(node, computed = false, scope = null) {
  if (!node) return null;
  if (!computed) return node.name || getStringValue(node);
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral' || node.type === 'Literal') {
    return String(node.value);
  }
  if (node.type === 'Identifier') {
    const value = scope?.getKnownValue(node.name);
    return typeof value === 'string' || typeof value === 'number' ? String(value) : null;
  }
  return null;
}

function getStaticMemberExpressionPath(node, scope) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type !== 'MemberExpression') return null;
  const objectPath = getStaticMemberExpressionPath(node.object, scope);
  const property = getStaticPropertyKey(node.property, node.computed, scope);
  return objectPath && property !== null && property !== undefined
    ? `${objectPath}.${property}`
    : null;
}

function isStaticValueNode(node) {
  return Boolean(node && (
    node.type === 'StringLiteral' ||
    node.type === 'NumericLiteral' ||
    node.type === 'BooleanLiteral' ||
    node.type === 'NullLiteral' ||
    node.type === 'Literal'
  ));
}

function getStaticValue(node) {
  return node?.type === 'NullLiteral' ? null : node?.value;
}

function resolveObjectPropertyExpression(node, path, scope = null) {
  let current = node;
  for (const segment of path) {
    if (current?.type === 'ObjectExpression') {
      let value = null;
      for (const property of current.properties || []) {
        if (property.type === 'SpreadElement') {
          const spreadValue = resolveObjectPropertyExpression(property.argument, [segment], scope);
          if (spreadValue) value = spreadValue;
        } else if (property.type === 'Property' || property.type === 'ObjectProperty') {
          const key = getStaticPropertyKey(property.key, property.computed, scope);
          if (key !== null && String(key) === segment) value = property.value;
        }
      }
      if (!value) return null;
      current = value;
    } else if (current?.type === 'ArrayExpression') {
      current = current.elements?.[Number(segment)];
    } else {
      return null;
    }
    if (!current) return null;
  }
  return current;
}

function isRequestRootSourcePath(sourcePath) {
  const segments = typeof sourcePath === 'string' ? sourcePath.split('.') : [];
  const propertyIndex = segments[0] === 'ctx' && segments[1] === 'request' ? 2 : 1;
  return segments.length === propertyIndex + 1 &&
    REQUEST_ROOT_IDENTIFIERS.has(segments[0]) &&
    TAINT_PROPERTIES.has(segments[propertyIndex]);
}

function getStaticValueWithScope(node, scope) {
  if (!node) return { known: false, value: undefined };
  if (node.type === 'NullLiteral') return { known: true, value: null };
  if (node.type === 'Identifier') {
    if (node.name === 'undefined') return { known: true, value: undefined };
    if (scope && scope.knownValues.has(node.name) || scope?.getKnownValue?.(node.name) !== null) {
      const val = scope.getKnownValue(node.name);
      if (val !== null) return { known: true, value: val };
    }
    if (scope?.knownValues?.has(node.name)) {
      return { known: true, value: scope.knownValues.get(node.name) };
    }
    return { known: false, value: undefined };
  }
  if (node.type === 'BooleanLiteral' || node.type === 'NumericLiteral' || node.type === 'StringLiteral' || node.type === 'Literal') {
    return { known: true, value: node.value };
  }
  if (node.type === 'TemplateLiteral' && node.expressions?.length === 0) {
    return { known: true, value: node.quasis?.map((q) => q.value?.cooked ?? q.value?.raw ?? '').join('') ?? '' };
  }
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    const inner = getStaticValueWithScope(node.argument, scope);
    if (inner.known) return { known: true, value: !inner.value };
  }
  if (node.type === 'BinaryExpression' && ['===', '!==', '==', '!='].includes(node.operator)) {
    const left = getStaticValueWithScope(node.left, scope);
    const right = getStaticValueWithScope(node.right, scope);
    if (left.known && right.known) {
      const val = node.operator === '==='
        ? left.value === right.value
        : node.operator === '!=='
          ? left.value !== right.value
          : node.operator === '=='
            ? left.value == right.value
            : left.value != right.value;
      return { known: true, value: val };
    }
  }
  return { known: false, value: undefined };
}

function isStaticallyTruthyWithScope(node, scope) {
  if (isStaticallyTruthy(node)) return true;
  const resolved = getStaticValueWithScope(node, scope);
  return resolved.known ? Boolean(resolved.value) : false;
}

function isStaticallyFalsyWithScope(node, scope) {
  if (isStaticallyFalsy(node)) return true;
  const resolved = getStaticValueWithScope(node, scope);
  return resolved.known ? !resolved.value : false;
}

function extractStaticAllowlistValues(node) {
  let elements = null;
  if (node?.type === 'ArrayExpression') {
    elements = node.elements || [];
  } else if (node?.type === 'NewExpression' &&
    node.callee?.type === 'Identifier' &&
    node.callee.name === 'Set' &&
    node.arguments?.[0]?.type === 'ArrayExpression') {
    elements = node.arguments[0].elements || [];
  }
  if (!elements || elements.length === 0) return null;
  const values = new Set();
  for (const el of elements) {
    if (!el || el.type === 'SpreadElement') return null;
    if (el.type === 'StringLiteral' || el.type === 'NumericLiteral' ||
      (el.type === 'Literal' && (typeof el.value === 'string' || typeof el.value === 'number'))) {
      values.add(el.value);
    } else {
      return null;
    }
  }
  return values.size > 0 ? values : null;
}

function isSafeAnchoredRegex(pattern) {
  if (typeof pattern !== 'string' || !pattern.startsWith('^') || !pattern.endsWith('$')) {
    return null;
  }
  const body = pattern.slice(1, -1);
  if (/^(?:\\d|\[0-9\])(?:\+|\{\d+(?:,\d*)?\})?$/.test(body)) {
    return 'numeric_scalar';
  }
  // Safe whitelist character classes with no path separators, quotes, angle brackets, or shell metacharacters
  if (/^(?:\[([a-zA-Z0-9_]|a-z|A-Z|0-9|-|_)+\]|\\w)(?:\+|\{\d+(?:,\d*)?\})?$/.test(body)) {
    // Reject leading hyphen possible flag injection if `-` is allowed as first char
    if (body.includes('-')) return 'sql_or_html_alnum';
    return 'alphanumeric_validated';
  }
  return null;
}

function isSeparatorGuardedBaseArg(argNode, scope) {
  if (!argNode) return false;
  if (argNode.type === 'BinaryExpression' && argNode.operator === '+') {
    const rightStr = argNode.right?.type === 'StringLiteral'
      ? argNode.right.value
      : argNode.right?.type === 'Literal' && typeof argNode.right.value === 'string'
        ? argNode.right.value
        : null;
    if (rightStr && (rightStr === '/' || rightStr === '\\' || rightStr === pathSepToken)) {
      return true;
    }
    const rightPath = getMemberExpressionPath(argNode.right);
    if (rightPath === 'path.sep' ||
        (argNode.right?.type === 'MemberExpression' &&
         argNode.right.property?.name === 'sep')) return true;
  }
  const lit = argNode.type === 'StringLiteral'
    ? argNode.value
    : argNode.type === 'Literal' && typeof argNode.value === 'string'
      ? argNode.value
      : null;
  if (lit && (lit.endsWith('/') || lit.endsWith('\\'))) return true;
  const known = argNode.type === 'Identifier' ? scope?.getKnownValue?.(argNode.name) : null;
  if (typeof known === 'string' && (known.endsWith('/') || known.endsWith('\\'))) return true;
  return false;
}

const pathSepToken = '/';

function analyzeGuardCondition(testNode, scope = null, depth = 0) {
  const empty = { onTrue: [], onFalse: [] };
  if (!testNode || depth > 8) return empty;

  if (testNode.type === 'UnaryExpression' && testNode.operator === '!') {
    const inner = analyzeGuardCondition(testNode.argument, scope, depth + 1);
    return { onTrue: inner.onFalse, onFalse: inner.onTrue };
  }

  if (testNode.type === 'LogicalExpression') {
    const left = analyzeGuardCondition(testNode.left, scope, depth + 1);
    const right = analyzeGuardCondition(testNode.right, scope, depth + 1);
    if (testNode.operator === '&&') {
      // Check also relative-redirect double check: x.startsWith('/') && !x.startsWith('//')
      const combined = [...left.onTrue, ...right.onTrue];
      const hasSlashPrefix = combined.some((f) => f._redirectSlashStart);
      const rejectsDoubleSlash = combined.some((f) => f._redirectRejectDoubleSlash);
      const extraRedirect = [];
      if (hasSlashPrefix && rejectsDoubleSlash) {
        const target = combined.find((f) => f._redirectSlashStart)?.targetPath;
        if (target) {
          extraRedirect.push({
            targetPath: target,
            sanitization: {
              sanitizerName: "startsWith('/') && !startsWith('//')",
              context: 'redirect_contained',
              kind: 'redirect_containment'
            }
          });
        }
      }
      const commonFacts = [];
      const leftFalse = left.onFalse.filter((f) => f.targetPath && f.sanitization);
      const rightFalse = right.onFalse.filter((f) => f.targetPath && f.sanitization);
      for (const leftFact of leftFalse) {
        if (rightFalse.some((rightFact) =>
          rightFact.targetPath === leftFact.targetPath &&
          rightFact.sanitization.context === leftFact.sanitization.context
        )) {
          commonFacts.push(leftFact);
        }
      }
      return {
        onTrue: [
          ...combined.filter((f) => !f._internalMarkerOnly),
          ...extraRedirect
        ],
        onFalse: commonFacts
      };
    }
    if (testNode.operator === '||') {
      // De Morgan: !(A || B) == !A && !B -> all onFalse guarantees hold on fallthrough!
      // Also handle equality allowlist disjunction: x === 'a' || x === 'b'
      const combinedFalse = [...left.onFalse, ...right.onFalse];
      const eqTrueLeft = left._eqLiterals;
      const eqTrueRight = right._eqLiterals;
      let eqFacts = [];
      let mergedEq = null;
      if (eqTrueLeft && eqTrueRight && eqTrueLeft.targetPath === eqTrueRight.targetPath) {
        mergedEq = { targetPath: eqTrueLeft.targetPath };
        eqFacts.push({
          targetPath: eqTrueLeft.targetPath,
          sanitization: {
            sanitizerName: 'equality allowlist',
            context: 'allowlist_literal',
            kind: 'allowlist'
          }
        });
      }
      const hasNegSlash = combinedFalse.some((f) => f._redirectSlashStart);
      const hasDoubleSlashFalse = combinedFalse.some((f) => f._redirectRejectDoubleSlash);
      const extraRedirect = [];
      if (hasNegSlash && hasDoubleSlashFalse) {
        const target = combinedFalse.find((f) => f._redirectSlashStart)?.targetPath ||
          combinedFalse.find((f) => f._redirectRejectDoubleSlash)?.targetPath;
        if (target) {
          extraRedirect.push({
            targetPath: target,
            sanitization: {
              sanitizerName: "startsWith('/') && !startsWith('//')",
              context: 'redirect_contained',
              kind: 'redirect_containment'
            }
          });
        }
      }
      return {
        onTrue: eqFacts,
        onFalse: [
          ...combinedFalse.filter((f) => !f._internalMarkerOnly),
          ...extraRedirect
        ],
        ...(mergedEq ? { _eqLiterals: mergedEq } : {})
      };
    }
  }

  // Binary comparisons: typeof x === 'number', x === 'a', u.origin === 'https://...', resolved.startsWith(...)
  if (testNode.type === 'BinaryExpression') {
    const op = testNode.operator;
    if (op === '===' || op === '==') {
      const checkTypeof = (typeNode, valNode) => {
        if (typeNode?.type === 'UnaryExpression' && typeNode.operator === 'typeof') {
          const targetPath = getStaticMemberExpressionPath(typeNode.argument, scope);
          const typeStr = getStringValue(valNode);
          if (targetPath && typeStr === 'number') {
            return [{
              targetPath,
              sanitization: {
                sanitizerName: 'typeof === number',
                context: 'numeric_scalar',
                kind: 'validator'
              }
            }];
          }
        }
        return null;
      };
      const typeofFacts = checkTypeof(testNode.left, testNode.right) || checkTypeof(testNode.right, testNode.left);
      if (typeofFacts) return { onTrue: typeofFacts, onFalse: [] };

      // Check u.origin === 'https://example.com' or u.hostname === 'example.com'
      const checkUrlOriginEq = (memNode, valNode) => {
        const memPath = getStaticMemberExpressionPath(memNode, scope);
        const lit = getStringValue(valNode);
        if (!memPath || !lit) return null;
        const parts = memPath.split('.');
        const prop = parts[parts.length - 1];
        if (parts.length >= 2 && (prop === 'origin' || prop === 'hostname')) {
          const urlVar = parts.slice(0, -1).join('.');
          const pathInfo = scope?.getPathBase?.(urlVar);
          const targets = [urlVar];
          if (pathInfo?.urlSourceVar) targets.push(pathInfo.urlSourceVar);
          return targets.map((t) => ({
            targetPath: t,
            sanitization: {
              sanitizerName: `URL ${prop} allowlist`,
              context: 'url_allowlisted',
              kind: 'allowlist'
            }
          }));
        }
        return null;
      };
      const urlEqFacts = checkUrlOriginEq(testNode.left, testNode.right) ||
        checkUrlOriginEq(testNode.right, testNode.left);
      if (urlEqFacts) return { onTrue: urlEqFacts, onFalse: [] };

      // Strict equality against static literal: x === 'lit'
      const leftPath = getStaticMemberExpressionPath(testNode.left, scope);
      const rightLit = isStaticValueNode(testNode.right) ? getStaticValue(testNode.right) : undefined;
      const rightPath = getStaticMemberExpressionPath(testNode.right, scope);
      const leftLit = isStaticValueNode(testNode.left) ? getStaticValue(testNode.left) : undefined;
      const eqTarget = (leftPath && rightLit !== undefined && rightLit !== null)
        ? leftPath
        : (rightPath && leftLit !== undefined && leftLit !== null)
          ? rightPath
          : null;
      if (eqTarget) {
        return {
          onTrue: [{
            targetPath: eqTarget,
            sanitization: {
              sanitizerName: 'equality literal check',
              context: 'allowlist_literal',
              kind: 'allowlist'
            }
          }],
          onFalse: [],
          _eqLiterals: { targetPath: eqTarget }
        };
      }
    }

    if (op === '!==' || op === '!=') {
      const flippedOp = op === '!==' ? '===' : '==';
      const flipped = analyzeGuardCondition({ ...testNode, operator: flippedOp }, scope, depth + 1);
      return { onTrue: flipped.onFalse, onFalse: flipped.onTrue };
    }
  }

  // CallExpression guards
  if (testNode.type === 'CallExpression' && testNode.callee) {
    const calleePath = getStaticMemberExpressionPath(testNode.callee, scope) ||
      getMemberExpressionPath(testNode.callee);
    const args = testNode.arguments || [];
    const firstTarget = getStaticMemberExpressionPath(args[0], scope);

    if ((calleePath === 'Number.isInteger' || calleePath === 'Number.isFinite') && firstTarget) {
      return {
        onTrue: [{
          targetPath: firstTarget,
          sanitization: { sanitizerName: calleePath, context: 'numeric_scalar', kind: 'validator' }
        }],
        onFalse: []
      };
    }

    // Allowlists: ALLOWED.has(x), ALLOWED.includes(x), ['a', 'b'].includes(x), new Set(['a']).has(x)
    if (testNode.callee.type === 'MemberExpression' && firstTarget) {
      const method = !testNode.callee.computed && testNode.callee.property?.type === 'Identifier'
        ? testNode.callee.property.name
        : getStringValue(testNode.callee.property);
      const recv = testNode.callee.object;

      if (method === 'has' || method === 'includes') {
        const inlineValues = extractStaticAllowlistValues(recv);
        const scopedValues = recv?.type === 'Identifier' ? scope?.getAllowlist?.(recv.name) : null;
        if (inlineValues || scopedValues) {
          return {
            onTrue: [{
              targetPath: firstTarget,
              sanitization: {
                sanitizerName: `${calleePath || 'allowlist'}()`,
                context: 'allowlist_literal',
                kind: 'allowlist'
              }
            }],
            onFalse: []
          };
        }
        // Check URL host allowlist: ALLOWED_HOSTS.has(parsed.hostname)
        const argPath = getStaticMemberExpressionPath(args[0], scope);
        if (argPath) {
          const argParts = argPath.split('.');
          const argProp = argParts[argParts.length - 1];
          if (argParts.length >= 2 && (argProp === 'hostname' || argProp === 'origin' || argProp === 'host')) {
            const urlVar = argParts.slice(0, -1).join('.');
            const pathInfo = scope?.getPathBase?.(urlVar);
            if (inlineValues || scopedValues) {
              const targets = [urlVar];
              if (pathInfo?.urlSourceVar) targets.push(pathInfo.urlSourceVar);
              return {
                onTrue: targets.map((t) => ({
                  targetPath: t,
                  sanitization: {
                    sanitizerName: `${calleePath || 'hostAllowlist'}()`,
                    context: 'url_allowlisted',
                    kind: 'allowlist'
                  }
                })),
                onFalse: []
              };
            }
          }
        }
      }

      // Regex test guard: SAFE_RE.test(x) or /^[a-z0-9]+$/.test(x)
      if (method === 'test' && firstTarget) {
        let pattern = null;
        if (recv?.type === 'RegExpLiteral') {
          pattern = recv.pattern;
        } else if (recv?.type === 'Identifier') {
          const knownRe = scope?.getKnownValue?.(recv.name);
          if (knownRe && typeof knownRe === 'object' && knownRe._regexPattern) {
            pattern = knownRe._regexPattern;
          }
        }
        const safeCtx = isSafeAnchoredRegex(pattern);
        if (safeCtx === 'numeric_scalar' || safeCtx === 'alphanumeric_validated') {
          return {
            onTrue: [{
              targetPath: firstTarget,
              sanitization: {
                sanitizerName: `/${pattern}/.test()`,
                context: safeCtx,
                kind: 'validator'
              }
            }],
            onFalse: []
          };
        }
        if (safeCtx === 'sql_or_html_alnum') {
          return {
            onTrue: [{
              targetPath: firstTarget,
              sanitization: {
                sanitizerName: `/${pattern}/.test()`,
                context: 'sql',
                kind: 'validator'
              }
            }],
            onFalse: []
          };
        }
      }

      // Containment check: resolved.startsWith(BASE + path.sep) OR redirect startsWith('/') / !startsWith('//')
      if (method === 'startsWith') {
        const recvPath = getStaticMemberExpressionPath(recv, scope);
        if (recvPath) {
          const pathInfo = scope?.getPathBase?.(recvPath);
          if (pathInfo && isSeparatorGuardedBaseArg(args[0], scope)) {
            return {
              onTrue: [{
                targetPath: recvPath,
                sanitization: {
                  sanitizerName: `${recvPath}.startsWith(base + sep)`,
                  context: 'file_path_contained',
                  kind: 'path_containment'
                }
              }],
              onFalse: []
            };
          }

          // Track relative redirect markers for combined `startsWith('/') && !startsWith('//')`
          const prefixArg = getStringValue(args[0]);
          if (prefixArg === '/') {
            return {
              onTrue: [{ targetPath: recvPath, _redirectSlashStart: true, _internalMarkerOnly: true }],
              onFalse: [{ targetPath: recvPath, _redirectRejectSlashStartFalse: true, _internalMarkerOnly: true }]
            };
          }
          if (prefixArg === '//') {
            return {
              onTrue: [{ targetPath: recvPath, _redirectDoubleSlashTrue: true, _internalMarkerOnly: true }],
              onFalse: [{ targetPath: recvPath, _redirectRejectDoubleSlash: true, _internalMarkerOnly: true }]
            };
          }

          // Track rel.startsWith('..') where rel = path.relative(BASE, resolved)
          if (prefixArg === '..' && pathInfo?.relativeOf) {
            return {
              onTrue: [],
              onFalse: [{
                targetPath: pathInfo.relativeOf,
                sanitization: {
                  sanitizerName: '!path.relative(base, target).startsWith("..")',
                  context: 'file_path_contained',
                  kind: 'path_containment'
                }
              }]
            };
          }
        }
      }
    }
  }

  return empty;
}

function applyGuardFacts(scope, guardFacts = [], loc = {}) {
  if (!scope || !Array.isArray(guardFacts) || guardFacts.length === 0) return;
  for (const fact of guardFacts) {
    if (!fact || fact._internalMarkerOnly || !fact.targetPath || !fact.sanitization) continue;
    const parts = fact.targetPath.split('.');
    if (parts.length === 1) {
      const existing = scope.lookup(parts[0]);
      if (existing) {
        const guarded = existing
          .withStep(`${parts[0]} [guarded: ${fact.sanitization.sanitizerName}]`, {
            ...loc,
            kind: 'branch_guard',
            guard: fact.sanitization.sanitizerName
          }, `${parts[0]} validated by ${fact.sanitization.sanitizerName}`)
          .withSanitization(fact.sanitization, loc);
        scope.setTainted(parts[0], guarded);
      }
    } else if (parts.length >= 2) {
      const obj = parts[0];
      const prop = parts.slice(1).join('.');
      const existing = scope.lookup(obj, prop);
      if (existing) {
        const guarded = existing
          .withStep(`${fact.targetPath} [guarded: ${fact.sanitization.sanitizerName}]`, {
            ...loc,
            kind: 'branch_guard',
            guard: fact.sanitization.sanitizerName
          }, `${fact.targetPath} validated by ${fact.sanitization.sanitizerName}`)
          .withSanitization(fact.sanitization, loc);
        scope.setPropertyTainted(obj, prop, guarded);
      }
    }
  }
}

function pickPreferredTaintRecord(records, sinkContext = null) {
  const valid = records.filter(Boolean);
  if (valid.length === 0) return null;
  // Priority 1: completely unsanitized record
  const rawUnsanitized = valid.find((r) => !r.sanitization?.sanitized);
  if (rawUnsanitized) return rawUnsanitized;
  // Priority 2: record incompatible with the target sinkContext
  const incompatible = valid.find((r) => !isTaintSanitized(r, sinkContext));
  if (incompatible) return incompatible;
  return valid[0];
}
function callBoundaryMetadata(options, callExpr, targetFunc) {
  const fromModule = options.relativePath || options.filePath || null;
  const toModule = targetFunc?.relativePath || targetFunc?.filePath || targetFunc?.file || null;
  if (!fromModule || !toModule || fromModule === toModule) return {};

  const callee = callExpr?.callee;
  const localName = callee?.type === 'Identifier'
    ? callee.name
    : callee?.type === 'MemberExpression' && callee.object?.type === 'Identifier'
      ? callee.object.name
      : null;
  const imported = localName
    ? options.projectSymbolRegistry?.getImport(fromModule, localName)
    : null;
  const importedName = callee?.type === 'MemberExpression'
    ? (callee.property?.name || callee.property?.value || null)
    : imported?.importedName || null;

  return {
    fromModule,
    toModule,
    importExport: {
      sourceSpecifier: imported?.sourceSpecifier || null,
      localName,
      importedName,
      exportedName: imported?.isNamespace ? importedName : imported?.importedName || importedName,
      reExportChain: (imported?.reExportChain || targetFunc?.reExportChain || [])
        .map((item) => ({ ...item }))
    }
  };
}

/**
 * Evaluates the return value of a user-defined function for tainted data.
 */
export function evaluateFunctionReturnTaint(targetFunc, argTaints, sourceCode, sinkContext, options = {}) {
  if (!targetFunc) return null;
  sourceCode = targetFunc.sourceCode || sourceCode;
  const targetPath = targetFunc.relativePath || targetFunc.filePath || targetFunc.file;

  const callStack = options.callStack || new Set();
  if (callStack.has(targetFunc.id)) {
    return null;
  }
  const nextCallStack = new Set([...callStack, targetFunc.id]);
  const callDepth = (options.callDepth || 0) + 1;
  if (options.budgetManager) {
    const depthBudget = options.budgetManager.check('maxCallDepth', callDepth);
    if (!depthBudget.allowed) {
      recordBudgetFailure(depthBudget, options);
      return null;
    }
    const callExpr = options.callExpr;
    if (argTaints?.some(Boolean)) {
      const invocationKey = callExpr?.loc
        ? `${targetFunc.id}@${callExpr.loc.start?.line || 0}:${callExpr.loc.start?.column || 0}`
        : null;
      const invocationBudget = invocationKey
        ? options.budgetManager.consumeOnce('maxTotalInvocations', invocationKey)
        : options.budgetManager.consume('maxTotalInvocations');
      if (!invocationBudget.allowed) {
        recordBudgetFailure(invocationBudget, options);
        return null;
      }
    }
  }
  if (callDepth > CALL_GRAPH_LIMITS.maxCallDepth) {
    if (options.limitations && !options.limitations.includes('call_graph_depth_limit_exceeded')) {
      options.limitations.push('call_graph_depth_limit_exceeded');
    }
    return null;
  }

  const childOpts = {
    ...options,
    code: sourceCode,
    filePath: targetPath || options.filePath,
    relativePath: targetPath || options.relativePath,
    functionRegistry: targetFunc.moduleRegistry || options.functionRegistry,
    moduleChain: options.moduleChain
      ? [...options.moduleChain, targetFunc.filePath || targetFunc.file]
      : [options.filePath || 'source.js', targetFunc.filePath || targetFunc.file],
    callStack: nextCallStack,
    callDepth
  };

  // 1. Concise arrow expression body: (x) => expr
  if (targetFunc.isArrowExpression) {
    const calleeScope = new TaintScope(null, `${targetFunc.name}_concise_return`);
    targetFunc.paramNames.forEach((pName, idx) => {
      if (typeof pName === 'string' && argTaints[idx]) {
        calleeScope.setTainted(pName, argTaints[idx]);
      } else if (pName && pName.type === 'ObjectPattern' && argTaints[idx]) {
        for (const prop of pName.properties) {
          calleeScope.setTainted(prop, argTaints[idx]);
        }
      }
    });
    return evaluateExpressionTaint(targetFunc.body, calleeScope, sourceCode, sinkContext, childOpts);
  }

  // 2. Block body function with return statements
  if (!targetFunc.returnStatements || targetFunc.returnStatements.length === 0) {
    return null; // Void function or no return statements
  }

  const calleeScope = new TaintScope(null, `${targetFunc.name}_return_eval`);
  targetFunc.paramNames.forEach((pName, idx) => {
    const argNode = childOpts.callExpr?.arguments?.[idx];
    if (typeof pName === 'string') {
      if (argTaints[idx]) {
        calleeScope.setTainted(pName, argTaints[idx]);
      }
      if (childOpts.callerScope && argNode?.type === 'Identifier') {
        childOpts.callerScope.copyProperties(argNode.name, pName);
      }
    } else if (pName && pName.type === 'ObjectPattern' && argTaints[idx]) {
      for (const prop of pName.properties) {
        let propTaint = null;
        if (argNode?.type === 'ObjectExpression') {
          const matchedProp = (argNode.properties || []).find((p) => {
            const k = p.key?.name || getStringValue(p.key);
            return k === prop;
          });
          if (matchedProp) {
            propTaint = evaluateExpressionTaint(matchedProp.value, childOpts.callerScope || calleeScope, sourceCode, sinkContext, childOpts);
          }
        } else if (argNode?.type === 'Identifier' && childOpts.callerScope) {
          propTaint = childOpts.callerScope.lookup(argNode.name, prop);
        } else {
          propTaint = argTaints[idx];
        }
        if (propTaint) {
          calleeScope.setTainted(prop, propTaint);
        }
      }
    }
  });

  // Traverse statements in the function body to update local variables in calleeScope
  function cloneScope(scope) {
    const clone = new TaintScope(scope.parent, scope.scopeName);
    clone.bindings = new Map(scope.bindings);
    clone.propertyBindings = new Map(scope.propertyBindings);
    clone.optionsBindings = new Map([...scope.optionsBindings]
      .map(([name, value]) => [name, value && typeof value === 'object' ? { ...value } : value]));
    clone.aliasSets = scope.aliasSets.map((aliases) => new Set(aliases));
    clone.declaredBindings = new Set(scope.declaredBindings);
    clone.knownValues = new Map(scope.knownValues);
    clone.allowlists = new Map(scope.allowlists);
    clone.pathBases = new Map(scope.pathBases);
    clone.instanceClasses = new Map(scope.instanceClasses);
    return clone;
  }

  function mergeBranchScopes(currentScope, branchScopes) {
    const names = new Set([
      ...currentScope.bindings.keys(),
      ...branchScopes.flatMap((scope) => [...scope.bindings.keys()])
    ]);
    for (const name of names) {
      const branchTaints = branchScopes.map((scope) => scope.lookup(name)).filter(Boolean);
      const preferred = pickPreferredTaintRecord(branchTaints, sinkContext);
      if (preferred) {
        currentScope.setTainted(name, preferred);
      } else if (currentScope.lookup(name)) {
        currentScope.setClean(name, { clearParentProperties: false });
      }
    }

    const propertyKeys = new Set([
      ...currentScope.propertyBindings.keys(),
      ...branchScopes.flatMap((scope) => [...scope.propertyBindings.keys()])
    ]);
    for (const key of propertyKeys) {
      const separator = key.indexOf('.');
      if (separator <= 0) continue;
      const objectName = key.slice(0, separator);
      const propertyName = key.slice(separator + 1);
      const branchTaints = branchScopes
        .map((scope) => scope.lookup(objectName, propertyName))
        .filter(Boolean);
      const preferred = pickPreferredTaintRecord(branchTaints, sinkContext);
      if (preferred) {
        currentScope.setPropertyTainted(objectName, propertyName, preferred);
      } else if (currentScope.lookup(objectName, propertyName)) {
        currentScope.clearPropertyTaint(objectName, propertyName, false, { localOnly: true });
      }
    }
  }

  const reachedReturns = [];

  function walkBodyStatements(stmts, currentScope) {
    if (!Array.isArray(stmts)) return { terminated: false };
    for (const stmt of stmts) {
      if (!stmt) continue;
      if (stmt.type === 'ReturnStatement') {
        if (stmt.argument) {
          const retTaint = evaluateExpressionTaint(stmt.argument, currentScope, sourceCode, sinkContext, childOpts);
          if (retTaint) reachedReturns.push(retTaint);
        }
        return { terminated: true };
      }
      if (stmt.type === 'ThrowStatement') {
        return { terminated: true };
      }
      if (stmt.type === 'VariableDeclaration') {
        for (const decl of stmt.declarations || []) {
          if (!decl || !decl.id || !decl.init) continue;
          if (decl.id.type === 'Identifier') {
            const varName = decl.id.name;
            const allowlist = extractStaticAllowlistValues(decl.init);
            if (allowlist) currentScope.setAllowlist(varName, allowlist);
            if (decl.init.type === 'RegExpLiteral') {
              currentScope.setKnownValue(varName, { _regexPattern: decl.init.pattern });
            } else if (isStaticValueNode(decl.init)) {
              currentScope.setKnownValue(varName, getStaticValue(decl.init));
            }
            if (decl.init.type === 'CallExpression') {
              const cPath = getMemberExpressionPath(decl.init.callee);
              if (cPath === 'path.resolve' || cPath === 'path.join') {
                currentScope.setPathBase(varName, { baseName: cPath });
              } else if (cPath === 'path.relative' && decl.init.arguments?.[1]?.type === 'Identifier') {
                currentScope.setPathBase(varName, { relativeOf: decl.init.arguments[1].name });
              }
            } else if (decl.init.type === 'NewExpression' &&
              decl.init.callee?.type === 'Identifier' &&
              decl.init.callee.name === 'URL' &&
              decl.init.arguments?.[0]?.type === 'Identifier') {
              currentScope.setPathBase(varName, { urlSourceVar: decl.init.arguments[0].name });
            }
            const varTaint = evaluateExpressionTaint(decl.init, currentScope, sourceCode, sinkContext, childOpts);
            if (varTaint) {
              currentScope.setTainted(varName, varTaint);
            } else {
              currentScope.setClean(varName, { clearParentProperties: false });
            }
            if (decl.init.type === 'Identifier') {
              currentScope.copyProperties(decl.init.name, varName);
            }
          }
        }
      } else if (stmt.type === 'ExpressionStatement' && stmt.expression?.type === 'AssignmentExpression') {
        const assign = stmt.expression;
        if (assign.left.type === 'Identifier') {
          const varName = assign.left.name;
          const rightTaint = evaluateExpressionTaint(assign.right, currentScope, sourceCode, sinkContext, childOpts);
          if (rightTaint) {
            currentScope.setTainted(varName, rightTaint);
          } else if (assign.operator === '=') {
            currentScope.setClean(varName, { clearParentProperties: false });
          }
          if (assign.right.type === 'Identifier') {
            currentScope.copyProperties(assign.right.name, varName);
          }
        } else if (assign.left.type === 'MemberExpression' && assign.left.object.type === 'Identifier') {
          const objName = assign.left.object.name;
          const propName = assign.left.property.type === 'Identifier' && !assign.left.computed
            ? assign.left.property.name
            : getStringValue(assign.left.property);
          if (propName) {
            const rightTaint = evaluateExpressionTaint(assign.right, currentScope, sourceCode, sinkContext, childOpts);
            if (rightTaint) {
              currentScope.setPropertyTainted(objName, propName, rightTaint);
            } else if (assign.operator === '=') {
              currentScope.clearPropertyTaint(objName, propName, true, { localOnly: true });
            }
          }
        }
      } else if (stmt.type === 'BlockStatement') {
        const res = walkBodyStatements(stmt.body, currentScope);
        if (res.terminated) return { terminated: true };
      } else if (stmt.type === 'IfStatement') {
        const testTrue = isStaticallyTruthyWithScope(stmt.test, currentScope);
        const testFalse = isStaticallyFalsyWithScope(stmt.test, currentScope);
        if (testTrue) {
          if (stmt.consequent) {
            const body = stmt.consequent.type === 'BlockStatement' ? stmt.consequent.body : [stmt.consequent];
            const res = walkBodyStatements(body, currentScope);
            if (res.terminated) return { terminated: true };
          }
          continue;
        }
        if (testFalse) {
          if (stmt.alternate) {
            const body = stmt.alternate.type === 'BlockStatement' ? stmt.alternate.body : [stmt.alternate];
            const res = walkBodyStatements(body, currentScope);
            if (res.terminated) return { terminated: true };
          }
          continue;
        }

        const guards = analyzeGuardCondition(stmt.test, currentScope);
        const testLoc = getNodeLocation(stmt.test);

        const ifScope = cloneScope(currentScope);
        applyGuardFacts(ifScope, guards.onTrue, testLoc);
        const ifBody = stmt.consequent
          ? (stmt.consequent.type === 'BlockStatement' ? stmt.consequent.body : [stmt.consequent])
          : [];
        const ifRes = walkBodyStatements(ifBody, ifScope);

        const elseScope = cloneScope(currentScope);
        applyGuardFacts(elseScope, guards.onFalse, testLoc);
        const elseBody = stmt.alternate
          ? (stmt.alternate.type === 'BlockStatement' ? stmt.alternate.body : [stmt.alternate])
          : [];
        const elseRes = walkBodyStatements(elseBody, elseScope);

        if (ifRes.terminated && elseRes.terminated) {
          return { terminated: true };
        }
        if (ifRes.terminated && !elseRes.terminated) {
          mergeBranchScopes(currentScope, [elseScope]);
        } else if (!ifRes.terminated && elseRes.terminated) {
          mergeBranchScopes(currentScope, [ifScope]);
        } else {
          mergeBranchScopes(currentScope, [ifScope, elseScope]);
        }
      }
    }
    return { terminated: false };
  }

  const statements = targetFunc.body && Array.isArray(targetFunc.body.body)
    ? targetFunc.body.body
    : [];
  const walkResult = walkBodyStatements(statements, calleeScope);

  if (reachedReturns.length > 0 || walkResult.terminated) {
    return pickPreferredTaintRecord(reachedReturns, sinkContext);
  }

  // Fallback for return statements inside unhandled constructs (e.g. switch/try inside helper)
  const fallbackReturns = [];
  for (const retStmt of targetFunc.returnStatements) {
    if (retStmt.argument) {
      const retTaint = evaluateExpressionTaint(retStmt.argument, calleeScope, sourceCode, sinkContext, childOpts);
      if (retTaint) fallbackReturns.push(retTaint);
    }
  }
  return pickPreferredTaintRecord(fallbackReturns, sinkContext);
}

function getGlobalPromiseMethod(callExpression, options = {}) {
  if (callExpression?.type !== 'CallExpression' ||
    callExpression.callee?.type !== 'MemberExpression' ||
    !['Promise.resolve', 'Promise.reject', 'Promise.all'].includes(
      getMemberExpressionPath(callExpression.callee)
    )) {
    return null;
  }
  const promiseIdentifier = callExpression.callee.object;
  if (options.sinkProvenanceResolver?.hasLexicalBinding?.('Promise', promiseIdentifier)) {
    return null;
  }
  return getMemberExpressionPath(callExpression.callee).slice('Promise.'.length);
}

function getPromiseCallbackInfo(callExpression, scope, sourceCode, sinkContext, options) {
  if (callExpression?.type !== 'CallExpression' ||
    callExpression.callee?.type !== 'MemberExpression') return null;
  const method = getStaticPropertyKey(
    callExpression.callee.property,
    callExpression.callee.computed,
    scope
  );
  if (method !== 'then' && method !== 'catch') return null;

  const promiseTaint = evaluateExpressionTaint(
    callExpression.callee.object,
    scope,
    sourceCode,
    sinkContext,
    options
  );
  if (!promiseTaint) return null;

  if (method === 'catch' && promiseTaint.promiseState !== 'rejected') {
    return {
      method,
      promiseTaint,
      callbackIndex: null,
      callbackValueTaint: null
    };
  }
  const callbackIndex = method === 'catch' || promiseTaint.promiseState === 'rejected'
    ? (method === 'catch' ? 0 : 1)
    : 0;
  const callbackValueTaint = promiseTaint.withPromiseState(null);
  let callbackElementTaints = null;
  const promiseExpression = callExpression.callee.object;
  const promiseValues = promiseExpression?.type === 'CallExpression' &&
    getGlobalPromiseMethod(promiseExpression, options) === 'all' &&
    promiseExpression.arguments?.[0]?.type === 'ArrayExpression'
    ? promiseExpression.arguments[0].elements
    : null;
  if (promiseValues) {
    callbackElementTaints = new Map();
    promiseValues.forEach((element, index) => {
      if (!element || element.type === 'SpreadElement') return;
      const elementTaint = evaluateExpressionTaint(
        element,
        scope,
        sourceCode,
        sinkContext,
        options
      );
      if (elementTaint) callbackElementTaints.set(index, elementTaint);
    });
  }
  return {
    method,
    promiseTaint,
    callbackIndex,
    callbackValueTaint,
    callbackElementTaints
  };
}

/**
 * Evaluates whether an expression node in the current scope is tainted.
 * Recursively resolves binary operations, template literals, member expressions, and identifiers.
 *
 * @param {Object} expr - AST expression node
 * @param {TaintScope} scope - Current lexical scope
 * @param {string} sourceCode - Raw code snippet
 * @param {string} [sinkContext=null] - Optional sink context for sanitizer checking
 * @param {Object} [options={}] - Coordinator options for inter-procedural propagation
 * @returns {TaintRecord|null} TaintRecord if expression carries tainted data, or null
 */
export function evaluateExpressionTaint(expr, scope, sourceCode = '', sinkContext = null, options = {}) {
  if (!expr || !scope) return null;
  if (options.globalState?.budgetExhausted) return null;
  const currentModule = options.relativePath || options.filePath || 'source.js';
  if (options.budgetManager) {
    const operationBudget = options.budgetManager.consume('maxTaintOperations');
    if (!operationBudget.allowed) {
      recordBudgetFailure(operationBudget, options);
      return null;
    }
  }

  // 1. Direct taint source check, e.g. req.query.name
  const directSource = inspectTaintSource(expr, sourceCode, {
    sinkProvenanceResolver: options.sinkProvenanceResolver
  });
  if (directSource) {
    if (options.sourceKinds &&
      !options.sourceKinds.includes(directSource.sourceKind)) return null;
    if (!directSource.file && (options.relativePath || options.filePath)) {
      directSource.file = options.relativePath || options.filePath;
    }
    const inherited = scope.lookup(directSource.root, directSource.property) ||
      scope.lookup(directSource.root);
    if (['framework_request_call', 'framework_request_member'].includes(directSource.sourceKind) &&
      !inherited) return null;
    if (options.requireVerifiedFrameworkRequestSources && !inherited &&
      !['environment', 'browser_location'].includes(directSource.sourceKind)) return null;
    const seed = options.frameworkEntryPointSeed;
    if (seed) {
      if (inherited) {
        const steps = [...inherited.steps];
        if (!steps.some((step) => step.frameworkEntryPoint)) {
          const routeStep = frameworkRegistrationStep(
            seed,
            seed.handlerModulePath || options.relativePath || options.filePath
          );
          if (routeStep) steps.push(routeStep);
        }
        steps.push({
          from: inherited.currentExpr,
          to: directSource.expression,
          expression: directSource.expression,
          line: directSource.line,
          column: directSource.column,
          file: options.relativePath || options.filePath
        });
        return new TaintRecord(
          inherited.source,
          directSource.expression,
          steps,
          inherited.sanitization,
          inherited.promiseState,
          inherited.provenance
        );
      }
      const routeStep = frameworkRegistrationStep(
        seed,
        seed.handlerModulePath || options.relativePath || options.filePath
      );
      return new TaintRecord(directSource, directSource.expression, routeStep ? [routeStep] : []);
    }
    if (options.requireVerifiedFrameworkRequestSources &&
      directSource.sourceKind !== 'environment') return inherited || null;
    return new TaintRecord(directSource, directSource.expression);
  }

  // 2. Identifier lookup in scope
  if (expr.type === 'Identifier') {
    return scope.lookup(expr.name);
  }

  // 3. MemberExpression lookup (e.g. data.name, values[0], data.user.cmd)
  if (expr.type === 'MemberExpression') {
    const fullPath = getStaticMemberExpressionPath(expr, scope);
    if (fullPath) {
      const parts = fullPath.split('.');
      if (parts.length > 1) {
        const rootObj = parts[0];
        const subProp = parts.slice(1).join('.');
        const propTaint = scope.lookup(rootObj, subProp);
        if (propTaint) return propTaint;
      }
    }

    // If the object part is an identifier, check property-specific taint
    if (expr.object.type === 'Identifier') {
      let propName = null;
      propName = getStaticPropertyKey(expr.property, expr.computed, scope);

      if (propName) {
        const propTaint = scope.lookup(expr.object.name, propName);
        if (propTaint) return propTaint;
        const objectTaint = scope.lookup(expr.object.name);
        if (objectTaint?.source?.property === 'body' || objectTaint?.source?.container) {
          return objectTaint;
        }
        return null;
      }

      // Check if entire object is tainted (fallback when property could not be statically determined)
      const objTaint = scope.lookup(expr.object.name);
      if (objTaint) return objTaint;
    } else {
      // Nested member expression, e.g. a.b.c
      const innerTaint = evaluateExpressionTaint(expr.object, scope, sourceCode, sinkContext, options);
      if (innerTaint) return innerTaint;
    }
  }

  // 4. BinaryExpression (string concatenation with '+' and bitwise scalar coercion)
  if (expr.type === 'BinaryExpression') {
    if (expr.operator === '|' || expr.operator === '>>' || expr.operator === '<<') {
      const sanEval = evaluateSanitizer(expr, sinkContext, {
        functionRegistry: options.functionRegistry,
        scope,
        sinkProvenanceResolver: options.sinkProvenanceResolver
      });
      if (sanEval?.isSanitized) {
        const inner = evaluateExpressionTaint(expr.left, scope, sourceCode, sinkContext, options) ||
          evaluateExpressionTaint(expr.right, scope, sourceCode, sinkContext, options);
        if (inner) return inner.withSanitization(sanEval, getNodeLocation(expr));
      }
    }
    if (expr.operator === '+') {
      const leftTaint = evaluateExpressionTaint(expr.left, scope, sourceCode, sinkContext, options);
      const rightTaint = evaluateExpressionTaint(expr.right, scope, sourceCode, sinkContext, options);
      const loc = getNodeLocation(expr);
      const snippet = sourceCode.slice(expr.start || 0, expr.end || 0).trim();

      // Safe query parameter value encoding: 'https://trusted.example/search?q=' + encodeURIComponent(input)
      if ((sinkContext === SINK_CONTEXTS.URL_REDIRECT || sinkContext === SINK_CONTEXTS.SSRF) &&
        !leftTaint &&
        rightTaint?.sanitization?.context === SINK_CONTEXTS.URL_COMPONENT) {
        const leftLit = getStringValue(expr.left);
        if (typeof leftLit === 'string' &&
          (/^(?:https?:\/\/[^/?#]+)?\/[^?#]*[?&][^=]*=$/i.test(leftLit) ||
            /^(?:https?:\/\/[^/?#]+)?\?[^=]*=$/i.test(leftLit))) {
          return null;
        }
      }

      // Concatenation with an unsanitized operand invalidates prior sanitization on the sibling operand
      const preferred = pickPreferredTaintRecord([leftTaint, rightTaint], sinkContext);
      if (preferred) {
        let finalRecord = preferred;
        if (finalRecord.sanitization?.sanitized) {
          // If concatenating a path-contained or redirect-contained value with static '..' or '//', break guarantee
          const otherNode = finalRecord === leftTaint ? expr.right : expr.left;
          const otherLit = getStringValue(otherNode);
          if ((finalRecord.sanitization.context === 'file_path_contained' &&
            (typeof otherLit !== 'string' || otherLit.includes('..'))) ||
            (finalRecord.sanitization.context === 'redirect_contained' &&
              finalRecord === rightTaint && typeof otherLit === 'string' && !otherLit.startsWith('/'))) {
            finalRecord = finalRecord.withBrokenSanitization('post_sanitization_concatenation', loc, snippet);
          }
        }
        if (isTaintSanitized(finalRecord, sinkContext)) {
          return finalRecord;
        }
        return finalRecord.withStep(
          finalRecord === leftTaint
            ? `(${finalRecord.currentExpr} + ...)`
            : `(... + ${finalRecord.currentExpr})`,
          loc,
          snippet
        );
      }
    }
  }

  // 4b. UnaryExpression (+value numeric scalar coercion)
  if (expr.type === 'UnaryExpression' && expr.operator === '+') {
    const inner = evaluateExpressionTaint(expr.argument, scope, sourceCode, sinkContext, options);
    if (inner) {
      const sanEval = evaluateSanitizer(expr, sinkContext, {
        functionRegistry: options.functionRegistry,
        scope,
        sinkProvenanceResolver: options.sinkProvenanceResolver
      });
      if (sanEval?.isSanitized) {
        return inner.withSanitization(sanEval, getNodeLocation(expr));
      }
      return inner;
    }
  }

  // 5. TemplateLiteral (e.g. `SELECT * FROM ${user}`)
  if (expr.type === 'TemplateLiteral') {
    const subResults = [];
    for (const subExpr of expr.expressions || []) {
      const subTaint = evaluateExpressionTaint(subExpr, scope, sourceCode, sinkContext, options);
      if (subTaint) subResults.push(subTaint);
    }
    const preferred = pickPreferredTaintRecord(subResults, sinkContext);
    if (preferred) {
      if ((sinkContext === SINK_CONTEXTS.URL_REDIRECT || sinkContext === SINK_CONTEXTS.SSRF) &&
        subResults.length === 1 &&
        preferred.sanitization?.context === SINK_CONTEXTS.URL_COMPONENT) {
        const prefixRaw = expr.quasis?.[0]?.value?.cooked ?? expr.quasis?.[0]?.value?.raw ?? '';
        if (/^(?:https?:\/\/[^/?#]+)?\/[^?#]*[?&][^=]*=$/i.test(prefixRaw) ||
          /^(?:https?:\/\/[^/?#]+)?\?[^=]*=$/i.test(prefixRaw)) {
          return null;
        }
      }
      if (isTaintSanitized(preferred, sinkContext)) {
        return preferred;
      }
      const loc = getNodeLocation(expr);
      return preferred.withStep(
        `\`... \${${preferred.currentExpr}} ...\``,
        loc,
        sourceCode.slice(expr.start || 0, expr.end || 0).trim()
      );
    }
  }

  // 6. ObjectExpression (e.g. { sql: query, text: ... })
  if (expr.type === 'ObjectExpression') {
    for (const prop of expr.properties || []) {
      if (prop.type === 'Property' || prop.type === 'ObjectProperty') {
        const propTaint = evaluateExpressionTaint(prop.value, scope, sourceCode, sinkContext, options);
        if (propTaint && !isTaintSanitized(propTaint, sinkContext)) {
          const keyName = prop.key.type === 'Identifier' ? prop.key.name : getStringValue(prop.key);
          const loc = getNodeLocation(prop);
          return propTaint.withStep(
            `{ ... ${keyName}: ... }`,
            loc,
            sourceCode && prop.start !== undefined && prop.end !== undefined
              ? sourceCode.slice(prop.start, prop.end).trim()
              : `${keyName}: ${propTaint.currentExpr}`
          );
        }
      }
    }
  }

  // 7. ArrayExpression (e.g. [ 'git', userArg ])
  if (expr.type === 'ArrayExpression') {
    const elements = expr.elements || [];
    for (let i = 0; i < elements.length; i++) {
      const el = elements[i];
      if (!el) continue;
      const elTaint = evaluateExpressionTaint(el, scope, sourceCode, sinkContext, options);
      if (elTaint && !isTaintSanitized(elTaint, sinkContext)) {
        const loc = getNodeLocation(el);
        return elTaint.withStep(
          `[${i}]: ${elTaint.currentExpr}`,
          loc,
          sourceCode && el.start !== undefined && el.end !== undefined
            ? sourceCode.slice(el.start, el.end).trim()
            : `element [${i}]`
        );
      }
    }
  }

  // 8. ConditionalExpression (ternary: condition ? a : b) with static & guard-aware pruning
  if (expr.type === 'ConditionalExpression') {
    if (isStaticallyTruthyWithScope(expr.test, scope)) {
      return evaluateExpressionTaint(expr.consequent, scope, sourceCode, sinkContext, options);
    }
    if (isStaticallyFalsyWithScope(expr.test, scope)) {
      return evaluateExpressionTaint(expr.alternate, scope, sourceCode, sinkContext, options);
    }
    const guards = analyzeGuardCondition(expr.test, scope);
    const testLoc = getNodeLocation(expr.test);
    const consScope = guards.onTrue.length > 0 ? scope.createChildScope('ternary_true') : scope;
    if (consScope !== scope) applyGuardFacts(consScope, guards.onTrue, testLoc);
    const altScope = guards.onFalse.length > 0 ? scope.createChildScope('ternary_false') : scope;
    if (altScope !== scope) applyGuardFacts(altScope, guards.onFalse, testLoc);
    let consTaint = evaluateExpressionTaint(expr.consequent, consScope, sourceCode, sinkContext, options);
    const altTaint = evaluateExpressionTaint(expr.alternate, altScope, sourceCode, sinkContext, options);
    if (guards.onTrue.length > 0) {
      const guardFacts = guards.onTrue.filter((fact) => fact.sanitization);
      if (guardFacts.length > 0 && consTaint && !consTaint.sanitization?.sanitized) {
        for (const fact of guardFacts) {
          consTaint = consTaint.withSanitization(fact.sanitization, testLoc);
        }
      }
    }
    const preferred = pickPreferredTaintRecord([consTaint, altTaint], sinkContext);
    if (preferred) return preferred;
  }

  // 7. LogicalExpression (a || b, a && b)
  if (expr.type === 'LogicalExpression') {
    if (expr.operator === '&&' && isStaticallyFalsyWithScope(expr.left, scope)) {
      return evaluateExpressionTaint(expr.left, scope, sourceCode, sinkContext, options);
    }
    if (expr.operator === '||' && isStaticallyTruthyWithScope(expr.left, scope)) {
      return evaluateExpressionTaint(expr.left, scope, sourceCode, sinkContext, options);
    }
    const leftTaint = evaluateExpressionTaint(expr.left, scope, sourceCode, sinkContext, options);
    const rightTaint = evaluateExpressionTaint(expr.right, scope, sourceCode, sinkContext, options);
    const preferred = pickPreferredTaintRecord([leftTaint, rightTaint], sinkContext);
    if (preferred) return preferred;
  }

  // 8b. NewExpression (new URL(...), new ClassName(...))
  if (expr.type === 'NewExpression' && expr.callee) {
    if (expr.callee.type === 'Identifier' && expr.callee.name === 'URL') {
      const argTaint = evaluateExpressionTaint(expr.arguments?.[0], scope, sourceCode, sinkContext, options);
      if (argTaint && !isTaintSanitized(argTaint, sinkContext)) {
        const loc = getNodeLocation(expr);
        return argTaint.withStep('new URL(...)', loc, sourceCode.slice(expr.start || 0, expr.end || 0).trim());
      }
    }
  }

  // 8. SequenceExpression ((a, b))
  if (expr.type === 'SequenceExpression') {
    const exprs = expr.expressions || [];
    if (exprs.length > 0) {
      return evaluateExpressionTaint(exprs[exprs.length - 1], scope, sourceCode, sinkContext, options);
    }
  }

  // 9. AwaitExpression (e.g. await helper(req.query.cmd))
  if (expr.type === 'AwaitExpression') {
    return evaluateExpressionTaint(expr.argument, scope, sourceCode, sinkContext, options);
  }

  // 10. CallExpression (check for sanitizers, user-defined function returns, or fallback argument propagation)
  if (expr.type === 'CallExpression') {
    const promiseMethod = getGlobalPromiseMethod(expr, options);
    if (promiseMethod) {
      const promiseValueTaint = evaluateExpressionTaint(
        expr.arguments?.[0],
        scope,
        sourceCode,
        sinkContext,
        options
      );
      if (!promiseValueTaint) return null;
      const loc = getNodeLocation(expr);
      const callSnippet = sourceCode && expr.start !== undefined && expr.end !== undefined
        ? sourceCode.slice(expr.start, expr.end).trim()
        : `Promise.${promiseMethod}(...)`;
      const promiseState = promiseMethod === 'reject'
        ? 'rejected'
        : promiseMethod === 'all'
          ? null
          : 'fulfilled';
      return promiseValueTaint
        .withStep(`Promise.${promiseMethod}()`, loc, callSnippet)
        .withPromiseState(promiseState);
    }

    if (expr.callee?.type === 'MemberExpression' &&
      ['some', 'every'].includes(
        getStaticPropertyKey(expr.callee.property, expr.callee.computed, scope)
      )) {
      return null;
    }

    // Check sanitizer for specific sink context if provided
    const sanitizerEval = evaluateSanitizer(expr, sinkContext, {
      functionRegistry: options.functionRegistry,
      scope,
      sinkProvenanceResolver: options.sinkProvenanceResolver
    });
    if (sanitizerEval?.isIncompatible) {
      const incompatibleArg = expr.arguments?.find((arg) =>
        evaluateExpressionTaint(arg, scope, sourceCode, null, options)
      );
      if (incompatibleArg) {
        const innerTaint = evaluateExpressionTaint(incompatibleArg, scope, sourceCode, sinkContext, options);
        if (innerTaint) {
          const loc = getNodeLocation(expr);
          return innerTaint.withStep(
            `${sanitizerEval.sanitizerName || 'sanitizer'} [different context]`,
            { ...loc, kind: 'sanitizer_mismatch', sanitizer: sanitizerEval.sanitizerName },
            `${sanitizerEval.sanitizerName || 'sanitizer'} does not sanitize ${sinkContext || 'this'} sinks`
          );
        }
      }
    }
    // Analyze a project-defined implementation instead of trusting its qualified name.
    let targetFunc = null;
    let calleeResolutionAttempted = false;
    if (sanitizerEval?.isSanitized && options.functionRegistry) {
      targetFunc = options.functionRegistry.resolveCallee(expr.callee, options);
      calleeResolutionAttempted = true;
    }
    if (sanitizerEval?.isSanitized && !targetFunc) {
      const firstArg = expr.arguments?.[0];
      const innerTaint = evaluateExpressionTaint(firstArg, scope, sourceCode, sinkContext, options);
      if (innerTaint) {
        return innerTaint.withSanitization(sanitizerEval, getNodeLocation(expr));
      }
      return null;
    }

    // Check post-sanitization unsafe transformations (e.g. decoding after encoding, unsafe replace(), post-containment path manipulation)
    {
      const recvTaintCheck = expr.callee?.type === 'MemberExpression'
        ? evaluateExpressionTaint(expr.callee.object, scope, sourceCode, null, options)
        : null;
      const argTaintsCheck = (expr.arguments || []).map((arg) =>
        evaluateExpressionTaint(arg, scope, sourceCode, null, options)
      );
      const postSanTransform = evaluatePostSanitizationTransform(expr, recvTaintCheck, argTaintsCheck);
      if (postSanTransform?.breaksSanitization) {
        const sourceRecord = (recvTaintCheck?.sanitization?.sanitized ? recvTaintCheck : null) ||
          argTaintsCheck.find((t) => t?.sanitization?.sanitized);
        if (sourceRecord) {
          const loc = getNodeLocation(expr);
          const snippet = sourceCode && expr.start !== undefined && expr.end !== undefined
            ? sourceCode.slice(expr.start, expr.end).trim()
            : 'transform(...)';
          return sourceRecord.withBrokenSanitization(postSanTransform.reason, loc, snippet);
        }
      }
    }

    const promiseCallback = getPromiseCallbackInfo(
      expr,
      scope,
      sourceCode,
      sinkContext,
      options
    );
    if (promiseCallback) {
      const callback = promiseCallback.callbackIndex === null
        ? null
        : expr.arguments?.[promiseCallback.callbackIndex];
      if (callback && (
        callback.type === 'FunctionExpression' ||
        callback.type === 'ArrowFunctionExpression'
      )) {
        const cbParams = extractParamNames(callback.params);
        const cbDesc = new FunctionDescriptor({
          id: `${promiseCallback.method}_callback:${expr.loc?.start?.line || 1}`,
          name: `${promiseCallback.method}_callback`,
          file: options.filePath || 'source.js',
          node: callback,
          params: callback.params || [],
          paramNames: cbParams,
          body: callback.body,
          isArrowExpression: callback.type === 'ArrowFunctionExpression' && callback.body.type !== 'BlockStatement',
          returnStatements: callback.body.type === 'BlockStatement' ? findReturnStatements(callback.body) : [],
          sourceCode
        });
        const cbRet = evaluateFunctionReturnTaint(
          cbDesc,
          [promiseCallback.callbackValueTaint],
          sourceCode,
          sinkContext,
          {
            ...options,
            callerScope: scope,
            callExpr: expr
          }
        );
        return cbRet?.withPromiseState('fulfilled') || null;
      }
      if (promiseCallback.callbackIndex === null ||
        !callback ||
        callback.type === 'NullLiteral') {
        return promiseCallback.promiseTaint;
      }
    }

    // Inter-procedural function return evaluation for user-defined functions (including class instance & DI methods)
    if (options.functionRegistry) {
      if (!calleeResolutionAttempted) {
        targetFunc = options.functionRegistry.resolveCallee(expr.callee, options);
      }
      if (!targetFunc && expr.callee?.type === 'MemberExpression') {
        const propName = !expr.callee.computed && expr.callee.property?.type === 'Identifier'
          ? expr.callee.property.name
          : getStringValue(expr.callee.property);
        if (propName && expr.callee.object?.type === 'Identifier') {
          const instanceClass = scope.getInstanceClass?.(expr.callee.object.name);
          targetFunc = instanceClass?.methods?.get(propName) || null;
        } else if (propName &&
          expr.callee.object?.type === 'MemberExpression' &&
          expr.callee.object.object?.type === 'ThisExpression') {
          const fieldName = !expr.callee.object.computed && expr.callee.object.property?.type === 'Identifier'
            ? expr.callee.object.property.name
            : getStringValue(expr.callee.object.property);
          const instanceClass = fieldName ? scope.getInstanceClass?.(`this.${fieldName}`) : null;
          targetFunc = instanceClass?.methods?.get(propName) || null;
        }
      }
      if (targetFunc) {
        const argTaints = (expr.arguments || []).map((arg) =>
          evaluateExpressionTaint(arg, scope, sourceCode, sinkContext, options)
        );
        const retTaint = evaluateFunctionReturnTaint(targetFunc, argTaints, sourceCode, sinkContext, {
          ...options,
          callerScope: scope,
          callExpr: expr
        });
        if (retTaint) {
          const loc = getNodeLocation(expr);
          const callSnippet = sourceCode && expr.start !== undefined && expr.end !== undefined
            ? sourceCode.slice(expr.start, expr.end).trim()
            : `${targetFunc.name}(...)`;
          const callMetadata = callBoundaryMetadata(options, expr, targetFunc);
          return retTaint.withStep(`${targetFunc.name}()`, {
            ...loc,
            file: currentModule,
            ...callMetadata
          }, callSnippet);
        }
        // Known user-defined function returned clean value
        return null;
      }
    }

    // Check if callee receiver object is tainted (e.g. str.replace(...), str.trim())
    if (expr.callee?.type === 'MemberExpression') {
      const receiverTaint = evaluateExpressionTaint(expr.callee.object, scope, sourceCode, sinkContext, options);
      if (receiverTaint && !isTaintSanitized(receiverTaint, sinkContext)) {
        const loc = getNodeLocation(expr);
        const calleeStr = getMemberExpressionPath(expr.callee) || 'method';
        const callSnippet = sourceCode && expr.start !== undefined && expr.end !== undefined
          ? sourceCode.slice(expr.start, expr.end).trim()
          : `${calleeStr}(...)`;
        return receiverTaint.withStep(`${calleeStr}()`, loc, callSnippet);
      }
    }

    // Fallback: Check if any argument is tainted for unknown / unresolved calls.
    // If an argument is tainted, the returned value of the call inherits taint unless it was an effective sanitizer.
    for (const arg of expr.arguments || []) {
      const argTaint = evaluateExpressionTaint(arg, scope, sourceCode, sinkContext, options);
      if (argTaint && !isTaintSanitized(argTaint, sinkContext)) {
        const loc = getNodeLocation(expr);
        const calleeStr = getMemberExpressionPath(expr.callee) || expr.callee?.name || 'call';
        const callSnippet = sourceCode && expr.start !== undefined && expr.end !== undefined
          ? sourceCode.slice(expr.start, expr.end).trim()
          : `${calleeStr}(...)`;
        const extraMeta = sanitizerEval?.isIncompatible && sanitizerEval.sanitizerName
          ? { kind: 'sanitizer_mismatch', sanitizer: sanitizerEval.sanitizerName }
          : {};
        return argTaint.withStep(`${calleeStr}(...)`, { ...loc, ...extraMeta }, callSnippet);
      }
    }
  }

  return null;
}

/**
 * Formats a clear, structured evidence string from a confirmed taint trace.
 */
function formatTaintEvidence(source, steps, sink) {
  const parts = [];
  parts.push(`Source: ${source.expression} (L${source.line})`);
  if (steps && steps.length > 0) {
    const stepNames = steps.map((s) => s.to).filter(Boolean);
    if (stepNames.length > 0) {
      parts.push(`Flow: ${stepNames.join(' -> ')}`);
    }
  }
  parts.push(`Sink: ${sink.expression} (L${sink.line}) (<redacted>)`);
  return parts.join(' | ');
}

function frameworkRegistrationStep(seed, targetModulePath) {
  if (!seed?.modulePath || !targetModulePath) return null;
  const frameworkName = seed.frameworkName || 'Express';
  const lifecycleHook = seed.lifecycleHook || null;
  const registration = lifecycleHook
    ? `${frameworkName} ${lifecycleHook} hook registration`
    : `${frameworkName} route registration`;
  return {
    from: registration,
    to: 'registered request handler',
    expression: lifecycleHook
      ? registration
      : `${frameworkName} ${seed.method} route handler registration`,
    line: seed.line,
    column: seed.column,
    file: seed.modulePath,
    fromModule: seed.modulePath,
    toModule: targetModulePath,
    ...(seed.importExport ? { importExport: seed.importExport } : {}),
    frameworkEntryPoint: true,
    registrationMethod: seed.method,
    ...(lifecycleHook ? { lifecycleHook } : {})
  };
}

function requestPatternSource(segments, node, modulePath, parameterName) {
  const location = getNodeLocation(node);
  const root = parameterName || 'request';
  const path = `${root}.${segments.join('.')}`;
  return {
    isSource: true,
    root,
    property: segments[0],
    path,
    segments: [root, ...segments],
    subProperty: segments.slice(1).join('.') || null,
    expression: path,
    line: location.line,
    column: location.column,
    file: modulePath
  };
}

function seedFrameworkRequestParameter(functionNode, seed, scope, modulePath, options) {
  const limitations = options.limitations || [];
  const consumeSeedOperation = () => {
    if (!options.budgetManager) return true;
    const operation = options.budgetManager.consume('maxTaintOperations');
    recordBudgetFailure(operation, options);
    return operation.allowed;
  };
  const routeStep = frameworkRegistrationStep(seed, modulePath);
  const sourceFor = (segments, node, parameterName, container = false) => {
    const source = requestPatternSource(segments, node, modulePath, parameterName);
    if (container) source.container = true;
    return new TaintRecord(source, source.expression, routeStep ? [routeStep] : []);
  };

  if (seed.frameworkName === 'NestJS') {
    for (const source of seed.parameterSources || []) {
      const parameter = functionNode.params?.[source.parameterIndex];
      let pattern = parameter?.type === 'TSParameterProperty'
        ? parameter.parameter
        : parameter;
      if (pattern?.type === 'AssignmentPattern') pattern = pattern.left;
      if (pattern?.type !== 'Identifier') {
        if (!limitations.includes('unsupported_framework_request_parameter')) {
          limitations.push('unsupported_framework_request_parameter');
        }
        continue;
      }
      if (source.requestObject) {
        for (const property of TAINT_PROPERTIES) {
          if (!consumeSeedOperation()) return;
          scope.setPropertyTainted(
            pattern.name,
            property,
            sourceFor([property], pattern, pattern.name)
          );
        }
        continue;
      }
      if (!consumeSeedOperation()) return;
      const segments = [source.property];
      if (source.sourceKey) segments.push(source.sourceKey);
      scope.setTainted(
        pattern.name,
        sourceFor(segments, pattern, null, !source.sourceKey)
      );
    }
    return;
  }

  if (seed.frameworkName === 'Next.js App Router') {
    let contextPattern = functionNode.params?.[1];
    if (contextPattern?.type === 'AssignmentPattern') {
      contextPattern = contextPattern.left;
    }
    if (contextPattern?.type === 'Identifier') {
      if (consumeSeedOperation()) {
        scope.setPropertyTainted(
          contextPattern.name,
          'params',
          sourceFor(['params'], contextPattern, contextPattern.name, true)
        );
      }
    } else if (contextPattern?.type === 'ObjectPattern') {
      const seedParamsPattern = (pattern, segments) => {
        if (pattern?.type === 'AssignmentPattern') {
          seedParamsPattern(pattern.left, segments);
          return;
        }
        if (pattern?.type === 'Identifier') {
          if (!consumeSeedOperation()) return;
          scope.setTainted(
            pattern.name,
            sourceFor(
              ['params', ...segments],
              pattern,
              'routeContext',
              segments.length === 0
            )
          );
          return;
        }
        if (pattern?.type !== 'ObjectPattern') {
          if (!limitations.includes('unsupported_framework_request_pattern')) {
            limitations.push('unsupported_framework_request_pattern');
          }
          return;
        }
        for (const property of pattern.properties || []) {
          if (property.type === 'RestElement') {
            if (!limitations.includes('unsupported_framework_request_pattern')) {
              limitations.push('unsupported_framework_request_pattern');
            }
            continue;
          }
          const key = property.computed
            ? getStringValue(property.key)
            : property.key?.name || getStringValue(property.key);
          if (!key) {
            if (!limitations.includes('unsupported_framework_request_pattern')) {
              limitations.push('unsupported_framework_request_pattern');
            }
            continue;
          }
          seedParamsPattern(property.value, [...segments, key]);
        }
      };
      for (const property of contextPattern.properties || []) {
        const key = property.type === 'RestElement'
          ? null
          : property.computed
            ? getStringValue(property.key)
            : property.key?.name || getStringValue(property.key);
        if (key === 'params') {
          seedParamsPattern(property.value, []);
        } else if (property.type === 'RestElement' || !key) {
          if (!limitations.includes('unsupported_framework_request_pattern')) {
            limitations.push('unsupported_framework_request_pattern');
          }
        }
      }
    } else if (contextPattern) {
      if (!limitations.includes('unsupported_framework_request_parameter')) {
        limitations.push('unsupported_framework_request_parameter');
      }
    }
  }

  const parameter = functionNode.params?.[0];
  if (!parameter) {
    if (!limitations.includes('unsupported_framework_request_parameter')) {
      limitations.push('unsupported_framework_request_parameter');
    }
    return;
  }

  const parameterPattern = parameter.type === 'AssignmentPattern' ? parameter.left : parameter;

  if (parameterPattern.type === 'Identifier') {
    for (const property of TAINT_PROPERTIES) {
      if (!consumeSeedOperation()) return;
      const source = sourceFor([property], parameterPattern, parameterPattern.name);
      scope.setPropertyTainted(parameterPattern.name, property, source);
    }
    return;
  }

  if (parameterPattern.type !== 'ObjectPattern') {
    if (!limitations.includes('unsupported_framework_request_parameter')) {
      limitations.push('unsupported_framework_request_parameter');
    }
    return;
  }

  let seededBindings = 0;
  const walkPattern = (pattern, segments) => {
    if (!pattern) return;
    if (pattern.type === 'AssignmentPattern') {
      walkPattern(pattern.left, segments);
      return;
    }
    if (pattern.type === 'Identifier') {
      if (!segments.length || !TAINT_PROPERTIES.has(segments[0])) return;
      if (!consumeSeedOperation()) return;
      scope.setTainted(pattern.name, sourceFor(segments, pattern, null));
      seededBindings++;
      return;
    }
    if (pattern.type === 'RestElement') {
      if (segments.length && TAINT_PROPERTIES.has(segments[0]) &&
        pattern.argument?.type === 'Identifier') {
        if (!consumeSeedOperation()) return;
        scope.setTainted(pattern.argument.name, sourceFor(segments, pattern.argument, null));
        seededBindings++;
      } else if (!limitations.includes('unsupported_framework_request_pattern')) {
        limitations.push('unsupported_framework_request_pattern');
      }
      return;
    }
    if (pattern.type !== 'ObjectPattern') {
      if (!limitations.includes('unsupported_framework_request_pattern')) {
        limitations.push('unsupported_framework_request_pattern');
      }
      return;
    }
    for (const property of pattern.properties || []) {
      if (property.type === 'RestElement') {
        walkPattern(property, segments);
        continue;
      }
      const key = property.computed
        ? getStringValue(property.key)
        : property.key?.name || getStringValue(property.key);
      if (!key) {
        if (!limitations.includes('unsupported_framework_request_pattern')) {
          limitations.push('unsupported_framework_request_pattern');
        }
        continue;
      }
      const nextSegments = [...segments, key];
      if (segments.length === 0 && !TAINT_PROPERTIES.has(key)) continue;
      walkPattern(property.value, nextSegments);
    }
  };

  walkPattern(parameterPattern, []);
  if (seededBindings === 0 &&
    !limitations.includes('unsupported_framework_request_pattern')) {
    limitations.push('unsupported_framework_request_pattern');
  }
}

/**
 * Analyzes an AST function or script body for intra-function taint flows.
 *
 * @param {Object} functionNode - AST node (FunctionDeclaration, ArrowFunctionExpression, Program, etc.)
 * @param {Object} options - Options: code, filePath, relativePath
 * @returns {Array<Object>} List of confirmed taint findings
 */
export function analyzeFunctionTaint(functionNode, options = {}) {
  const code = options.code || '';
  const relativePath = options.relativePath || options.filePath || 'source.js';
  const findings = [];
  const rootScope = new TaintScope(options.closureScope || null, 'function_root');
  for (const [allowlistName, allowlistValues] of (options.globalAllowlists || [])) {
    rootScope.setAllowlist(allowlistName, allowlistValues);
  }
  const childProcessAliases = new Map(options.childProcessAliases || []);
  const functionRegistry = options.functionRegistry || null;
  const localFunctionDescriptors = new Map();
  const initialParamTaint = options.initialParamTaint || null;
  const callStack = options.callStack || new Set();
  const callDepth = options.callDepth || 0;
  const limitations = options.limitations || [];
  const globalState = options.globalState || { totalInvocations: 0, limitsExceeded: false };
  const functionBudgetScope = `${relativePath}#${functionNode.id?.name || functionNode.type}@${functionNode.loc?.start?.line || 0}:${functionNode.loc?.start?.column || 0}`;

  if (functionNode.type !== 'Program' && functionNode.body?.type === 'BlockStatement') {
    const enclosingName = functionNode.id?.name || `function@${functionNode.loc?.start?.line || 0}`;
    for (const statement of functionNode.body.body || []) {
      let localName = null;
      let localNode = null;
      if (statement.type === 'FunctionDeclaration' && statement.id?.name) {
        localName = statement.id.name;
        localNode = statement;
      } else if (statement.type === 'VariableDeclaration') {
        for (const declaration of statement.declarations || []) {
          if (declaration.id?.type !== 'Identifier' ||
            !['FunctionExpression', 'ArrowFunctionExpression'].includes(declaration.init?.type)) continue;
          localName = declaration.id.name;
          localNode = declaration.init;
          const isArrowExpression = localNode.type === 'ArrowFunctionExpression' &&
            localNode.body.type !== 'BlockStatement';
          const descriptor = new FunctionDescriptor({
            id: `${relativePath}#${enclosingName}.${localName}:${declaration.loc?.start?.line || 1}`,
            name: `${enclosingName}.${localName}`,
            file: relativePath,
            node: localNode,
            params: localNode.params || [],
            paramNames: extractParamNames(localNode.params || []),
            body: localNode.body,
            isArrowExpression,
            returnStatements: isArrowExpression ? [] : findReturnStatements(localNode.body),
            sourceCode: code
          });
          descriptor.moduleRegistry = functionRegistry;
          descriptor.isLocalClosure = true;
          localFunctionDescriptors.set(localName, descriptor);
        }
        continue;
      }
      if (!localName || !localNode) continue;
      const descriptor = new FunctionDescriptor({
        id: `${relativePath}#${enclosingName}.${localName}:${localNode.loc?.start?.line || 1}`,
        name: `${enclosingName}.${localName}`,
        file: relativePath,
        node: localNode,
        params: localNode.params || [],
        paramNames: extractParamNames(localNode.params || []),
        body: localNode.body,
        returnStatements: findReturnStatements(localNode.body),
        sourceCode: code
      });
      descriptor.moduleRegistry = functionRegistry;
      descriptor.isLocalClosure = true;
      localFunctionDescriptors.set(localName, descriptor);
    }

    for (const statement of functionNode.body.body || []) {
      if (statement.type !== 'VariableDeclaration') continue;
      for (const declaration of statement.declarations || []) {
        if (declaration.id?.type !== 'Identifier' || declaration.init?.type !== 'Identifier') continue;
        const target = localFunctionDescriptors.get(declaration.init.name) ||
          functionRegistry?.resolveCallee(declaration.init, options);
        if (target) localFunctionDescriptors.set(declaration.id.name, target);
      }
    }
  }

  for (const param of functionNode.params || []) {
    const binding = param.type === 'AssignmentPattern'
      ? param.left
      : param.type === 'RestElement'
        ? param.argument
        : param;
    for (const localBinding of collectDestructuredBindings(binding)) {
      rootScope.setClean(localBinding.name, { clearParentProperties: false });
    }
  }

  // Bind initial parameters if passed by an inter-procedural caller
  if (initialParamTaint && functionNode.params) {
    const paramNames = extractParamNames(functionNode.params);
    paramNames.forEach((pName, idx) => {
      if (typeof pName === 'string') {
        const t = initialParamTaint.get(pName) || initialParamTaint.get(idx);
        if (t) {
          rootScope.setTainted(pName, t);
        }
        const parameter = functionNode.params[idx]?.type === 'AssignmentPattern'
          ? functionNode.params[idx].left
          : functionNode.params[idx];
        if (parameter?.type === 'ArrayPattern') {
          for (const binding of collectDestructuredBindings(parameter)) {
            if (binding.path.length !== 1) continue;
            const elementTaint = initialParamTaint.get(Number(binding.path[0]));
            if (elementTaint) rootScope.setTainted(binding.name, elementTaint);
          }
        }
        if (options.callerScope && options.callerArgNames?.[idx]) {
          options.callerScope.copyProperties(options.callerArgNames[idx], pName);
        }
      } else if (pName && pName.type === 'ObjectPattern') {
        for (const prop of pName.properties) {
          const propTaint = initialParamTaint.get(prop);
          if (propTaint) {
            rootScope.setTainted(prop, propTaint);
          }
        }
      } else if (pName && pName.type === 'ArrayPattern') {
        for (const binding of collectDestructuredBindings(pName)) {
          if (binding.path.length !== 1) continue;
          const propTaint = initialParamTaint.get(binding.path[0]);
          if (propTaint) rootScope.setTainted(binding.name, propTaint);
        }
      }
    });
  }

  if (options.frameworkEntryPointSeed) {
    seedFrameworkRequestParameter(
      functionNode,
      options.frameworkEntryPointSeed,
      rootScope,
      relativePath,
      options
    );
    if (options.frameworkEntryPointSeed.frameworkName === 'Koa') {
      const handlerParams = functionNode.params || [];
      const ctxName = handlerParams[0]?.type === 'AssignmentPattern'
        ? handlerParams[0].left?.name
        : handlerParams[0]?.name;
      if (ctxName) {
        const stateAssignmentPattern = new RegExp(
          `\\b${ctxName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.state\\.([A-Za-z_$][\\w$]*)\\s*=\\s*${ctxName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.(?:request\\.)?query\\.([A-Za-z_$][\\w$]*)`,
          'g'
        );
        for (const match of code.matchAll(stateAssignmentPattern)) {
          const stateProp = match[1];
          const queryProp = match[2];
          const source = {
            expression: `${ctxName}.query.${queryProp}`,
            file: relativePath,
            line: 1,
            column: 0
          };
          rootScope.setPropertyTainted(
            ctxName,
            `state.${stateProp}`,
            new TaintRecord(source, `${ctxName}.state.${stateProp}`)
          );
        }
      }
    }
    // Bind NestJS constructor DI service classes (e.g. this.userService)
    const diProps = options.frameworkEntryPointSeed.diProperties;
    if (diProps && typeof diProps === 'object') {
      for (const [fieldName, diInfo] of Object.entries(diProps)) {
        let classInfo = functionRegistry?.resolveClass?.(diInfo.className, options) || null;
        if (!classInfo && diInfo.targetModulePath && options.functionRegistriesByModule) {
          const targetReg = options.functionRegistriesByModule.get(diInfo.targetModulePath);
          classInfo = targetReg?.classes?.get(diInfo.className) || null;
        }
        if (classInfo) {
          rootScope.setInstanceClass(`this.${fieldName}`, classInfo);
        }
      }
    }
    // Propagate ordered middleware chain state into the downstream handler
    const mwChain = options.frameworkEntryPointSeed.middlewareChain;
    if (!options.skipMiddlewareChain &&
        Array.isArray(mwChain) &&
        mwChain.length > 0 &&
        !options.frameworkEntryPointSeed.middlewareOrderUncertain) {
      const firstParam = functionNode.params?.[0]?.type === 'AssignmentPattern'
        ? functionNode.params[0].left
        : functionNode.params?.[0];
      const handlerReqName = firstParam?.type === 'Identifier' ? firstParam.name : 'req';
      let carriedReqProps = new Map();
      let carriedResLocals = new Map();
      let carriedKoaState = new Map();
      for (const mw of mwChain) {
        if (!mw?.node || globalState.budgetExhausted) break;
        const mwReg = (mw.modulePath && options.functionRegistriesByModule?.get(mw.modulePath)) || functionRegistry;
        const mwCode = mwReg?.options?.code || code;
        const mwFirstParam = mw.node.params?.[0]?.type === 'AssignmentPattern'
          ? mw.node.params[0].left
          : mw.node.params?.[0];
        const mwReqName = mwFirstParam?.type === 'Identifier' ? mwFirstParam.name : 'req';
        const mwSecondParam = mw.node.params?.[1]?.type === 'AssignmentPattern'
          ? mw.node.params[1].left
          : mw.node.params?.[1];
        const mwResName = mwSecondParam?.type === 'Identifier' ? mwSecondParam.name : 'res';
        const mwNextParam = mw.node.params?.[2]?.type === 'AssignmentPattern'
          ? mw.node.params[2].left
          : mw.node.params?.[2];
        const mwNextName = mw.frameworkName === 'Koa'
          ? (mwSecondParam?.type === 'Identifier' ? mwSecondParam.name : 'next')
          : (mwNextParam?.type === 'Identifier' ? mwNextParam.name : 'next');

        const mwSeed = {
          ...mw,
          middlewareChain: []
        };
        const mwResult = analyzeFunctionTaint(mw.node, {
          ...options,
          code: mwCode,
          filePath: mw.modulePath || relativePath,
          relativePath: mw.modulePath || relativePath,
          functionRegistry: mwReg,
          frameworkEntryPointSeed: mwSeed,
          skipMiddlewareChain: true,
          skipSinkEmission: true,
          middlewareNextName: mwNextName,
          middlewareReqName: mwReqName,
          middlewareInitialReqProps: carriedReqProps,
          middlewareInitialResLocals: carriedResLocals,
          callStack,
          callDepth: callDepth + 1,
          globalState,
          limitations
        });

        const nextScope = mwResult?.middlewareContinuationScope || mwResult?.scope;
        if (nextScope) {
          const mwName = mw.node.id?.name || `${mw.frameworkName || 'middleware'}:${mw.line || 0}`;
          const mwStepLoc = {
            line: mw.line,
            column: mw.column,
            file: mw.modulePath || relativePath,
            fromModule: mw.modulePath || relativePath,
            toModule: relativePath,
            kind: 'middleware',
            middleware: mwName,
            frameworkEntryPoint: true
          };
          const nextReqProps = new Map();
          const reqPrefix = `${mwReqName}.`;
          for (const [key, rec] of nextScope.propertyBindings.entries()) {
            if (!key.startsWith(reqPrefix)) continue;
            const subProp = key.slice(reqPrefix.length);
            if (!rec) {
              nextReqProps.set(subProp, null);
            } else {
              const stepped = rec.withStep(
                `${handlerReqName}.${subProp}`,
                mwStepLoc,
                `${mwName} passes ${mwReqName}.${subProp} -> ${handlerReqName}.${subProp}`
              );
              // Keep explicit frameworkEntryPoint step flag
              const lastStep = stepped.steps[stepped.steps.length - 1];
              if (lastStep) lastStep.frameworkEntryPoint = true;
              nextReqProps.set(subProp, stepped);
            }
          }
          carriedReqProps = nextReqProps;

          const nextResLocals = new Map();
          const resPrefix = `${mwResName}.locals.`;
          for (const [key, rec] of nextScope.propertyBindings.entries()) {
            if (!key.startsWith(resPrefix)) continue;
            const subProp = key.slice(resPrefix.length);
            nextResLocals.set(subProp, rec
              ? rec.withStep(`res.locals.${subProp}`, mwStepLoc, `${mwName} sets res.locals.${subProp}`)
              : null);
          }
          carriedResLocals = nextResLocals;
          if (mw.frameworkName === 'Koa') {
            const nextState = new Map();
            const mwStatePrefix = `${mwReqName}.state.`;
            for (const [key, rec] of nextScope.propertyBindings.entries()) {
              if (!key.startsWith(mwStatePrefix)) continue;
              const subProp = key.slice(mwStatePrefix.length);
              nextState.set(subProp, rec
                ? rec.withStep(
                    `ctx.state.${subProp}`,
                    mwStepLoc,
                    `${mwName} sets ctx.state.${subProp}`
                  )
                : null);
            }
            for (const [subProp, rec] of nextState.entries()) {
              carriedKoaState.set(subProp, rec);
            }
          }
        }
      }

      // Apply accumulated shared request state onto downstream handler rootScope
      for (const [subProp, rec] of carriedReqProps.entries()) {
        if (rec) {
          rootScope.setPropertyTainted(handlerReqName, subProp, rec);
        } else {
          rootScope.clearPropertyTaint(handlerReqName, subProp, false, { localOnly: true });
        }
      }
      const secondParam = functionNode.params?.[1]?.type === 'AssignmentPattern'
        ? functionNode.params[1].left
        : functionNode.params?.[1];
      const handlerResName = secondParam?.type === 'Identifier' ? secondParam.name : 'res';
      for (const [subProp, rec] of carriedResLocals.entries()) {
        if (rec) {
          rootScope.setPropertyTainted(`${handlerResName}.locals`, subProp, rec);
        }
      }
      if (carriedKoaState.size > 0) {
        const handlerCtxName = firstParam?.type === 'Identifier' ? firstParam.name : 'ctx';
        for (const [subProp, rec] of carriedKoaState.entries()) {
          if (rec) {
            rootScope.setPropertyTainted(`${handlerCtxName}.state`, subProp, rec);
          }
        }
      }
    }
    if (options.middlewareInitialReqProps) {
      const mwFirstParam = functionNode.params?.[0]?.type === 'AssignmentPattern'
        ? functionNode.params[0].left
        : functionNode.params?.[0];
      const curReqName = mwFirstParam?.type === 'Identifier' ? mwFirstParam.name : 'req';
      for (const [subProp, rec] of options.middlewareInitialReqProps.entries()) {
        if (rec) {
          rootScope.setPropertyTainted(curReqName, subProp, rec);
        } else {
          rootScope.clearPropertyTaint(curReqName, subProp, false, { localOnly: true });
        }
      }
    }
    if (options.middlewareInitialResLocals) {
      const mwSecondParam = functionNode.params?.[1]?.type === 'AssignmentPattern'
        ? functionNode.params[1].left
        : functionNode.params?.[1];
      const curResName = mwSecondParam?.type === 'Identifier' ? mwSecondParam.name : 'res';
      for (const [subProp, rec] of options.middlewareInitialResLocals.entries()) {
        if (rec) {
          rootScope.setPropertyTainted(`${curResName}.locals`, subProp, rec);
        }
      }
    }
  }
  if (options.instanceReceiverScope && options.instanceReceiverName) {
    const prefix = `${options.instanceReceiverName}.`;
    for (let s = options.instanceReceiverScope; s; s = s.parent) {
      for (const [key, rec] of s.propertyBindings.entries()) {
        if (!key.startsWith(prefix)) continue;
        const prop = key.slice(prefix.length);
        if (rec) {
          rootScope.setPropertyTainted('this', prop, rec, false);
        }
      }
    }
  }

  let nodeCount = 0;
  let limitsExceeded = false;
  let callSitesInFunction = 0;

  function isConditionalScope(scope) {
    let current = scope;
    while (current && current !== rootScope) {
      if (current.scopeName === 'if_consequent' || current.scopeName === 'if_alternate') {
        return true;
      }
      current = current.parent;
    }
    return false;
  }

  function clearDeclaredVariable(name, declarationScope, currentScope) {
    if (declarationScope === rootScope && isConditionalScope(currentScope)) {
      currentScope.setClean(name, { clearParentProperties: false });
      return;
    }
    declarationScope.setClean(name, { clearParentProperties: false });
  }

  function copyTrackedProperties(sourceScope, targetScope, sourceName, targetName, alias = true) {
    if (!sourceName || !targetName || sourceName === targetName) return;
    if (alias) targetScope.addAlias(sourceName, targetName);
    const prefix = `${sourceName}.`;
    let copied = 0;
    const seenProperties = new Set();
    for (let scope = sourceScope; scope && copied < TAINT_STATE_LIMITS.maxTrackedVariables; scope = scope.parent) {
      for (const [key, record] of scope.propertyBindings) {
        if (!key.startsWith(prefix)) continue;
        const propertyPath = key.slice(prefix.length);
        if (seenProperties.has(propertyPath)) continue;
        seenProperties.add(propertyPath);
        if (record) {
          targetScope.setPropertyTainted(targetName, propertyPath, record, false);
        } else {
          targetScope.clearPropertyTaint(targetName, propertyPath, false, { localOnly: true });
        }
        copied++;
        if (copied >= TAINT_STATE_LIMITS.maxTrackedVariables) break;
      }
    }
  }

  function trackObjectExpression(targetName, objectNode, destinationScope, currentScope, prefix = '') {
    let anyTainted = false;
    for (const property of objectNode.properties || []) {
      if (property.type === 'SpreadElement') {
        const sourceName = getStaticMemberExpressionPath(property.argument, currentScope);
        if (sourceName) {
          const targetObject = prefix ? `${targetName}.${prefix}` : targetName;
          copyTrackedProperties(currentScope, destinationScope, sourceName, targetObject, false);
          const sourceSegments = sourceName.split('.');
          const spreadTaint = sourceSegments.length > 1
            ? currentScope.lookup(sourceSegments[0], sourceSegments.slice(1).join('.')) ||
            currentScope.lookupAnyProperty(sourceName)
            : currentScope.lookupAnyProperty(sourceName) ||
            currentScope.lookup(sourceName);
          if (spreadTaint && !isTaintSanitized(spreadTaint, null)) {
            if (prefix) {
              destinationScope.setPropertyTainted(targetName, prefix, spreadTaint);
            } else {
              destinationScope.setTainted(targetName, spreadTaint);
            }
            anyTainted = true;
          }
        } else if (property.argument?.type === 'ObjectExpression') {
          anyTainted = trackObjectExpression(
            targetName,
            property.argument,
            destinationScope,
            currentScope,
            prefix
          ) || anyTainted;
        }
        continue;
      }
      if (property.type !== 'Property' && property.type !== 'ObjectProperty') continue;
      const key = getStaticPropertyKey(property.key, property.computed, currentScope);
      if (key === null || key === undefined) continue;
      const propertyPath = prefix ? `${prefix}.${key}` : String(key);
      destinationScope.clearPropertyTaint(targetName, propertyPath, false, { localOnly: true });
      if (property.value?.type === 'ObjectExpression') {
        const nestedTaint = trackObjectExpression(
          targetName,
          property.value,
          destinationScope,
          currentScope,
          propertyPath
        );
        const record = nestedTaint
          ? evaluateExpressionTaint(property.value, currentScope, code, null, options)
          : null;
        if (record) {
          destinationScope.setPropertyTainted(targetName, propertyPath, record);
          destinationScope.setTainted(targetName, record);
          anyTainted = true;
        }
        continue;
      }
      if (property.value?.type === 'ArrayExpression') {
        const nestedTaint = trackArrayExpression(
          targetName,
          property.value,
          destinationScope,
          currentScope,
          propertyPath
        );
        const record = nestedTaint
          ? evaluateExpressionTaint(property.value, currentScope, code, null, options)
          : null;
        if (record) {
          destinationScope.setPropertyTainted(targetName, propertyPath, record);
          destinationScope.setTainted(targetName, record);
          anyTainted = true;
        }
        continue;
      }
      const record = evaluateExpressionTaint(property.value, currentScope, code, null, options);
      if (record && !isTaintSanitized(record, null)) {
        destinationScope.setPropertyTainted(
          targetName,
          propertyPath,
          record.withStep(`${targetName}.${propertyPath}`, getNodeLocation(property), `${targetName}.${propertyPath} = ${record.currentExpr}`)
        );
        destinationScope.setTainted(targetName, record);
        anyTainted = true;
      }
    }
    return anyTainted;
  }

  function trackArrayExpression(targetName, arrayNode, destinationScope, currentScope, prefix = '') {
    let anyTainted = false;
    arrayNode.elements?.forEach((element, index) => {
      if (!element || element.type === 'SpreadElement') return;
      const propertyPath = prefix ? `${prefix}.${index}` : String(index);
      destinationScope.clearPropertyTaint(targetName, propertyPath, false, { localOnly: true });
      if (element.type === 'ObjectExpression') {
        const nestedTaint = trackObjectExpression(
          targetName,
          element,
          destinationScope,
          currentScope,
          propertyPath
        );
        const record = nestedTaint
          ? evaluateExpressionTaint(element, currentScope, code, null, options)
          : null;
        if (record) {
          destinationScope.setPropertyTainted(targetName, propertyPath, record);
          destinationScope.setTainted(targetName, record);
          anyTainted = true;
        }
        return;
      }
      if (element.type === 'ArrayExpression') {
        const nestedTaint = trackArrayExpression(targetName, element, destinationScope, currentScope, propertyPath);
        const record = nestedTaint
          ? evaluateExpressionTaint(element, currentScope, code, null, options)
          : null;
        if (record) {
          destinationScope.setPropertyTainted(targetName, propertyPath, record);
          destinationScope.setTainted(targetName, record);
          anyTainted = true;
        }
        return;
      }
      const record = evaluateExpressionTaint(element, currentScope, code, null, options);
      if (record && !isTaintSanitized(record, null)) {
        destinationScope.setPropertyTainted(
          targetName,
          propertyPath,
          record.withStep(`${targetName}[${index}]`, getNodeLocation(element), `${targetName}[${index}] = ${record.currentExpr}`)
        );
        destinationScope.setTainted(targetName, record);
        anyTainted = true;
      }
    });
    return anyTainted;
  }

  function cloneScopeSnapshot(scope) {
    const clone = new TaintScope(scope.parent, scope.scopeName);
    clone.bindings = new Map(scope.bindings);
    clone.propertyBindings = new Map(scope.propertyBindings);
    clone.optionsBindings = new Map(scope.optionsBindings);
    clone.aliasSets = scope.aliasSets.map((aliases) => new Set(aliases));
    clone.declaredBindings = new Set(scope.declaredBindings);
    clone.knownValues = new Map(scope.knownValues);
    clone.allowlists = new Map(scope.allowlists);
    clone.pathBases = new Map(scope.pathBases);
    clone.instanceClasses = new Map(scope.instanceClasses);
    return clone;
  }

  const nextContinuationScopes = [];

  function mergeScopeChanges(childScope, parentScope, mergeOptions = {}) {
    const otherScope = mergeOptions.otherScope || null;
    const conditional = Boolean(mergeOptions.conditional);
    const scopes = [
      childScope,
      ...(otherScope ? [otherScope] : []),
      ...(mergeOptions.branchScopes || [])
    ];
    const bindingNames = new Set(scopes.flatMap((scope) => [...scope.bindings.keys()]));
    for (const name of bindingNames) {
      const writes = scopes.map((scope) =>
        scope.bindings.has(name) && !scope.declaredBindings.has(name)
      );
      if (!writes.some(Boolean)) continue;
      // When merging conditional branches, evaluate effective state across ALL branches (including unmodified fallthrough)
      const effectiveRecords = conditional && scopes.length > 1
        ? scopes.map((scope) => scope.lookup(name))
        : scopes.map((scope) => scope.bindings.get(name));
      const preferred = pickPreferredTaintRecord(effectiveRecords, null);
      if (preferred) {
        parentScope.setTainted(name, preferred);
      } else if (!conditional || (scopes.length > 1 && writes.every(Boolean)) || effectiveRecords.every((r) => !r)) {
        parentScope.setClean(name, { clearParentProperties: false });
      }
    }

    const propertyKeys = new Set(scopes.flatMap((scope) => [...scope.propertyBindings.keys()]));
    for (const key of propertyKeys) {
      const splitAt = key.indexOf('.');
      if (splitAt < 1) continue;
      const objectName = key.slice(0, splitAt);
      const propertyName = key.slice(splitAt + 1);
      const writes = scopes.map((scope) =>
        scope.propertyBindings.has(key) && !scope.declaredBindings.has(objectName)
      );
      if (!writes.some(Boolean)) continue;
      const effectiveRecords = conditional && scopes.length > 1
        ? scopes.map((scope) => scope.lookup(objectName, propertyName))
        : scopes.map((scope) => scope.propertyBindings.get(key));
      const preferred = pickPreferredTaintRecord(effectiveRecords, null);
      if (preferred) {
        parentScope.setPropertyTainted(objectName, propertyName, preferred);
      } else if (!conditional || (scopes.length > 1 && writes.every(Boolean)) || effectiveRecords.every((r) => !r)) {
        parentScope.clearPropertyTaint(objectName, propertyName, false, { localOnly: true });
      }
    }
  }

  function getArrayElementRecords(arrayExpression, scope) {
    if (arrayExpression?.type === 'ArrayExpression') {
      return (arrayExpression.elements || []).map((element, index) => ({
        index,
        record: element && element.type !== 'SpreadElement'
          ? evaluateExpressionTaint(element, scope, code, null, options)
          : null
      }));
    }
    const arrayPath = getStaticMemberExpressionPath(arrayExpression, scope);
    if (!arrayPath) return [];
    const prefix = `${arrayPath}.`;
    const elements = new Map();
    for (let current = scope; current; current = current.parent) {
      for (const [key, record] of current.propertyBindings) {
        if (!record || !key.startsWith(prefix)) continue;
        const indexText = key.slice(prefix.length).split('.')[0];
        if (/^(0|[1-9]\d*)$/.test(indexText) && !elements.has(Number(indexText))) {
          elements.set(Number(indexText), record);
        }
      }
    }
    const records = [...elements.entries()]
      .sort(([left], [right]) => left - right)
      .map(([index, record]) => ({ index, record }));
    if (records.length > 0) return records;
    const containerTaint = evaluateExpressionTaint(arrayExpression, scope, code, null, options);
    return containerTaint ? [{ index: 0, record: containerTaint }] : [];
  }

  function getCallbackDescriptor(callback, callExpr) {
    if (callback?.type === 'FunctionExpression' || callback?.type === 'ArrowFunctionExpression') {
      return new FunctionDescriptor({
        id: `array_callback:${callExpr.loc?.start?.line || 1}:${callExpr.loc?.start?.column || 0}`,
        name: 'array_callback',
        file: options.filePath || 'source.js',
        node: callback,
        params: callback.params || [],
        paramNames: extractParamNames(callback.params),
        body: callback.body,
        isArrowExpression: callback.type === 'ArrowFunctionExpression' &&
          callback.body.type !== 'BlockStatement',
        returnStatements: callback.body.type === 'BlockStatement'
          ? findReturnStatements(callback.body)
          : [],
        sourceCode: code
      });
    }
    return callback?.type === 'Identifier'
      ? localFunctionDescriptors.get(callback.name) ||
      functionRegistry?.resolveCallee(callback, options) ||
      null
      : null;
  }

  function resolveDestructuringSource(init, scope) {
    if (init?.type !== 'CallExpression' || !functionRegistry) return init;
    const target = functionRegistry.resolveCallee(init.callee, options);
    const returnStatement = target?.returnStatements?.find((statement) => statement.argument);
    return returnStatement?.argument || init;
  }

  function getRestBindingRecords(init, binding, scope) {
    const sourceExpression = resolveDestructuringSource(init, scope);
    const rest = binding.rest;
    const entries = [];
    if (sourceExpression?.type === 'ArrayExpression' && rest?.kind === 'array') {
      sourceExpression.elements?.forEach((element, index) => {
        if (index < rest.startIndex || !element || element.type === 'SpreadElement') return;
        const record = evaluateExpressionTaint(element, scope, code, null, options);
        if (record) entries.push([String(index - rest.startIndex), record]);
      });
      return entries;
    }
    if (sourceExpression?.type === 'ObjectExpression' && rest?.kind === 'object') {
      for (const property of sourceExpression.properties || []) {
        if (property.type !== 'Property' && property.type !== 'ObjectProperty') continue;
        const key = getStaticPropertyKey(property.key, property.computed, scope);
        if (key === null || rest.excludedKeys.includes(String(key))) continue;
        const record = evaluateExpressionTaint(property.value, scope, code, null, options);
        if (record) entries.push([String(key), record]);
      }
      return entries;
    }

    const basePath = getStaticMemberExpressionPath(init, scope);
    if (!basePath) return entries;
    const fullBasePath = [...basePath.split('.'), ...binding.path].join('.');
    const prefix = `${fullBasePath}.`;
    const found = new Map();
    for (let current = scope; current; current = current.parent) {
      for (const [key, record] of current.propertyBindings) {
        if (!key.startsWith(prefix)) continue;
        const relative = key.slice(prefix.length);
        if (rest?.kind === 'array') {
          const indexText = relative.split('.')[0];
          if (!/^(0|[1-9]\d*)$/.test(indexText) ||
            Number(indexText) < rest.startIndex) continue;
          const mapped = `${Number(indexText) - rest.startIndex}${relative.slice(indexText.length)}`;
          if (!found.has(mapped)) found.set(mapped, record);
        } else if (rest?.kind === 'object' &&
          !rest.excludedKeys.includes(relative.split('.')[0]) &&
          !found.has(relative)) {
          found.set(relative, record);
        }
      }
    }
    return [...found.entries()].filter(([, record]) => record);
  }

  function analyzeArrayCallbacks(callExpr, scope) {
    if (callExpr?.type !== 'CallExpression' ||
      callExpr.callee?.type !== 'MemberExpression') return;
    const methodName = getStaticPropertyKey(
      callExpr.callee.property,
      callExpr.callee.computed,
      scope
    );
    if (!['forEach', 'map', 'filter', 'find', 'some', 'every'].includes(methodName)) return;
    const callback = callExpr.arguments?.[0];
    const descriptor = getCallbackDescriptor(callback, callExpr);
    const callbackNode = descriptor?.node || callback;
    if (!callbackNode ||
      (callbackNode.type !== 'FunctionExpression' &&
        callbackNode.type !== 'ArrowFunctionExpression' &&
        callbackNode.type !== 'FunctionDeclaration')) return;
    const paramNames = extractParamNames(callbackNode.params);
    if (typeof paramNames[0] !== 'string') return;
    for (const { record } of getArrayElementRecords(callExpr.callee.object, scope)) {
      if (!record) continue;
      const callbackResult = analyzeFunctionTaint(callbackNode, {
        ...options,
        code,
        filePath: options.filePath || relativePath,
        relativePath,
        functionRegistry,
        initialParamTaint: new Map([[paramNames[0], record], [0, record]]),
        frameworkEntryPointSeed: null,
        callStack,
        callDepth: callDepth + 1,
        globalState,
        limitations
      });
      for (const finding of callbackResult?.findings || []) {
        if (!findings.some((existing) => hasSameFindingIdentity(existing, finding))) {
          findings.push(finding);
        }
      }
    }
  }

  function traverseStatements(bodyNode, currentScope, exceptionContext = null) {
    if (!bodyNode || limitsExceeded || globalState.budgetExhausted) return { terminated: false };

    const statements = Array.isArray(bodyNode)
      ? bodyNode
      : (bodyNode.body && Array.isArray(bodyNode.body))
        ? bodyNode.body
        : [bodyNode];

    for (const stmt of statements) {
      if (!stmt || limitsExceeded || globalState.budgetExhausted) continue;
      nodeCount++;
      if (nodeCount > TAINT_ANALYZER_LIMITS.maxNodesPerFunction) {
        limitsExceeded = true;
        break;
      }

      // Check inner function declarations - do not descend into them as part of this function!
      // They are analyzed as independent function scopes.
      if (stmt.type === 'FunctionDeclaration') {
        continue;
      }

      if (stmt.type === 'ThrowStatement') {
        const thrownRecord = evaluateExpressionTaint(stmt.argument, currentScope, code, null, options);
        if (thrownRecord && exceptionContext?.thrownRecords) {
          exceptionContext.thrownRecords.push(thrownRecord);
        }
        inspectStatementExpression(stmt.argument, currentScope);
        return { terminated: true };
      }

      if (stmt.type === 'BreakStatement') {
        return { terminated: false, broke: true };
      }

      // Track ES module import aliases for child_process
      if (stmt.type === 'ImportDeclaration' && stmt.source && (stmt.source.value === 'child_process' || stmt.source.value === 'node:child_process')) {
        for (const spec of stmt.specifiers || []) {
          if (spec.type === 'ImportSpecifier' && spec.imported && spec.local) {
            const importedName = spec.imported.name || spec.imported.value;
            if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(importedName)) {
              childProcessAliases.set(spec.local.name, importedName);
            }
          }
        }
        continue;
      }

      // 1. Variable Declarations
      if (stmt.type === 'VariableDeclaration') {
        const declarationScope = stmt.kind === 'var' ? rootScope : currentScope;
        const valueScope = stmt.kind === 'var' && isConditionalScope(currentScope)
          ? currentScope
          : declarationScope;
        for (const decl of stmt.declarations || []) {
          if (!decl) continue;
          const loc = getNodeLocation(decl);
          const declaredNames = collectDestructuredBindings(decl.id, [], [], {}, currentScope);
          for (const binding of declaredNames) {
            declarationScope.markDeclared(binding.name);
          }

          // Track require destructuring aliases for child_process: const { spawn: mySpawn } = require('child_process');
          if (decl.init && decl.init.type === 'CallExpression' && decl.init.callee?.name === 'require') {
            const firstArg = decl.init.arguments?.[0];
            if (firstArg && (firstArg.value === 'child_process' || firstArg.value === 'node:child_process')) {
              if (decl.id.type === 'ObjectPattern') {
                for (const prop of decl.id.properties || []) {
                  if (prop.type === 'Property' || prop.type === 'ObjectProperty') {
                    const importedName = prop.key?.name || prop.key?.value;
                    const localName = prop.value?.name || importedName;
                    if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(importedName)) {
                      childProcessAliases.set(localName, importedName);
                    }
                  }
                }
              }
            }
          }

          // Track direct property assignment alias: const myExec = child_process.exec;
          if (decl.id.type === 'Identifier' && decl.init && decl.init.type === 'MemberExpression') {
            const propName = decl.init.property?.name;
            const objName = decl.init.object?.name;
            if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(propName || '')) {
              if (objName === 'child_process' || objName === 'childProcess' || objName === 'cp') {
                childProcessAliases.set(decl.id.name, propName);
              }
            }
          }

          // Destructuring source check: const { id } = req.query;
          if (decl.init && (decl.id.type === 'ObjectPattern' || decl.id.type === 'ArrayPattern')) {
            const directSources = inspectDestructuredSources(decl.id, decl.init, code);
            const needsInheritedSource = options.requireVerifiedFrameworkRequestSources ||
              (directSources.length === 0 &&
                decl.init.type !== 'ObjectExpression' &&
                decl.init.type !== 'ArrayExpression');
            const inheritedSource = needsInheritedSource
              ? evaluateExpressionTaint(decl.init, currentScope, code, null, options)
              : null;
            const destructured = options.requireVerifiedFrameworkRequestSources
              ? inheritedSource
                ? directSources
                : []
              : directSources;
            const directNames = new Set(destructured.map((item) => item.variableName));
            for (const item of destructured) {
              if (!item.source.file && relativePath) {
                item.source.file = relativePath;
              }
              const record = inheritedSource
                ? inheritedSource.withStep(
                  item.variableName,
                  getNodeLocation(decl.id),
                  `${item.variableName} = ${item.source.expression}`
                )
                : new TaintRecord(item.source, item.variableName);
              valueScope.setTainted(item.variableName, record);
            }
            for (const binding of collectDestructuredBindings(decl.id, [], [], {}, currentScope)) {
              if (directNames.has(binding.name)) continue;
              const resolvedSource = resolveDestructuringSource(decl.init, currentScope);
              if (binding.rest) {
                for (const [property, record] of getRestBindingRecords(decl.init, binding, currentScope)) {
                  valueScope.setPropertyTainted(binding.name, property, record);
                }
                continue;
              }
              const propertyExpression = resolveObjectPropertyExpression(resolvedSource, binding.path);
              let record = propertyExpression
                ? evaluateExpressionTaint(propertyExpression, currentScope, code, null, options)
                : null;
              if (!record) {
                const initPath = getStaticMemberExpressionPath(decl.init, currentScope);
                const pathSegments = initPath?.split('.') || [];
                if (pathSegments.length > 0) {
                  record = currentScope.lookup(
                    pathSegments[0],
                    [...pathSegments.slice(1), ...binding.path].join('.')
                  );
                }
              }
              if (!record && !propertyExpression && binding.defaultValue) {
                record = evaluateExpressionTaint(binding.defaultValue, currentScope, code, null, options);
              }
              if (!record && inheritedSource && isRequestRootSourcePath(inheritedSource.source?.path)) {
                record = inheritedSource;
              }
              if (record && !isTaintSanitized(record, null)) {
                const bindingLoc = getNodeLocation(binding.node);
                valueScope.setTainted(
                  binding.name,
                  record.withStep(
                    binding.name,
                    bindingLoc,
                    `${binding.name} = ${record.currentExpr}`
                  )
                );
              }
            }
            continue;
          }

          if (decl.id.type === 'Identifier') {
            const varName = decl.id.name;
            if (decl.init) {
              // Check object literal container: const data = { name: req.query.name };
              if (decl.init.type === 'ObjectExpression') {
                const opts = extractOptionsFromObjectNode(decl.init);
                if (opts) {
                  valueScope.setOption(varName, opts);
                }

                clearDeclaredVariable(varName, valueScope, currentScope);
                trackObjectExpression(
                  varName,
                  decl.init,
                  valueScope,
                  currentScope
                );
                continue;
              }

              // Propagate options variable copy: const optsCopy = options;
              if (decl.init.type === 'Identifier') {
                const existingOpts = currentScope.getOption(decl.init.name);
                if (existingOpts) {
                  valueScope.setOption(varName, existingOpts);
                }
              }

              // Check array literal container: const values = [req.query.id];
              if (decl.init.type === 'ArrayExpression') {
                clearDeclaredVariable(varName, valueScope, currentScope);
                trackArrayExpression(
                  varName,
                  decl.init,
                  valueScope,
                  currentScope
                );
                continue;
              }

              if (decl.init.type === 'CallExpression') {
                analyzeArrayCallbacks(decl.init, currentScope);
              }

              if (decl.init.type === 'CallExpression' &&
                decl.init.callee?.type === 'MemberExpression' &&
                ['map', 'filter', 'find'].includes(
                  getStaticPropertyKey(
                    decl.init.callee.property,
                    decl.init.callee.computed,
                    currentScope
                  )
                )) {
                const methodName = getStaticPropertyKey(
                  decl.init.callee.property,
                  decl.init.callee.computed,
                  currentScope
                );
                const elements = getArrayElementRecords(decl.init.callee.object, currentScope);
                const callback = getCallbackDescriptor(decl.init.arguments?.[0], decl.init);
                let anyTainted = false;
                if (methodName === 'map' && callback) {
                  for (const element of elements) {
                    if (!element.record) continue;
                    const mapped = evaluateFunctionReturnTaint(
                      callback,
                      [element.record],
                      code,
                      null,
                      { ...options, callerScope: currentScope }
                    );
                    if (mapped && !isTaintSanitized(mapped, null)) {
                      valueScope.setPropertyTainted(varName, String(element.index), mapped);
                      anyTainted = true;
                    }
                  }
                } else if (methodName === 'filter') {
                  for (const element of elements) {
                    if (element.record) {
                      valueScope.setPropertyTainted(varName, String(element.index), element.record);
                      anyTainted = true;
                    }
                  }
                } else if (methodName === 'find') {
                  const record = elements.find((element) => element.record)?.record;
                  if (record) {
                    valueScope.setTainted(varName, record);
                    anyTainted = true;
                  }
                }
                if (!anyTainted) clearDeclaredVariable(varName, valueScope, currentScope);
                continue;
              }

              // Scalar & metadata tracking (allowlists, regexes, paths, URLs, class instances)
              const allowlist = extractStaticAllowlistValues(decl.init);
              if (allowlist) {
                valueScope.setAllowlist(varName, allowlist);
              }
              if (decl.init.type === 'RegExpLiteral') {
                valueScope.setKnownValue(varName, { _regexPattern: decl.init.pattern });
              }
              if (decl.init.type === 'CallExpression') {
                const initCallPath = getMemberExpressionPath(decl.init.callee);
                if (initCallPath === 'path.resolve' || initCallPath === 'path.join') {
                  valueScope.setPathBase(varName, { baseName: initCallPath });
                } else if (initCallPath === 'path.relative' && decl.init.arguments?.[1]?.type === 'Identifier') {
                  valueScope.setPathBase(varName, { relativeOf: decl.init.arguments[1].name });
                }
              }
              if (decl.init.type === 'NewExpression' && decl.init.callee) {
                if (decl.init.callee.type === 'Identifier' && decl.init.callee.name === 'URL' &&
                    decl.init.arguments?.[0]?.type === 'Identifier') {
                  valueScope.setPathBase(varName, { urlSourceVar: decl.init.arguments[0].name });
                }
                const classInfo = functionRegistry?.resolveClass?.(decl.init.callee, options);
                if (classInfo) {
                  valueScope.setInstanceClass(varName, classInfo);
                  if (classInfo.constructor) {
                    const argTaints = (decl.init.arguments || []).map((a) =>
                      evaluateExpressionTaint(a, currentScope, code, null, options)
                    );
                    const ctorParamTaints = new Map();
                    const ctorLoc = getNodeLocation(decl.init);
                    classInfo.constructor.paramNames.forEach((pName, idx) => {
                      if (typeof pName === 'string' && argTaints[idx]) {
                        ctorParamTaints.set(pName, argTaints[idx]);
                        ctorParamTaints.set(idx, argTaints[idx]);
                      }
                    });
                    const ctorResult = analyzeFunctionTaint(classInfo.constructor.node, {
                      ...options,
                      code: classInfo.constructor.sourceCode || code,
                      filePath: classInfo.constructor.filePath || options.filePath,
                      relativePath: classInfo.constructor.relativePath || relativePath,
                      functionRegistry: classInfo.constructor.moduleRegistry || functionRegistry,
                      initialParamTaint: ctorParamTaints,
                      frameworkEntryPointSeed: null,
                      callStack: new Set([...callStack, classInfo.constructor.id]),
                      callDepth: callDepth + 1,
                      globalState,
                      limitations
                    });
                    if (ctorResult?.findings && !options.skipSinkEmission) {
                      for (const f of ctorResult.findings) {
                        if (!findings.some((existing) => hasSameFindingIdentity(existing, f))) {
                          findings.push(f);
                        }
                      }
                    }
                    if (ctorResult?.scope) {
                      for (const [k, rec] of ctorResult.scope.propertyBindings.entries()) {
                        if (k.startsWith('this.') && rec) {
                          const prop = k.slice('this.'.length);
                          valueScope.setPropertyTainted(
                            varName,
                            prop,
                            rec.withStep(`${varName}.${prop}`, ctorLoc, `new ${classInfo.className}() sets this.${prop}`),
                            false
                          );
                        }
                      }
                    }
                  }
                }
              }

              const taintRecord = evaluateExpressionTaint(decl.init, currentScope, code, null, options);
              if (taintRecord && !isTaintSanitized(taintRecord, null)) {
                const exprSnippet = code && decl.init.start !== undefined && decl.init.end !== undefined
                  ? `${varName} = ${code.slice(decl.init.start, decl.init.end).trim()}`
                  : `${varName} = ${taintRecord.currentExpr}`;
                const stepped = taintRecord.withStep(varName, loc, exprSnippet);
                valueScope.setTainted(varName, stepped);
              } else {
                clearDeclaredVariable(varName, valueScope, currentScope);
              }

              if (decl.init.type === 'Identifier') {
                currentScope.copyProperties(decl.init.name, varName);
              } else if (decl.init.type === 'MemberExpression') {
                copyTrackedProperties(
                  currentScope,
                  valueScope,
                  getStaticMemberExpressionPath(decl.init, currentScope),
                  varName,
                  true
                );
              }

              if (isStaticValueNode(decl.init)) {
                valueScope.setKnownValue(varName, getStaticValue(decl.init));
              }
            }
          }
        }
        continue;
      }

      // 2. Expression Statement / Assignments / Sinks / Concise arrow body
      if (stmt.type === 'ExpressionStatement' && stmt.expression) {
        inspectStatementExpression(stmt.expression, currentScope);
        continue;
      }
      if (stmt.type === 'CallExpression' || stmt.type === 'AssignmentExpression' ||
        stmt.type === 'AwaitExpression' || stmt.type === 'JSXElement' ||
        stmt.type === 'JSXFragment') {
        inspectStatementExpression(stmt, currentScope);
        continue;
      }

      // 3. Block Statement (e.g. if blocks, loops)
      if (stmt.type === 'BlockStatement') {
        const childScope = currentScope.createChildScope('block');
        const blockRes = traverseStatements(stmt.body, childScope, exceptionContext);
        mergeScopeChanges(childScope, currentScope);
        if (blockRes.terminated) return { terminated: true };
        if (blockRes.broke) return { terminated: false, broke: true };
        continue;
      }

      // 4. IfStatement with static pruning, early-return/throw termination, and validation guard refinement
      if (stmt.type === 'IfStatement') {
        inspectStatementExpression(stmt.test, currentScope);
        const testTrue = isStaticallyTruthyWithScope(stmt.test, currentScope);
        const testFalse = isStaticallyFalsyWithScope(stmt.test, currentScope);

        if (testTrue) {
          if (stmt.consequent) {
            const childScope = currentScope.createChildScope('if_consequent');
            const ifRes = traverseStatements(stmt.consequent, childScope, exceptionContext);
            mergeScopeChanges(childScope, currentScope);
            if (ifRes.terminated) return { terminated: true };
            if (ifRes.broke) return { terminated: false, broke: true };
          }
          continue;
        }
        if (testFalse) {
          if (stmt.alternate) {
            const childScope = currentScope.createChildScope('if_alternate');
            const elseRes = traverseStatements(stmt.alternate, childScope, exceptionContext);
            mergeScopeChanges(childScope, currentScope);
            if (elseRes.terminated) return { terminated: true };
            if (elseRes.broke) return { terminated: false, broke: true };
          }
          continue;
        }

        const guards = analyzeGuardCondition(stmt.test, currentScope);
        const testLoc = getNodeLocation(stmt.test);

        const ifScope = currentScope.createChildScope('if_consequent');
        applyGuardFacts(ifScope, guards.onTrue, testLoc);
        const ifRes = stmt.consequent
          ? traverseStatements(stmt.consequent, ifScope, exceptionContext)
          : { terminated: false };

        const elseScope = currentScope.createChildScope('if_alternate');
        applyGuardFacts(elseScope, guards.onFalse, testLoc);
        if (stmt.test?.type === 'UnaryExpression' &&
            stmt.test.operator === '!' &&
            stmt.test.argument?.type === 'CallExpression') {
          const call = stmt.test.argument;
          const method = call.callee?.type === 'MemberExpression'
            ? getStaticPropertyKey(call.callee.property, call.callee.computed, currentScope)
            : null;
          if (method === 'startsWith') {
            const recvPath = getStaticMemberExpressionPath(call.callee.object, currentScope);
            if (recvPath && isSeparatorGuardedBaseArg(call.arguments?.[0], currentScope)) {
              applyGuardFacts(elseScope, [{
                targetPath: recvPath,
                sanitization: {
                  sanitizerName: `${recvPath}.startsWith(base + sep)`,
                  context: 'file_path_contained',
                  kind: 'path_containment'
                }
              }], testLoc);
            }
          }
        }
        if (stmt.test?.type === 'LogicalExpression' &&
            stmt.test.operator === '||') {
          const leftCall = stmt.test.left?.type === 'UnaryExpression'
            ? stmt.test.left.argument
            : null;
          const rightCall = stmt.test.right?.type === 'CallExpression'
            ? stmt.test.right
            : null;
          const leftMethod = leftCall?.callee?.type === 'MemberExpression'
            ? getStaticPropertyKey(leftCall.callee.property, leftCall.callee.computed, currentScope)
            : null;
          const rightMethod = rightCall?.callee?.type === 'MemberExpression'
            ? getStaticPropertyKey(rightCall.callee.property, rightCall.callee.computed, currentScope)
            : null;
          if (leftMethod === 'startsWith' && rightMethod === 'startsWith' &&
              getStringValue(leftCall.arguments?.[0]) === '/' &&
              getStringValue(rightCall.arguments?.[0]) === '//') {
            const recvPath = getStaticMemberExpressionPath(leftCall.callee.object, currentScope);
            if (recvPath) {
              applyGuardFacts(elseScope, [{
                targetPath: recvPath,
                sanitization: {
                  sanitizerName: "startsWith('/') && !startsWith('//')",
                  context: 'redirect_contained',
                  kind: 'redirect_containment'
                }
              }], testLoc);
            }
          }
        }
        const elseRes = stmt.alternate
          ? traverseStatements(stmt.alternate, elseScope, exceptionContext)
          : { terminated: false };

        if (ifRes.terminated && elseRes.terminated) {
          return { terminated: true };
        }
        if (ifRes.terminated && !elseRes.terminated) {
          mergeScopeChanges(elseScope, currentScope, { conditional: false });
        } else if (!ifRes.terminated && elseRes.terminated) {
          mergeScopeChanges(ifScope, currentScope, { conditional: false });
        } else {
          mergeScopeChanges(ifScope, currentScope, {
            conditional: true,
            otherScope: elseScope
          });
        }
        continue;
      }

      if (stmt.type === 'SwitchStatement') {
        inspectStatementExpression(stmt.discriminant, currentScope);
        const discTarget = getStaticMemberExpressionPath(stmt.discriminant, currentScope);
        const branches = [];
        let hasDefault = false;
        let hasFallthroughWithoutBreak = false;
        let defaultTerminates = false;
        let caseValuesAllowlist = true;
        const cases = stmt.cases || [];
        for (let idx = 0; idx < cases.length; idx++) {
          const switchCase = cases[idx];
          if (switchCase.test) {
            inspectStatementExpression(switchCase.test, currentScope);
            if (!isStaticValueNode(switchCase.test)) caseValuesAllowlist = false;
          } else {
            hasDefault = true;
          }
          const branchScope = currentScope.createChildScope('switch_case');
          const caseRes = traverseStatements(switchCase.consequent, branchScope, exceptionContext);
          const caseEmpty = (switchCase.consequent || []).length === 0;
          if (!switchCase.test && caseRes.terminated) {
            defaultTerminates = true;
          }
          if (!caseEmpty && !caseRes.terminated && !caseRes.broke && idx < cases.length - 1) {
            hasFallthroughWithoutBreak = true;
          }
          if (!caseRes.terminated) {
            branches.push(branchScope);
          }
        }
        if (!hasDefault) branches.push(currentScope.createChildScope('switch_no_match'));
        const isAllowlistGuardSwitch =
          !hasFallthroughWithoutBreak && hasDefault && defaultTerminates && caseValuesAllowlist && Boolean(discTarget);
        if (!isAllowlistGuardSwitch && !limitations.includes('switch_branch_fallthrough_not_modeled')) {
          limitations.push('switch_branch_fallthrough_not_modeled');
        }
        if (isAllowlistGuardSwitch) {
          applyGuardFacts(currentScope, [{
            targetPath: discTarget,
            sanitization: {
              sanitizerName: 'switch literal allowlist',
              context: 'allowlist_literal',
              kind: 'allowlist'
            }
          }], getNodeLocation(stmt));
        } else if (branches.length > 0) {
          const [firstBranch, ...otherBranches] = branches;
          mergeScopeChanges(firstBranch, currentScope, {
            conditional: branches.length > 1,
            branchScopes: otherBranches
          });
        } else if (hasDefault && defaultTerminates) {
          return { terminated: true };
        }
        continue;
      }

      if (['ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement']
        .includes(stmt.type)) {
        if (!limitations.includes('loop_analysis_single_iteration')) {
          limitations.push('loop_analysis_single_iteration');
        }

        const loopScope = currentScope.createChildScope('loop');
        if (stmt.type === 'ForStatement' && stmt.init) {
          if (stmt.init.type === 'VariableDeclaration') {
            traverseStatements(stmt.init, loopScope, exceptionContext);
          } else {
            inspectStatementExpression(stmt.init, loopScope);
          }
        }
        if (stmt.test) inspectStatementExpression(stmt.test, loopScope);

        if (stmt.type === 'ForInStatement' || stmt.type === 'ForOfStatement') {
          const rightRecord = evaluateExpressionTaint(stmt.right, loopScope, code, null, options);
          const elementRecord = stmt.type === 'ForOfStatement'
            ? getArrayElementRecords(stmt.right, loopScope).find((element) => element.record)?.record
            : null;
          const iterationRecord = elementRecord || rightRecord;
          const leftDeclaration = stmt.left?.type === 'VariableDeclaration'
            ? stmt.left
            : null;
          const left = leftDeclaration?.declarations?.[0]?.id || stmt.left;
          if (left?.type === 'Identifier') {
            const iterationScope = leftDeclaration?.kind === 'var' ? rootScope : loopScope;
            if (iterationRecord) {
              iterationScope.setTainted(
                left.name,
                iterationRecord.withStep(
                  left.name,
                  getNodeLocation(left),
                  `${left.name} = ${iterationRecord.currentExpr}`
                )
              );
            } else {
              iterationScope.setClean(left.name, { clearParentProperties: false });
            }
            if (leftDeclaration && leftDeclaration.kind !== 'var') {
              loopScope.markDeclared(left.name);
            }
          }
        }

        if (stmt.body) traverseStatements(stmt.body, loopScope, exceptionContext);
        if (stmt.type === 'ForStatement' && stmt.update) {
          inspectStatementExpression(stmt.update, loopScope);
        }
        if (stmt.type === 'DoWhileStatement' && stmt.test) {
          inspectStatementExpression(stmt.test, loopScope);
        }
        mergeScopeChanges(loopScope, currentScope, { conditional: true });
        continue;
      }

      if (stmt.type === 'TryStatement') {
        if (!limitations.includes('exception_flow_approximate')) {
          limitations.push('exception_flow_approximate');
        }
        const tryContext = { thrownRecords: [] };
        const tryScope = currentScope.createChildScope('try_block');
        traverseStatements(stmt.block, tryScope, tryContext);
        const branches = [tryScope];
        const handlers = stmt.handlers?.length
          ? stmt.handlers
          : stmt.handler
            ? [stmt.handler]
            : [];
        for (const handler of handlers) {
          const catchScope = currentScope.createChildScope('catch_block');
          const parameter = handler.param?.type === 'Identifier' ? handler.param : null;
          const thrownRecord = tryContext.thrownRecords.find(Boolean);
          if (parameter && thrownRecord) {
            catchScope.setTainted(
              parameter.name,
              thrownRecord.withStep(
                parameter.name,
                getNodeLocation(parameter),
                `${parameter.name} = ${thrownRecord.currentExpr}`
              )
            );
          } else if (parameter) {
            catchScope.setClean(parameter.name, { clearParentProperties: false });
          }
          traverseStatements(handler.body, catchScope, exceptionContext);
          branches.push(catchScope);
        }
        if (branches.length === 1) {
          branches.push(currentScope.createChildScope('try_exception_path'));
        }
        const [firstBranch, ...otherBranches] = branches;
        mergeScopeChanges(firstBranch, currentScope, {
          conditional: true,
          branchScopes: otherBranches
        });
        if (stmt.finalizer) {
          const finallyScope = currentScope.createChildScope('finally_block');
          traverseStatements(stmt.finalizer, finallyScope, exceptionContext);
          mergeScopeChanges(finallyScope, currentScope);
        }
        continue;
      }

      // 5. ReturnStatement
      if (stmt.type === 'ReturnStatement') {
        if (stmt.argument) inspectStatementExpression(stmt.argument, currentScope);
        return { terminated: true };
      }
    }
    return { terminated: false };
  }

  function inspectStatementExpression(expr, currentScope) {
    if (!expr || limitsExceeded) return;

    // Unwrap AwaitExpression, e.g. await pool.query(query)
    if (expr.type === 'AwaitExpression') {
      inspectStatementExpression(expr.argument, currentScope);
      return;
    }

    if (expr.type === 'JSXExpressionContainer') {
      inspectStatementExpression(expr.expression, currentScope);
      return;
    }

    if (expr.type === 'JSXElement' || expr.type === 'JSXFragment') {
      if (expr.type === 'JSXElement') {
        for (const attribute of expr.openingElement?.attributes || []) {
          if (attribute.type === 'JSXAttribute') {
            const sink = inspectSecuritySink(
              attribute,
              code,
              childProcessAliases,
              currentScope,
              options.sinkProvenanceResolver
            );
            if (sink?.isSink) {
              checkSinkArgument(sink.targetExpression, sink, currentScope);
            } else if (attribute.value?.type === 'JSXExpressionContainer') {
              inspectStatementExpression(attribute.value.expression, currentScope);
            }
          } else if (attribute.type === 'JSXSpreadAttribute') {
            inspectStatementExpression(attribute.argument, currentScope);
          }
        }
      }
      for (const child of expr.children || []) {
        if (child.type === 'JSXElement' || child.type === 'JSXFragment' ||
          child.type === 'JSXExpressionContainer') {
          inspectStatementExpression(child, currentScope);
        }
      }
      return;
    }

    // AssignmentExpression: x = req.query.name or data.name = req.query.name
    if (expr.type === 'AssignmentExpression') {
      const loc = getNodeLocation(expr);
      const isCompound = expr.operator !== '=';

      // Member assignment: data.name = ... or values[0] = ... or options.shell = true or data.nested.prop = ...
      if (expr.left.type === 'MemberExpression') {
        const assignmentSink = inspectSecuritySink(
          expr,
          code,
          childProcessAliases,
          currentScope,
          options.sinkProvenanceResolver
        );
        if (assignmentSink) {
          checkSinkArgument(expr.right, assignmentSink, currentScope);
        }

        let objName = null;
        let propName = null;
        const fullPath = getStaticMemberExpressionPath(expr.left, currentScope);
        if (fullPath) {
          const parts = fullPath.split('.');
          objName = parts[0];
          propName = parts.slice(1).join('.');
        }

        if (objName) {
          // Track options object property mutations: options.shell = true/false/dynamic
          if (propName === 'shell') {
            let shellVal = 'ambiguous';
            if (expr.right.type === 'BooleanLiteral') {
              shellVal = expr.right.value;
            } else if (expr.right.type === 'StringLiteral') {
              shellVal = expr.right.value.length > 0;
            } else if (expr.right.type === 'Literal') {
              shellVal = Boolean(expr.right.value);
            } else if (expr.right.type === 'Identifier') {
              if (expr.right.name === 'true') shellVal = true;
              else if (expr.right.name === 'false') shellVal = false;
              else shellVal = 'ambiguous';
            } else {
              shellVal = 'ambiguous';
            }
            currentScope.setOptionProperty(objName, 'shell', shellVal);
          } else if (propName && currentScope.getOption(objName)) {
            currentScope.setOptionProperty(objName, propName, true);
          }

          const rightTaint = evaluateExpressionTaint(expr.right, currentScope, code, null, options);
          if (propName) {
            const pathSegments = propName.split('.');
            const propertyObject = pathSegments.length > 1
              ? `${objName}.${pathSegments.slice(0, -1).join('.')}`
              : objName;
            const propertyName = pathSegments[pathSegments.length - 1];
            if (rightTaint && !isTaintSanitized(rightTaint, null)) {
              const stepped = rightTaint.withStep(`${objName}.${propName}`, loc, `${objName}.${propName} = ${rightTaint.currentExpr}`);
              currentScope.setPropertyTainted(propertyObject, propertyName, stepped);
            } else if (expr.operator === '=') {
              currentScope.clearPropertyTaint(propertyObject, propertyName);
            }
          }
        }
        return;
      }

      if (expr.left.type === 'Identifier') {
        const varName = expr.left.name;
        const rightTaint = evaluateExpressionTaint(expr.right, currentScope, code, null, options);
        if (expr.operator !== '=') currentScope.knownValues.delete(varName);

        // Track options reassignment: options = { shell: true };
        if (expr.right && expr.right.type === 'ObjectExpression') {
          const opts = extractOptionsFromObjectNode(expr.right);
          if (opts) {
            currentScope.setOption(varName, opts);
          }
        } else if (expr.right && expr.right.type === 'Identifier') {
          const existingOpts = currentScope.getOption(expr.right.name);
          if (existingOpts) {
            currentScope.setOption(varName, existingOpts);
          } else {
            currentScope.setOption(varName, { shell: 'ambiguous' });
          }
        } else if (expr.right) {
          // Dynamic reassignment breaks previous options or makes it ambiguous
          currentScope.setOption(varName, { shell: 'ambiguous' });
        }

        if (expr.operator === '=' && expr.right?.type === 'ObjectExpression') {
          currentScope.setClean(varName, { clearParentProperties: false });
          trackObjectExpression(varName, expr.right, currentScope, currentScope);
          return;
        }
        if (expr.operator === '=' && expr.right?.type === 'ArrayExpression') {
          currentScope.setClean(varName, { clearParentProperties: false });
          trackArrayExpression(varName, expr.right, currentScope, currentScope);
          return;
        }

        if (rightTaint && !isTaintSanitized(rightTaint, null)) {
          const exprSnippet = code && expr.right.start !== undefined && expr.right.end !== undefined
            ? `${varName} ${expr.operator} ${code.slice(expr.right.start, expr.right.end).trim()}`
            : `${varName} = ${rightTaint.currentExpr}`;
          const stepped = rightTaint.withStep(varName, loc, exprSnippet);
          currentScope.setTainted(varName, stepped);
        } else if (!isCompound) {
          // Plain reassignment to safe value clears previous taint
          currentScope.setClean(varName, { clearParentProperties: false });
        }

        if (expr.right?.type === 'Identifier') {
          if (expr.operator === '=') {
            currentScope.setClean(varName, { clearParentProperties: false });
            if (rightTaint) currentScope.setTainted(varName, rightTaint);
          }
          currentScope.copyProperties(expr.right.name, varName);
        }
        if (expr.operator === '=' && isStaticValueNode(expr.right)) {
          currentScope.setKnownValue(varName, getStaticValue(expr.right));
        } else if (expr.operator === '=') {
          currentScope.knownValues.delete(varName);
        }
        if (expr.operator === '=') {
          const allowlist = extractStaticAllowlistValues(expr.right);
          if (allowlist) {
            currentScope.setAllowlist(varName, allowlist);
          } else {
            currentScope.allowlists.delete(varName);
          }
          if (expr.right?.type === 'RegExpLiteral') {
            currentScope.setKnownValue(varName, { _regexPattern: expr.right.pattern });
          }
          if (expr.right?.type === 'CallExpression') {
            const initCallPath = getMemberExpressionPath(expr.right.callee);
            if (initCallPath === 'path.resolve' || initCallPath === 'path.join') {
              currentScope.setPathBase(varName, { baseName: initCallPath });
            } else if (initCallPath === 'path.relative' && expr.right.arguments?.[1]?.type === 'Identifier') {
              currentScope.setPathBase(varName, { relativeOf: expr.right.arguments[1].name });
            } else {
              currentScope.pathBases.delete(varName);
            }
          } else if (expr.right?.type === 'NewExpression' && expr.right.callee) {
            if (expr.right.callee.type === 'Identifier' && expr.right.callee.name === 'URL' &&
                expr.right.arguments?.[0]?.type === 'Identifier') {
              currentScope.setPathBase(varName, { urlSourceVar: expr.right.arguments[0].name });
            } else {
              currentScope.pathBases.delete(varName);
            }
            const classInfo = functionRegistry?.resolveClass?.(expr.right.callee, options);
            if (classInfo) {
              currentScope.setInstanceClass(varName, classInfo);
            }
          } else {
            currentScope.pathBases.delete(varName);
          }
        }
        return;
      }
    }

    // Check CallExpression or NewExpression for Security Sinks
    if (expr.type === 'CallExpression' || expr.type === 'NewExpression') {
      if (expr.type === 'CallExpression') {
        analyzeArrayCallbacks(expr, currentScope);
        if (options.middlewareNextName &&
            expr.callee?.type === 'Identifier' &&
            expr.callee.name === options.middlewareNextName) {
          nextContinuationScopes.push(cloneScopeSnapshot(currentScope));
        }
      }
      const sink = inspectSecuritySink(
        expr,
        code,
        childProcessAliases,
        currentScope,
        options.sinkProvenanceResolver
      );
      if (sink && sink.isSink) {
        const args = expr.arguments || [];

        // Inspect only target arguments designated by the sink
        for (const argIndex of sink.targetArgIndices) {
          if (argIndex < args.length) {
            const targetArg = args[argIndex];

            // In command execution with argument array, inspect elements if targetArg is ArrayExpression
            if (sink.sinkType === 'command' && targetArg.type === 'ArrayExpression') {
              const argRole = sink.hasShell ? 'shell_argument' : 'command_argument';
              targetArg.elements?.forEach((el) => {
                if (!el) return;
                checkSinkArgument(el, sink, currentScope, argRole);
              });
            } else {
              const argRole = sink.sinkType === 'command'
                ? (sink.isShellDirect
                  ? 'shell_command'
                  : (argIndex === 0
                    ? ((sink.hasShell && (args.length === 1 || sink.isSecondArgOptions)) ? 'shell_command' : 'command_executable')
                    : (sink.hasShell ? 'shell_argument' : 'command_argument')))
                : null;
              checkSinkArgument(targetArg, sink, currentScope, argRole);
            }
          }
        }
      }

      // Inter-procedural propagation for user-defined function calls
      if ((functionRegistry || localFunctionDescriptors.size > 0) &&
        (expr.type === 'CallExpression' || expr.type === 'NewExpression')) {
        callSitesInFunction++;
        const callSiteKey = `${expr.loc?.start?.line || 0}:${expr.loc?.start?.column || 0}`;
        const callSiteBudget = options.budgetManager
          ? options.budgetManager.consume('maxCallSitesPerFunction', 1, {
            scope: functionBudgetScope,
            key: callSiteKey
          })
          : { allowed: callSitesInFunction <= CALL_GRAPH_LIMITS.maxCallSitesPerFunction };
        if (!callSiteBudget.allowed) {
          recordBudgetFailure(callSiteBudget, { ...options, globalState });
          if (limitations && !limitations.includes('max_call_sites_per_function_exceeded')) {
            limitations.push(options.budgetManager
              ? callSiteBudget.code
              : 'max_call_sites_per_function_exceeded');
          }
        } else {
          let instanceReceiverVarName = null;
          let targetFunc = expr.callee.type === 'Identifier'
            ? localFunctionDescriptors.get(expr.callee.name) ||
            functionRegistry?.resolveCallee(expr.callee, options) ||
            functionRegistry?.resolveCallee({ type: 'Identifier', name: expr.callee.name }, options)
            : functionRegistry?.resolveCallee(expr.callee, options);
          if (!targetFunc && expr.callee?.type === 'MemberExpression') {
            const receiverPath = getStaticMemberExpressionPath(expr.callee.object, currentScope);
            const methodName = getStaticPropertyKey(expr.callee.property, expr.callee.computed, currentScope);
            if (receiverPath && methodName) {
              const classInfo = currentScope.getInstanceClass(receiverPath);
              if (classInfo?.methods?.has(methodName)) {
                targetFunc = classInfo.methods.get(methodName);
                instanceReceiverVarName = receiverPath;
              }
            }
          }
          if (targetFunc) {
            const invocationLimit = options.budgetManager
              ? { allowed: true }
              : { allowed: globalState.totalInvocations < CALL_GRAPH_LIMITS.maxTotalInvocations };
            const depthLimit = options.budgetManager
              ? options.budgetManager.check('maxCallDepth', callDepth + 1)
              : { allowed: callDepth < CALL_GRAPH_LIMITS.maxCallDepth };
            if (!invocationLimit.allowed) {
              recordBudgetFailure(invocationLimit, { ...options, globalState });
              globalState.limitsExceeded = true;
              if (limitations && !limitations.includes('max_call_invocations_exceeded')) {
                limitations.push(options.budgetManager
                  ? invocationLimit.code
                  : 'max_call_invocations_exceeded');
              }
            } else if (callStack.has(targetFunc.id)) {
              if (limitations && !limitations.includes('recursive_call_cycle_detected')) {
                limitations.push('recursive_call_cycle_detected');
              }
            } else if (!depthLimit.allowed) {
              recordBudgetFailure(depthLimit, { ...options, globalState });
              globalState.limitsExceeded = true;
              if (limitations && !limitations.includes('call_graph_depth_limit_exceeded')) {
                limitations.push(options.budgetManager
                  ? depthLimit.code
                  : 'call_graph_depth_limit_exceeded');
              }
            } else {
              const argTaints = (expr.arguments || []).map((arg) =>
                evaluateExpressionTaint(arg, currentScope, code, null, options)
              );
              const anyTaintedArg = argTaints.some((t) => Boolean(t));
              const hasReceiverTaintedProps = Boolean(
                instanceReceiverVarName && currentScope.lookupAnyProperty(instanceReceiverVarName)
              );

              if (anyTaintedArg || targetFunc.isLocalClosure || hasReceiverTaintedProps) {
                // Ensure duplicate accounting does not prematurely exhaust invocation budget
                if (!globalState.evaluatedCallSites) globalState.evaluatedCallSites = new Set();
                const invocationKey = `${targetFunc.id}@${expr.loc?.start?.line || 0}:${expr.loc?.start?.column || 0}`;
                const sharedInvocation = options.budgetManager
                  ? options.budgetManager.consumeOnce('maxTotalInvocations', invocationKey)
                  : { allowed: true, duplicate: globalState.evaluatedCallSites.has(invocationKey) };
                if (!sharedInvocation.allowed) {
                  recordBudgetFailure(sharedInvocation, { ...options, globalState });
                } else {
                  if (!globalState.evaluatedCallSites.has(invocationKey)) {
                    globalState.evaluatedCallSites.add(invocationKey);
                    if (!options.budgetManager || !sharedInvocation.duplicate) {
                      globalState.totalInvocations++;
                    }
                  }

                  const calleeParamTaints = new Map();
                  const loc = getNodeLocation(expr);
                  const callText = code && expr.start !== undefined && expr.end !== undefined
                    ? code.slice(expr.start, expr.end).trim()
                    : `${targetFunc.name}(...)`;
                  const callMetadata = callBoundaryMetadata(options, expr, targetFunc);
                  const callLocation = {
                    ...loc,
                    file: relativePath,
                    ...callMetadata
                  };

                  targetFunc.paramNames.forEach((pName, idx) => {
                    const argTaint = argTaints[idx];
                    if (!argTaint) return;
                    if (typeof pName === 'string') {
                      const stepped = argTaint.withStep(
                        `${targetFunc.name}(${pName})`,
                        callLocation,
                        `${pName} <- ${argTaint.currentExpr} in ${callText}`
                      );
                      calleeParamTaints.set(pName, stepped);
                      calleeParamTaints.set(idx, stepped);
                    } else if (pName && pName.type === 'ObjectPattern') {
                      const argNode = expr.arguments?.[idx];
                      for (const prop of pName.properties) {
                        let propTaint = null;
                        if (argNode?.type === 'ObjectExpression') {
                          const matchedProp = (argNode.properties || []).find((p) => {
                            const k = p.key?.name || getStringValue(p.key);
                            return k === prop;
                          });
                          if (matchedProp) {
                            propTaint = evaluateExpressionTaint(matchedProp.value, currentScope, code, null, options);
                          }
                        } else if (argNode?.type === 'Identifier') {
                          propTaint = currentScope.lookup(argNode.name, prop);
                        } else {
                          propTaint = argTaint;
                        }

                        if (propTaint) {
                          const stepped = propTaint.withStep(
                            `${targetFunc.name}({ ${prop} })`,
                            callLocation,
                            `${prop} <- ${propTaint.currentExpr} in ${callText}`
                          );
                          calleeParamTaints.set(prop, stepped);
                        }
                      }
                      calleeParamTaints.set(idx, argTaint);
                    }
                  });

                  const callerArgNames = (expr.arguments || []).map((arg) => (arg?.type === 'Identifier' ? arg.name : null));
                  const nextCallStack = new Set([...callStack, targetFunc.id]);
                  const childOpts = {
                    ...options,
                    code: targetFunc.sourceCode || code,
                    filePath: targetFunc.filePath || options.filePath,
                    relativePath: targetFunc.relativePath || relativePath,
                    functionRegistry: targetFunc.moduleRegistry || functionRegistry,
                    moduleChain: options.moduleChain
                      ? [...options.moduleChain, targetFunc.filePath || targetFunc.file]
                      : [options.filePath || 'source.js', targetFunc.filePath || targetFunc.file],
                    initialParamTaint: calleeParamTaints,
                    callerScope: currentScope,
                    callerArgNames,
                    callStack: nextCallStack,
                    callDepth: callDepth + 1,
                    globalState,
                    limitations,
                    frameworkEntryPointSeed: null,
                    closureScope: targetFunc.isLocalClosure ? currentScope : null,
                    ...(instanceReceiverVarName
                      ? { instanceReceiverScope: currentScope, instanceReceiverName: instanceReceiverVarName }
                      : {})
                  };

                  const calleeResult = analyzeFunctionTaint(targetFunc.node, childOpts);
                  if (calleeResult && calleeResult.findings && !options.skipSinkEmission) {
                    for (const f of calleeResult.findings) {
                      if (!findings.some((existing) => hasSameFindingIdentity(existing, f))) {
                        findings.push(f);
                      }
                    }
                  }
                  if (calleeResult?.limitsExceeded) {
                    limitsExceeded = true;
                  }

                  // Reflect callee `this.<prop>` mutations back onto caller instance variable
                  if (calleeResult?.scope && instanceReceiverVarName) {
                    for (const [key, record] of calleeResult.scope.propertyBindings.entries()) {
                      if (key.startsWith('this.')) {
                        const subProp = key.slice('this.'.length);
                        if (record) {
                          const stepped = record.withStep(
                            `${instanceReceiverVarName}.${subProp}`,
                            loc,
                            `${instanceReceiverVarName}.${subProp} <- this.${subProp} in ${targetFunc.name}()`
                          );
                          currentScope.setPropertyTainted(instanceReceiverVarName, subProp, stepped);
                        } else {
                          currentScope.clearPropertyTaint(instanceReceiverVarName, subProp, false, { localOnly: true });
                        }
                      }
                    }
                  }

                  // Reflect callee object parameter mutations back into caller scope
                  if (calleeResult?.scope && targetFunc.paramNames) {
                    targetFunc.paramNames.forEach((pName, idx) => {
                      if (typeof pName === 'string' && expr.arguments[idx]?.type === 'Identifier') {
                        const argVarName = expr.arguments[idx].name;
                        for (const [key, record] of calleeResult.scope.propertyBindings.entries()) {
                          if (key.startsWith(`${pName}.`)) {
                            const subProp = key.slice(pName.length + 1);
                            const stepped = record.withStep(
                              `${argVarName}.${subProp}`,
                              loc,
                              `${argVarName}.${subProp} <- ${pName}.${subProp} in ${targetFunc.name}()`
                            );
                            currentScope.setPropertyTainted(argVarName, subProp, stepped);
                            currentScope.setTainted(argVarName, stepped);
                          }
                        }
                      }
                    });
                  }
                }
              }
            }
          }
        }

        const promiseCallback = getPromiseCallbackInfo(
          expr,
          currentScope,
          code,
          null,
          options
        );
        if (promiseCallback?.callbackValueTaint) {
          const callback = expr.arguments?.[promiseCallback.callbackIndex];
          if (callback && (callback.type === 'FunctionExpression' || callback.type === 'ArrowFunctionExpression')) {
            const cbParamTaints = new Map();
            const paramNames = extractParamNames(callback.params);
            const firstParameter = callback.params?.[0]?.type === 'AssignmentPattern'
              ? callback.params[0].left
              : callback.params?.[0];
            if (firstParameter?.type === 'Identifier' &&
              paramNames.length > 0 &&
              typeof paramNames[0] === 'string') {
              cbParamTaints.set(paramNames[0], promiseCallback.callbackValueTaint);
              cbParamTaints.set(0, promiseCallback.callbackValueTaint);
            } else if (firstParameter?.type === 'ArrayPattern') {
              for (const [index, taint] of promiseCallback.callbackElementTaints || []) {
                cbParamTaints.set(index, taint);
              }
            }

            const cbResult = analyzeFunctionTaint(callback, {
              ...options,
              code,
              filePath: options.filePath || relativePath,
              relativePath,
              functionRegistry,
              initialParamTaint: cbParamTaints,
              frameworkEntryPointSeed: null,
              callStack,
              callDepth: callDepth + 1,
              globalState,
              limitations
            });
            if (cbResult?.findings) {
              for (const f of cbResult.findings) {
                if (!findings.some((existing) => hasSameFindingIdentity(existing, f))) {
                  findings.push(f);
                }
              }
            }
          }
          if (callback?.type === 'Identifier' && functionRegistry) {
            const callbackTarget = functionRegistry.resolveCallee(callback, options);
            if (!callbackTarget) {
              const callbackProvenance = options.sinkProvenanceResolver?.resolveIdentifier?.(callback);
              if (callbackProvenance?.status === 'supported_external_api') {
                const callbackArgName = '__promise_callback_value';
                const callbackScope = currentScope.createChildScope('promise_callback');
                const callbackArg = {
                  type: 'Identifier',
                  name: callbackArgName,
                  loc: callback.loc,
                  start: callback.start,
                  end: callback.end
                };
                callbackScope.setTainted(
                  callbackArgName,
                  promiseCallback.callbackValueTaint.withStep(
                    `${callback.name} callback parameter`,
                    getNodeLocation(callback),
                    `${callback.name} receives the resolved Promise value`
                  )
                );
                const callbackCall = {
                  type: 'CallExpression',
                  callee: callback,
                  arguments: [callbackArg],
                  loc: callback.loc,
                  start: callback.start,
                  end: callback.end
                };
                const callbackSinkResolver = {
                  resolveCall: () => callbackProvenance,
                  hasLexicalBinding: (name) =>
                    options.sinkProvenanceResolver?.hasLexicalBinding?.(name, callback) === true
                };
                const callbackSink = inspectSecuritySink(
                  callbackCall,
                  code,
                  null,
                  callbackScope,
                  callbackSinkResolver
                );
                if (callbackSink?.targetArgIndices?.length) {
                  for (const argIndex of callbackSink.targetArgIndices) {
                    checkSinkArgument(
                      callbackArg,
                      callbackSink,
                      callbackScope,
                      callbackSink.argumentRoles?.[argIndex] || null
                    );
                  }
                } else if (!limitations.includes('promise_callback_function_reference_unsupported')) {
                  limitations.push('promise_callback_function_reference_unsupported');
                }
              } else if (!limitations.includes('promise_callback_function_reference_unsupported')) {
                limitations.push('promise_callback_function_reference_unsupported');
              }
            } else if (callStack.has(callbackTarget.id)) {
              if (!limitations.includes('recursive_call_cycle_detected')) {
                limitations.push('recursive_call_cycle_detected');
              }
            } else if (callDepth >= CALL_GRAPH_LIMITS.maxCallDepth) {
              if (!limitations.includes('call_graph_depth_limit_exceeded')) {
                limitations.push('call_graph_depth_limit_exceeded');
              }
            } else if (globalState.totalInvocations >= CALL_GRAPH_LIMITS.maxTotalInvocations) {
              if (!limitations.includes('max_call_invocations_exceeded')) {
                limitations.push('max_call_invocations_exceeded');
              }
            } else {
              const callbackParamTaints = new Map();
              const firstParameter = callbackTarget.params?.[0]?.type === 'AssignmentPattern'
                ? callbackTarget.params[0].left
                : callbackTarget.params?.[0];
              if (firstParameter?.type === 'Identifier') {
                callbackParamTaints.set(firstParameter.name, promiseCallback.callbackValueTaint);
                callbackParamTaints.set(0, promiseCallback.callbackValueTaint);
              } else if (firstParameter?.type === 'ArrayPattern') {
                for (const [index, taint] of promiseCallback.callbackElementTaints || []) {
                  callbackParamTaints.set(index, taint);
                }
              }

              if (callbackParamTaints.size === 0) {
                if (!limitations.includes('promise_callback_function_reference_unsupported')) {
                  limitations.push('promise_callback_function_reference_unsupported');
                }
              } else {
                const nextCallStack = new Set(callStack);
                nextCallStack.add(callbackTarget.id);
                globalState.totalInvocations += 1;
                const callbackResult = analyzeFunctionTaint(callbackTarget.node, {
                  ...options,
                  code: callbackTarget.sourceCode || code,
                  filePath: callbackTarget.file || relativePath,
                  relativePath: callbackTarget.relativePath || callbackTarget.file || relativePath,
                  functionRegistry,
                  initialParamTaint: callbackParamTaints,
                  frameworkEntryPointSeed: null,
                  callStack: nextCallStack,
                  callDepth: callDepth + 1,
                  globalState,
                  limitations
                });
                for (const finding of callbackResult?.findings || []) {
                  if (!findings.some((existing) => hasSameFindingIdentity(existing, finding))) {
                    findings.push(finding);
                  }
                }
              }
            }
          }
        }

        // Check arguments of any other call expression in case a nested sink is passed
        for (const arg of expr.arguments || []) {
          if (arg && (arg.type === 'CallExpression' || arg.type === 'NewExpression')) {
            inspectStatementExpression(arg, currentScope);
          }
        }
      }
    }
  }

  function checkSinkArgument(argNode, sink, currentScope, argRole = null) {
    if (!argNode || options.skipSinkEmission) return;

    const taintRecord = evaluateExpressionTaint(argNode, currentScope, code, sink.sinkType, options);
    if (!taintRecord) return;
    if (sink.requiresFrameworkSource &&
      !taintRecord.steps.some((step) => step.frameworkEntryPoint === true)) {
      return;
    }

    // If a context-appropriate sanitizer was successfully applied, suppress finding
    if (isTaintSanitized(taintRecord, sink.sinkType, argRole)) {
      return;
    }

    // Check if duplicate finding already recorded in this file
    const dedupeKey = createSinkIdentity({
      ruleId: sink.ruleId,
      checkId: sink.checkId,
      file: relativePath,
      sourceSpan: sink.sourceSpan
    });
    const existingFinding = dedupeKey
      ? findings.find((finding) => finding._dedupeKey === dedupeKey)
      : null;
    if (existingFinding) {
      const alternateTrace = {
        source: {
          expression: taintRecord.source.expression,
          path: taintRecord.source.path,
          line: taintRecord.source.line,
          column: taintRecord.source.column,
          file: taintRecord.source.file || relativePath
        },
        steps: taintRecord.steps,
        sink: {
          type: sink.sinkType,
          ruleId: sink.ruleId,
          expression: sink.expression,
          line: sink.line,
          column: sink.column,
          file: relativePath,
          api: sink.methodName || sink.expression,
          argumentRole: argRole || (sink.sinkType === 'sql' ? 'sql_query' : 'sink_argument')
        },
        sanitized: false
      };
      const traces = existingFinding.taintTrace.alternatePaths || [];
      const serialized = JSON.stringify(alternateTrace);
      if (JSON.stringify(existingFinding.taintTrace) !== serialized &&
        !traces.some((trace) => JSON.stringify(trace) === serialized)) {
        traces.push(alternateTrace);
        traces.sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
        existingFinding.taintTrace.alternatePaths = traces;
      }
      return;
    }

    const evidenceText = formatTaintEvidence(taintRecord.source, taintRecord.steps, sink);

    let title = sink.title;
    let description = sink.description;
    let cwe = sink.cwe;

    if (sink.sinkType === 'command' && argRole) {
      if (argRole === 'shell_command') {
        title = 'Potentially unsafe command construction via shell execution';
        description = `Potentially untrusted user input flows into a shell command string executed by child_process.${sink.methodName || 'exec'}(). An attacker can inject shell metacharacters to execute arbitrary commands.`;
        cwe = ['CWE-78'];
      } else if (argRole === 'shell_argument') {
        title = 'Potentially unsafe command construction via shell-enabled process execution';
        description = `Process execution API child_process.${sink.methodName || 'spawn'}() is called with shell: true and receives untrusted input. In shell mode, arguments are evaluated in shell context, allowing arbitrary shell command injection.`;
        cwe = ['CWE-78'];
      } else if (argRole === 'command_executable') {
        title = 'Potentially untrusted executable path in process execution';
        description = `Potentially untrusted user input is passed as the executable or file path to child_process.${sink.methodName || 'spawn'}(). An attacker may control which binary is executed (CWE-114: Process Control). Untrusted search-path behavior (CWE-426) is not assumed unless search-path manipulation evidence is present. Exploitability cannot be established from static path analysis alone.`;
        cwe = ['CWE-114'];
      } else if (argRole === 'command_argument') {
        let argTypeDesc = 'unknown argument semantics';
        const exprText = code && argNode.start !== undefined && argNode.end !== undefined
          ? code.slice(argNode.start, argNode.end).trim()
          : '';
        const varName = argNode.type === 'Identifier' ? argNode.name.toLowerCase() : '';

        if (/^['"]?-{1,2}/.test(exprText) || /option|flag|opt\b/i.test(varName)) {
          argTypeDesc = 'option-like argument (flag injection risk)';
        } else if (/subcommand|action|command|cmd\b/i.test(varName)) {
          argTypeDesc = 'subcommand selection';
        } else if (/file|path|url|branch|target|user|name|id\b/i.test(varName)) {
          argTypeDesc = 'ordinary operand';
        }

        title = 'Potentially untrusted argument in process execution (potential argument injection)';
        description = `Potentially untrusted user input is passed as a command argument (${argTypeDesc}) to child_process.${sink.methodName || 'spawn'}() without shell execution. While shell metacharacters are not interpreted by a shell, attacker-controlled arguments may alter target-program behavior, flags, or configuration depending on target binary semantics (CWE-88: Argument Injection). This finding represents potential argument injection; not every tainted argument is exploitable without specific target-binary vulnerabilities.`;
        cwe = ['CWE-88'];
      }
    }

    let confidence = sink.confidence || 'medium';
    if (taintRecord.steps.some((step) => step.uncertain) ||
        options.frameworkEntryPointSeed?.middlewareOrderUncertain) {
      confidence = 'low';
    }
    const hasInvalidatedSanitizer =
      taintRecord.sanitization?.invalidated === true ||
      Boolean(taintRecord.sanitization?.provenance?.some((p) => p.invalidated));
    const hasMismatchStep = taintRecord.steps.some((s) =>
      s.kind === 'sanitizer_mismatch' ||
      /different context|sanitizer mismatch|encodeURIComponent/i.test(s.expression || '')
    );
    const provenanceNote = hasInvalidatedSanitizer
      ? ' Prior sanitization was invalidated by a subsequent unsafe transformation.'
      : (hasMismatchStep ? ' A sanitizer for a different context does not protect this sink.' : '');

    findings.push({
      _dedupeKey: dedupeKey,
      sinkIdentity: dedupeKey,
      sinkIdentityStatus: dedupeKey ? 'resolved' : 'unresolved',
      sourceSpan: sink.sourceSpan,
      sinkExpression: sink.sinkExpression,
      sinkProvenance: sink.sinkProvenance,
      ruleId: sink.ruleId,
      checkId: sink.checkId,
      category: sink.category,
      severity: sink.severity,
      confidence,
      cwe,
      title,
      description,
      remediation: sink.remediation,
      recommendation: sink.recommendation || sink.remediation,
      severityRationale: `${sink.severity}: confirmed data-flow path connects untrusted input from ${taintRecord.source.expression} (${taintRecord.source.file || relativePath}:L${taintRecord.source.line}) to ${sink.expression} (${relativePath}:L${sink.line}).${provenanceNote} Exploitability depends on runtime context and deployment architecture.`,
      evidence: evidenceText,
      file: relativePath,
      line: sink.line,
      column: sink.column,
      origin: 'ast_taint_analysis',
      isTaintConfirmed: true,
      taintTrace: {
        source: {
          expression: taintRecord.source.expression,
          path: taintRecord.source.path,
          line: taintRecord.source.line,
          column: taintRecord.source.column,
          file: taintRecord.source.file || relativePath
        },
        steps: taintRecord.steps,
        sink: {
          type: sink.sinkType,
          ruleId: sink.ruleId,
          expression: sink.expression,
          line: sink.line,
          column: sink.column,
          file: relativePath,
          api: sink.methodName || sink.expression,
          argumentRole: argRole || (sink.sinkType === 'sql' ? 'sql_query' : 'sink_argument')
        },
        sanitized: false
      }
    });
  }

  // Determine function body to traverse
  const body = functionNode.type === 'Program'
    ? functionNode.body
    : (functionNode.body?.type === 'BlockStatement' ? functionNode.body.body : functionNode.body);

  const traverseResult = traverseStatements(body, rootScope);
  if (globalState.budgetExhausted) limitsExceeded = true;

  let middlewareContinuationScope = null;
  if (options.middlewareNextName) {
    if (nextContinuationScopes.length === 1) {
      middlewareContinuationScope = nextContinuationScopes[0];
    } else if (nextContinuationScopes.length > 1) {
      middlewareContinuationScope = new TaintScope(null, 'middleware_merged_next');
      mergeScopeChanges(nextContinuationScopes[0], middlewareContinuationScope, {
        conditional: true,
        branchScopes: nextContinuationScopes.slice(1)
      });
    } else if (!traverseResult?.terminated) {
      middlewareContinuationScope = rootScope;
    }
  }

  return {
    findings,
    limitsExceeded,
    nodeCount,
    scope: rootScope,
    middlewareContinuationScope
  };
}

/**
 * Top-level coordinator for whole-file AST taint analysis.
 * Identifies all functions and script scopes and runs intra-function taint analysis.
 *
 * @param {Object} rootAst - Babel AST root node (File or Program)
 * @param {Object} options - Options: code, filePath, relativePath
 * @returns {Object} { findings, metrics, coverageStatus, limitations }
 */
export function analyzeAstTaint(rootAst, options = {}) {
  const code = options.code || '';
  const filePath = options.filePath || options.relativePath || 'source.js';
  const relativePath = options.relativePath || filePath;

  const findings = [];
  let totalFunctions = 0;
  let limitsExceeded = false;
  const limitations = [];

  if (!rootAst) {
    return {
      findings: [],
      metrics: { functionsAnalyzed: 0, findingsCount: 0 },
      coverageStatus: 'skipped',
      limitations: ['ast_not_available']
    };
  }

  const programNode = rootAst.type === 'File' ? rootAst.program : rootAst;
  if (!programNode) {
    return {
      findings: [],
      metrics: { functionsAnalyzed: 0, findingsCount: 0 },
      coverageStatus: 'skipped',
      limitations: ['program_node_not_found']
    };
  }

  const sinkProvenanceResolver = options.sinkProvenanceResolver ||
    createSinkProvenanceResolver(rootAst);

  // Collect file-level child_process import aliases
  const fileChildProcessAliases = new Map();
  const globalAllowlists = [];
  for (const stmt of programNode.body || []) {
    if (!stmt) continue;
    if (stmt.type === 'ImportDeclaration') {
      const src = stmt.source?.value;
      if (src === 'child_process' || src === 'node:child_process') {
        for (const spec of stmt.specifiers || []) {
          if (spec.type === 'ImportSpecifier') {
            const importedName = spec.imported?.name || spec.imported?.value;
            const localName = spec.local?.name || importedName;
            if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(importedName)) {
              fileChildProcessAliases.set(localName, importedName);
            }
          }
        }
      }
    }
    if (stmt.type === 'VariableDeclaration') {
      for (const decl of stmt.declarations || []) {
        if (decl?.id?.type === 'Identifier' && decl.init) {
          const allowlist = extractStaticAllowlistValues(decl.init);
          if (allowlist) globalAllowlists.push([decl.id.name, allowlist]);
        }
        if (decl?.init?.type === 'CallExpression' && decl.init.callee?.name === 'require') {
          const firstArg = decl.init.arguments?.[0];
          if (firstArg && (firstArg.value === 'child_process' || firstArg.value === 'node:child_process')) {
            if (decl.id?.type === 'ObjectPattern') {
              for (const prop of decl.id.properties || []) {
                if (prop.type === 'Property' || prop.type === 'ObjectProperty') {
                  const importedName = prop.key?.name || prop.key?.value;
                  const localName = prop.value?.name || importedName;
                  if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(importedName)) {
                    fileChildProcessAliases.set(localName, importedName);
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  // Build FunctionRegistry for whole-file and imported function resolution
  const functionRegistry = options.functionRegistry || buildFunctionRegistry(programNode, {
    ...options,
    code,
    filePath,
    relativePath,
    limitations
  });

  const globalState = options.globalState || {
    totalInvocations: 0,
    limitsExceeded: false,
    limitations: []
  };

  const funcOpts = {
    ...options,
    sinkProvenanceResolver,
    code,
    filePath,
    relativePath,
    globalAllowlists,
    childProcessAliases: fileChildProcessAliases,
    functionRegistry,
    globalState,
    limitations,
    callStack: new Set(),
    callDepth: 0
  };

  // 1. Analyze top-level program statements (script level scope)
  const topLevelResult = analyzeFunctionTaint(programNode, funcOpts);
  findings.push(...topLevelResult.findings);
  if (topLevelResult.limitsExceeded) {
    limitsExceeded = true;
    limitations.push('top_level_taint_node_limit_exceeded');
  }

  // 2. Discover all functions in the AST
  function findFunctions(node, depth = 0) {
    if (!node || typeof node !== 'object' || depth > 100 || globalState.budgetExhausted) return;
    if (totalFunctions >= TAINT_ANALYZER_LIMITS.maxFunctionsPerFile) {
      limitsExceeded = true;
      limitations.push('file_function_count_limit_exceeded');
      return;
    }

    const isFunction =
      node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression' ||
      node.type === 'ObjectMethod' ||
      node.type === 'ClassMethod';

    if (isFunction) {
      totalFunctions++;
      const registrations = options.frameworkEntryPointSeeds?.get(node) || [];
      const seed = registrations[0] || null;
      const result = analyzeFunctionTaint(node, {
        ...funcOpts,
        ...(seed ? { frameworkEntryPointSeed: seed } : {})
      });
      findings.push(...result.findings);
      if (result.limitsExceeded) {
        limitsExceeded = true;
        limitations.push('function_taint_node_limit_exceeded');
      }
    }

    // Traverse children
    for (const key of Object.keys(node)) {
      if (key === 'loc' || key === 'range' || key === 'comments' || key === 'tokens') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) {
          if (item && typeof item === 'object') findFunctions(item, depth + 1);
        }
      } else if (child && typeof child === 'object') {
        findFunctions(child, depth + 1);
      }
    }
  }

  findFunctions(programNode);

  if (globalState.limitsExceeded) {
    limitsExceeded = true;
  }
  if (options.budgetManager) {
    for (const limitation of options.budgetManager.getLimitationCodes()) {
      if (!limitations.includes(limitation)) limitations.push(limitation);
    }
  }
  if (globalState.limitations?.length > 0) {
    for (const lim of globalState.limitations) {
      if (!limitations.includes(lim)) {
        limitations.push(lim);
      }
      if (options.budgetManager) {
        for (const limitation of options.budgetManager.getLimitationCodes()) {
          if (!limitations.includes(limitation)) limitations.push(limitation);
        }
      }
    }
  }

  // Incomplete coverage if limitations or safety limits were encountered
  if (limitations.length > 0) {
    limitsExceeded = true;
  }

  // Clean dedupe internal property from findings
  const cleanFindings = findings.map((f) => {
    const copy = { ...f };
    delete copy._dedupeKey;
    return copy;
  });

  return {
    findings: cleanFindings,
    metrics: {
      functionsAnalyzed: totalFunctions + 1, // +1 for top-level script
      findingsCount: cleanFindings.length
    },
    coverageStatus: limitsExceeded ? 'partial' : 'completed',
    limitations: limitations.length > 0 ? limitations : []
  };
}
