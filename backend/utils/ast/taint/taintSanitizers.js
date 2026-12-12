import { getMemberExpressionPath } from '../traversal.js';

/**
 * Supported sink context types for sanitization check.
 */
export const SINK_CONTEXTS = Object.freeze({
  SQL: 'sql',
  COMMAND: 'command',
  HTML: 'html',
  TEMPLATE: 'template',
  DYNAMIC_CODE: 'dynamic_code',
  DESERIALIZATION: 'deserialization',
  PROTOTYPE_POLLUTION: 'prototype_pollution',
  NOSQL: 'nosql',
  LDAP: 'ldap',
  XPATH: 'xpath',
  FILE_PATH: 'file_path',
  URL_REDIRECT: 'open_redirect',
  SSRF: 'ssrf',
  URL_COMPONENT: 'url_component'
});

/**
 * Context-sensitive sanitizers and validators.
 */
/**
 * Value transformations (e.g. numeric scalar conversions).
 * These functions transform their input into a scalar number or primitive
 * that cannot contain SQL injection or shell metacharacters.
 */
export const NUMERIC_CONVERSIONS = new Set([
  'parseInt',
  'parseFloat',
  'Number',
  'Math.floor',
  'Math.ceil',
  'Math.round',
  'Math.abs',
  'Math.trunc',
  'Math.min',
  'Math.max'
]);

/**
 * SQL sanitizers with sufficient implementation and execution-context evidence.
 */
export const SQL_SPECIFIC_SANITIZERS = new Set([
]);

/**
 * Boolean validator functions.
 * NOTE: These functions return boolean (true/false) indicators of validity;
 * they do NOT transform, sanitize, or escape the original input. Without
 * path-sensitive control-flow guard modeling, invoking a boolean validator
 * does NOT cleanse the underlying variable.
 */
export const BOOLEAN_VALIDATORS = new Set([
  'validator.isNumeric',
  'validator.isInt',
  'validator.isUUID',
  'validator.isAlphanumeric',
  'validator.isEmail',
  'validator.isIP',
  'validator.isPort',
  'validator.isURL'
]);

/**
 * Incompatible sanitizers (e.g. HTML encoders do NOT sanitize SQL or command injection).
 */
export const HTML_ONLY_SANITIZERS = new Set([
  'DOMPurify.sanitize',
  'validator.escape',
  'escapeHtml',
  'escapeHTML',
  'he.encode',
  'xss',
  'sanitize',
  'sanitizeHtml'
]);

const LDAP_ESCAPE_PROVENANCE = new Set([
  'ldapjs:escapeFilter',
  'ldap-escape:escapeFilter'
]);

const XPATH_ESCAPE_PROVENANCE = new Set([
  'xpath:escape',
  'xpath-escape:escape',
  'defusedxml:escape'
]);

const SHELL_ESCAPE_PROVENANCE = new Set([
  'shell-quote:quote'
]);

export const DECODING_TRANSFORMS = new Set([
  'decodeURIComponent',
  'decodeURI',
  'unescape',
  'he.decode',
  'html.decode',
  'validator.unescape',
  'querystring.unescape'
]);

const DANGEROUS_REPLACEMENT_CHARS = /[<>'"`;$|&\\]|\.\.|\//;

/**
 * Evaluates whether an expression node applies an effective sanitizer for a specific sink context.
 *
 * @param {Object} node - AST node (CallExpression, UnaryExpression, etc.)
 * @param {string} sinkContext - One of SINK_CONTEXTS ('sql', 'command', etc.)
 * @returns {Object} { isSanitized: boolean, sanitizerName: string|null, isBooleanValidation?: boolean, isIncompatible: boolean, rationale: string }
 */
export function evaluateSanitizer(node, sinkContext, options = {}) {
  if (!node) {
    return { isSanitized: false, sanitizerName: null, isIncompatible: false, rationale: 'No sanitizer applied' };
  }

  // Unary numeric coercion, e.g. +userInput
  if (node.type === 'UnaryExpression' && node.operator === '+') {
    return {
      isSanitized: true,
      sanitizerName: 'Unary + coercion',
      context: 'numeric_scalar',
      isIncompatible: false,
      rationale: 'Unary numeric coercion forces value to primitive number'
    };
  }

  // Binary bitwise coercion, e.g. userInput | 0
  if (node.type === 'BinaryExpression' && (node.operator === '|' || node.operator === '>>' || node.operator === '<<')) {
    return {
      isSanitized: true,
      sanitizerName: `Bitwise ${node.operator} coercion`,
      context: 'numeric_scalar',
      isIncompatible: false,
      rationale: 'Bitwise operation forces value to 32-bit integer'
    };
  }

  if (node.type === 'CallExpression' && node.callee) {
    let callName = null;
    if (node.callee.type === 'Identifier') {
      callName = node.callee.name;
    } else if (node.callee.type === 'MemberExpression') {
      callName = getMemberExpressionPath(node.callee);
      if (!callName && node.callee.property?.type === 'Identifier') {
        callName = node.callee.property.name;
      }
    }

    if (!callName) {
      return { isSanitized: false, sanitizerName: null, isIncompatible: false, rationale: 'Unknown call expression' };
    }

    const sanitizerRoot = callName.split('.')[0];
    const isShadowed = options.sinkProvenanceResolver?.hasLexicalBinding?.(
      sanitizerRoot,
      node.callee
    ) === true;

    const provenance = options.sinkProvenanceResolver?.resolveCall?.(node);
    const provenanceKey = provenance?.module && provenance?.api
      ? `${provenance.module}:${provenance.api}`
      : null;
    if (sinkContext === SINK_CONTEXTS.LDAP &&
      provenanceKey && LDAP_ESCAPE_PROVENANCE.has(provenanceKey)) {
      return {
        isSanitized: true,
        sanitizerName: callName,
        context: SINK_CONTEXTS.LDAP,
        isIncompatible: false,
        rationale: `Verified LDAP escape '${callName}' is compatible with LDAP filter/attribute construction`
      };
    }
    if (sinkContext === SINK_CONTEXTS.XPATH &&
      provenanceKey && XPATH_ESCAPE_PROVENANCE.has(provenanceKey)) {
      return {
        isSanitized: true,
        sanitizerName: callName,
        context: SINK_CONTEXTS.XPATH,
        isIncompatible: false,
        rationale: `Verified XPath escape '${callName}' is compatible with XPath expression construction`
      };
    }

    if (SHELL_ESCAPE_PROVENANCE.has(provenanceKey)) {
      const compatible = !sinkContext || sinkContext === SINK_CONTEXTS.COMMAND;
      return {
        isSanitized: compatible,
        sanitizerName: callName,
        context: SINK_CONTEXTS.COMMAND,
        isIncompatible: Boolean(sinkContext && sinkContext !== SINK_CONTEXTS.COMMAND),
        rationale: compatible
          ? `Verified shell quoter '${callName}' is specific to command shell arguments`
          : `Shell quoter '${callName}' does not sanitize inputs for ${sinkContext} sinks`
      };
    }

    if (callName === 'encodeURIComponent') {
      if (isShadowed) {
        return {
          isSanitized: false,
          sanitizerName: callName,
          isIncompatible: false,
          rationale: `'${callName}' is shadowed by a local binding and cannot be trusted`
        };
      }
      const compatible = !sinkContext || sinkContext === SINK_CONTEXTS.URL_COMPONENT;
      return {
        isSanitized: compatible,
        sanitizerName: callName,
        context: SINK_CONTEXTS.URL_COMPONENT,
        isIncompatible: Boolean(sinkContext && sinkContext !== SINK_CONTEXTS.URL_COMPONENT),
        rationale: compatible
          ? 'encodeURIComponent() escapes URL query-component delimiters'
          : `encodeURIComponent() only encodes query-parameter components and does not sanitize ${sinkContext} sinks`
      };
    }

    // Check Boolean validators: These return boolean results and DO NOT mutate or cleanse the input!
    if (BOOLEAN_VALIDATORS.has(callName)) {
      return {
        isSanitized: false,
        sanitizerName: callName,
        isBooleanValidation: true,
        isIncompatible: false,
        rationale: `Boolean validator '${callName}()' returns boolean result and does not transform or escape the input string; without path-sensitive guard modeling, input retains taint conservatively`
      };
    }

    // Check HTML-only sanitizers (incompatible with SQL/Command/Template/Dynamic Code/FilePath/Redirect/NoSQL/LDAP/XPath)
    if (HTML_ONLY_SANITIZERS.has(callName) || /DOMPurify|escapeHtml|escapeHTML/i.test(callName)) {
      if (sinkContext && sinkContext !== SINK_CONTEXTS.HTML) {
        return {
          isSanitized: false,
          sanitizerName: callName,
          isIncompatible: true,
          rationale: `HTML sanitizer '${callName}' does not sanitize inputs for ${sinkContext} sinks`
        };
      }
      if (!sinkContext || sinkContext === SINK_CONTEXTS.HTML) {
        const verifiedModuleSanitizer =
          callName === 'he.encode' ||
          (provenance?.module === 'dompurify' && provenance.api === 'sanitize') ||
          (provenance?.module === 'validator' && provenance.api === 'escape') ||
          (provenance?.module === 'he' && provenance.api === 'encode') ||
          (provenance?.module === 'xss' &&
            ['default', 'xss'].includes(provenance.api)) ||
          (provenance?.module === 'sanitize-html' &&
            ['default', 'sanitize', 'sanitizeHtml'].includes(provenance.api)) ||
          (provenance?.module === 'escape-html' &&
            ['default', 'escape'].includes(provenance.api));
        if (verifiedModuleSanitizer) {
          return {
            isSanitized: true,
            sanitizerName: callName,
            context: SINK_CONTEXTS.HTML,
            isIncompatible: false,
            rationale: `Verified HTML sanitizer '${callName}' is compatible with HTML output`
          };
        }
      }
    }

    // Numeric conversions sanitize SQL and command inputs (value transformation)
    if (NUMERIC_CONVERSIONS.has(callName)) {
      if (isShadowed) {
        return {
          isSanitized: false,
          sanitizerName: callName,
          isIncompatible: false,
          rationale: `Numeric conversion '${callName}' is shadowed by a local binding and cannot be trusted`
        };
      }
      return {
        isSanitized: true,
        sanitizerName: callName,
        context: 'numeric_scalar',
        isIncompatible: false,
        rationale: `Numeric conversion via ${callName}() produces safe scalar number`
      };
    }

    // Generic unknown sanitizers (e.g. clean(), sanitize(), validate(), escape())
    if (/^(?:sanitize|clean|filter|validate|escape)$/i.test(callName)) {
      return {
        isSanitized: false,
        sanitizerName: callName,
        isIncompatible: false,
        rationale: `Generic sanitizer '${callName}()' cannot be assumed safe without verified implementation context`
      };
    }
  }

  return {
    isSanitized: false,
    sanitizerName: null,
    isIncompatible: false,
    rationale: 'No recognized context-appropriate sanitizer'
  };
}

/**
 * Evaluates whether a taint record is effectively sanitized for a given sink context.
 *
 * @param {Object} record - TaintRecord instance
 * @param {string|null} sinkContext - One of SINK_CONTEXTS or null
 * @param {string|null} [argRole=null] - Role of the argument ('shell_command', 'shell_argument', 'command_argument', 'command_executable')
 * @returns {boolean} True if safe/cleansed for the context, false if taint remains
 */
export function isTaintSanitized(record, sinkContext = null, argRole = null) {
  if (!record || !record.sanitization || !record.sanitization.sanitized) {
    return false;
  }
  const sanCtx = record.sanitization.context;
  // If no sink context is known (intermediate variable assignment), only universal
  // sanitizers are considered fully safe. Context-specific sanitizers (e.g. 'sql', 'html')
  // must retain their taint record so downstream sinks can evaluate context compatibility.
  if (!sinkContext) {
    return sanCtx === 'all';
  }
  if (!sanCtx || sanCtx === 'all') {
    return true;
  }
  if (sanCtx === 'numeric_scalar') {
    if (sinkContext === SINK_CONTEXTS.SQL) {
      return true;
    }
    if (sinkContext === SINK_CONTEXTS.COMMAND) {
      // Numeric transformation neutralizes shell metacharacters in shell execution,
      // but does NOT neutralize target-program argument semantics, flag injection,
      // or executable path control in non-shell execution.
      return argRole === 'shell_command' || argRole === 'shell_argument';
    }
    return false;
  }
  if (sanCtx === 'allowlist_literal') {
    if (sinkContext === SINK_CONTEXTS.COMMAND) {
      return argRole !== 'command_executable';
    }
    return true;
  }
  if (sanCtx === 'uuid_validated') {
    if (sinkContext === SINK_CONTEXTS.COMMAND) {
      return argRole !== 'command_executable';
    }
    return [
      SINK_CONTEXTS.SQL,
      SINK_CONTEXTS.HTML,
      SINK_CONTEXTS.LDAP,
      SINK_CONTEXTS.XPATH,
      SINK_CONTEXTS.NOSQL,
      SINK_CONTEXTS.FILE_PATH,
      SINK_CONTEXTS.URL_COMPONENT
    ].includes(sinkContext);
  }
  if (sanCtx === 'alphanumeric_validated') {
    if (sinkContext === SINK_CONTEXTS.COMMAND) {
      return argRole !== 'command_executable';
    }
    return [
      SINK_CONTEXTS.SQL,
      SINK_CONTEXTS.HTML,
      SINK_CONTEXTS.LDAP,
      SINK_CONTEXTS.XPATH,
      SINK_CONTEXTS.NOSQL,
      SINK_CONTEXTS.FILE_PATH,
      SINK_CONTEXTS.URL_COMPONENT
    ].includes(sinkContext);
  }
  if (sanCtx === 'file_path_contained') {
    return sinkContext === SINK_CONTEXTS.FILE_PATH;
  }
  if (sanCtx === 'redirect_contained') {
    return sinkContext === SINK_CONTEXTS.URL_REDIRECT;
  }
  if (sanCtx === 'url_allowlisted') {
    return sinkContext === SINK_CONTEXTS.URL_REDIRECT || sinkContext === SINK_CONTEXTS.SSRF;
  }
  return sanCtx === sinkContext;
}

/**
 * Evaluates whether a CallExpression applies a post-sanitization transformation
 * that weakens or invalidates a prior sanitization guarantee.
 *
 * @param {Object} callNode - AST CallExpression node
 * @param {Object|null} receiverTaint - TaintRecord of receiver object (for method calls)
 * @param {Array<Object|null>} argTaints - TaintRecords of arguments
 * @returns {Object|null} { breaksSanitization: boolean, reason: string } or null
 */
export function evaluatePostSanitizationTransform(callNode, receiverTaint, argTaints = []) {
  if (!callNode || callNode.type !== 'CallExpression' || !callNode.callee) return null;

  let callName = null;
  let methodName = null;
  if (callNode.callee.type === 'Identifier') {
    callName = callNode.callee.name;
  } else if (callNode.callee.type === 'MemberExpression') {
    callName = getMemberExpressionPath(callNode.callee);
    methodName = !callNode.callee.computed && callNode.callee.property?.type === 'Identifier'
      ? callNode.callee.property.name
      : null;
  }

  // 1. Decoding functions undo encoding-based sanitizers
  if (callName && (
    DECODING_TRANSFORMS.has(callName) ||
    callName === 'html.decode'
  ) && argTaints[0]?.sanitization?.sanitized) {
    return {
      breaksSanitization: true,
      reason: 'decoding_after_encoding'
    };
  }

  // 2. Destructive .replace() / .replaceAll() on sanitized value reintroducing dangerous syntax
  if ((methodName === 'replace' || methodName === 'replaceAll') &&
    receiverTaint?.sanitization?.sanitized) {
    const replacementNode = callNode.arguments?.[1];
    const replacementStr =
      replacementNode?.type === 'StringLiteral'
        ? replacementNode.value
        : replacementNode?.type === 'Literal' && typeof replacementNode.value === 'string'
          ? replacementNode.value
          : null;
    if (replacementStr === null || DANGEROUS_REPLACEMENT_CHARS.test(replacementStr)) {
      return {
        breaksSanitization: true,
        reason: 'post_sanitization_replacement'
      };
    }
  }

  // 3. Path manipulation appending untrusted or non-static suffixes after path containment
  if (callName && /^(?:path\.(?:join|resolve))$/.test(callName)) {
    const hasContainedFirst = argTaints[0]?.sanitization?.context === 'file_path_contained';
    const hasAdditionalTaint = argTaints.slice(1).some((t) => t && !t.sanitization?.sanitized);
    if (hasContainedFirst && hasAdditionalTaint) {
      return {
        breaksSanitization: true,
        reason: 'post_containment_path_manipulation'
      };
    }
  }

  return null;
}
