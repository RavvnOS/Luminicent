import { parser } from '@lezer/python';

const MAX_SOURCE_BYTES = 512 * 1024;
const MAX_NODE_COUNT = 100000;
const MAX_PYTHON_PROJECT_MODULES = 500;
const MAX_PYTHON_PROJECT_BYTES = 32 * 1024 * 1024;
const PATH_SINK_ARGUMENTS = new Map([
    ['open', [0]],
    ['builtins.open', [0]],
    ['io.open', [0]],
    ['os.open', [0]],
    ['os.remove', [0]],
    ['os.unlink', [0]],
    ['os.rmdir', [0]],
    ['os.listdir', [0]],
    ['os.scandir', [0]],
    ['os.stat', [0]],
    ['os.lstat', [0]],
    ['os.chmod', [0]],
    ['os.chown', [0]],
    ['os.access', [0]],
    ['os.rename', [0, 1]],
    ['os.replace', [0, 1]],
    ['shutil.copy', [0, 1]],
    ['shutil.copy2', [0, 1]],
    ['shutil.copyfile', [0, 1]],
    ['shutil.move', [0, 1]],
    ['shutil.rmtree', [0]]
]);
const PATH_OBJECT_METHODS = new Set([
    'open',
    'read_text',
    'read_bytes',
    'write_text',
    'write_bytes',
    'unlink',
    'mkdir',
    'touch',
    'rename',
    'replace'
]);
const NETWORK_REQUEST_METHODS = new Set([
    'requests.get',
    'requests.head',
    'requests.options',
    'requests.post',
    'requests.put',
    'requests.patch',
    'requests.delete',
    'requests.request',
    'httpx.get',
    'httpx.head',
    'httpx.options',
    'httpx.post',
    'httpx.put',
    'httpx.patch',
    'httpx.delete',
    'httpx.request',
    'urllib.request.urlopen'
]);
const REDIRECT_HELPERS = new Set([
    'flask.redirect',
    'werkzeug.utils.redirect',
    'django.shortcuts.redirect'
]);
const INLINE_TEMPLATE_RENDERERS = new Set([
    'flask.render_template_string'
]);
const HTML_RESPONSE_SINKS = new Set([
    'django.http.HttpResponse',
    'flask.Response',
    'fastapi.responses.HTMLResponse',
    'starlette.responses.HTMLResponse'
]);
const HTML_ESCAPERS = new Set([
    'html.escape',
    'markupsafe.escape',
    'django.utils.html.escape'
]);
const SHELL_QUOTERS = new Set([
    'shlex.quote',
    'pipes.quote'
]);
const PYTHON_NUMERIC_CONVERSIONS = new Set([
    'int',
    'float',
    'builtins.int',
    'builtins.float'
]);
const PYTHON_DECODERS = new Set([
    'urllib.parse.unquote',
    'urllib.parse.unquote_plus',
    'html.unescape'
]);
const PYTHON_PATH_BASENAME = new Set([
    'os.path.basename',
    'posixpath.basename',
    'ntpath.basename'
]);
const DJANGO_VIEW_DECORATORS = new Set([
    'django.views.decorators.http.require_http_methods',
    'django.views.decorators.http.require_GET',
    'django.views.decorators.http.require_POST',
    'django.views.decorators.http.require_safe',
    'django.views.decorators.csrf.csrf_exempt',
    'django.contrib.auth.decorators.login_required'
]);
const HTML_TRUST_BYPASSES = new Set([
    'django.utils.safestring.mark_safe',
    'markupsafe.Markup'
]);

const childrenOf = (node) => {
    const children = [];
    for (let child = node?.firstChild; child; child = child.nextSibling) {
        children.push(child);
    }
    return children;
};

const textOf = (source, node) => node ? source.slice(node.from, node.to) : '';

const walkNodes = (root, visit, { skipFunctions = false } = {}) => {
    const stack = [root];
    while (stack.length) {
        const node = stack.pop();
        if (!node) continue;
        visit(node);
        if (skipFunctions &&
            (node.name === 'FunctionDefinition' || node.name === 'ClassDefinition')) {
            continue;
        }
        const children = childrenOf(node);
        for (let index = children.length - 1; index >= 0; index -= 1) {
            stack.push(children[index]);
        }
    }
};

const lineColumnAt = (source, offset) => {
    const prefix = source.slice(0, offset);
    const line = prefix.split('\n').length;
    const lastNewline = prefix.lastIndexOf('\n');
    return { line, column: offset - lastNewline };
};

const canonicalPath = (expression, aliases) => {
    const path = String(expression || '').trim();
    const first = path.match(/^[A-Za-z_]\w*/)?.[0];
    if (!first) return path;
    const replacement = aliases.get(first);
    return replacement ? `${replacement}${path.slice(first.length)}` : path;
};

const collectImports = (root, source) => {
    const aliases = new Map();
    walkNodes(root, (node) => {
        if (node.name !== 'ImportStatement') return;
        const importText = textOf(source, node);
        const fromMatch = importText.match(/^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+(.+)/);
        if (fromMatch) {
            const moduleName = fromMatch[1];
            for (const entry of fromMatch[2].split(',')) {
                const importedMatch = entry.trim().match(/^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
                if (!importedMatch) continue;
                const imported = importedMatch[1];
                const alias = importedMatch[2] || imported;
                aliases.set(alias || imported, `${moduleName}.${imported}`);
            }
            return;
        }
        const importBody = importText.replace(/^\s*import\s+/, '');
        for (const entry of importBody.split(',')) {
            const importMatch = entry.trim().match(/^([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
            if (!importMatch) continue;
            const importedPath = importMatch[1];
            const alias = importMatch[2] || importedPath.split('.')[0];
            aliases.set(alias, importMatch[2] ? importedPath : importedPath.split('.')[0]);
        }
    });
    return aliases;
};

const sourcePathIn = (expression, requestNames) => {
    const path = expression.replace(/\s+/g, '');
    const requestRootsPattern = [...new Set(['flask.request', ...requestNames])]
        .map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('|');
    const requestPattern = new RegExp(
        `^(?:${requestRootsPattern})\\.(?:args|form|json|values|GET|POST|FILES|data|body|query_params|path_params|headers|cookies|files)`,
        'i'
    );
    const requestMatch = path.match(requestPattern);
    if (requestMatch) return requestMatch[0];
    if (/^(?:os\.)?environ\[/i.test(path)) return path.match(/^(?:os\.)?environ/i)?.[0] || path;
    if (/^sys\.argv(?:\[|\.)/i.test(path)) return 'sys.argv';
    return null;
};

const sourceExpressionFor = (node, aliases, requestNames, source) => {
    const expression = canonicalPath(textOf(source, node), aliases);
    const sourcePath = sourcePathIn(expression, requestNames);
    if (sourcePath) return sourcePath;
    if (node.name !== 'CallExpression') return null;
    const callee = canonicalPath(textOf(source, childrenOf(node)[0]), aliases);
    return callee === 'input' || callee === 'builtins.input' ? `${callee}()` : null;
};

const taintedValueIn = (
    node,
    tainted,
    aliases,
    requestNames,
    source,
    functionSummaries,
    propertySensitiveObjects = new Set()
) => {
    if (!node) return null;
    const stack = [node];
    while (stack.length) {
        const part = stack.pop();
        const sourceExpression = sourceExpressionFor(part, aliases, requestNames, source);
        if (sourceExpression) {
            return {
                source: {
                    expression: sourceExpression,
                    start: part.from,
                    end: part.to
                },
                steps: []
            };
        }
        if (part.name === 'BinaryExpression' || part.name === 'FormatString') {
            const partChildren = childrenOf(part);
            const operandFlows = partChildren
                .map((child) => taintedValueIn(
                    child,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                ))
                .filter(Boolean);
            if (operandFlows.length > 0) {
                const unsanitized = operandFlows.find((f) => !(f.sanitizedContexts?.length > 0));
                if (unsanitized) {
                    return unsanitized;
                }
                let common = operandFlows[0].sanitizedContexts || [];
                for (const f of operandFlows.slice(1)) {
                    const ctxSet = new Set(f.sanitizedContexts || []);
                    common = common.filter((c) => ctxSet.has(c));
                }
                return {
                    ...operandFlows[0],
                    sanitizedContexts: common
                };
            }
            continue;
        }
        if (part.name === 'CallExpression') {
            const parts = childrenOf(part);
            const callee = canonicalPath(textOf(source, parts[0]), aliases);
            const args = argumentNodes(part, source);
            if (PYTHON_DECODERS.has(callee)) {
                const inner = args.find((argument) => argument.name === null)?.node;
                const innerFlow = taintedValueIn(
                    inner,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (innerFlow) {
                    return {
                        ...innerFlow,
                        sanitizedContexts: [],
                        steps: [
                            ...(innerFlow.steps || []),
                            {
                                kind: 'post_sanitization_transform',
                                from: callee,
                                to: 'decoded untrusted value',
                                line: lineColumnAt(source, part.from).line
                            }
                        ]
                    };
                }
            }
            if (PYTHON_NUMERIC_CONVERSIONS.has(callee)) {
                const inner = args.find((argument) => argument.name === null)?.node;
                const innerFlow = taintedValueIn(
                    inner,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (innerFlow) {
                    return {
                        ...innerFlow,
                        sanitizedContexts: [
                            ...new Set([...(innerFlow.sanitizedContexts || []), 'numeric_scalar'])
                        ],
                        steps: [
                            ...(innerFlow.steps || []),
                            {
                                kind: 'sanitizer',
                                from: callee,
                                to: 'numeric scalar',
                                line: lineColumnAt(source, part.from).line
                            }
                        ]
                    };
                }
            }
            if (SHELL_QUOTERS.has(callee)) {
                const inner = args.find((argument) => argument.name === null)?.node;
                const innerFlow = taintedValueIn(
                    inner,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (innerFlow) {
                    return {
                        ...innerFlow,
                        sanitizedContexts: [
                            ...new Set([...(innerFlow.sanitizedContexts || []), 'command'])
                        ],
                        steps: [
                            ...(innerFlow.steps || []),
                            {
                                kind: 'sanitizer',
                                from: callee,
                                to: 'shell-quoted argument',
                                line: lineColumnAt(source, part.from).line
                            }
                        ]
                    };
                }
            }
            if (PYTHON_PATH_BASENAME.has(callee)) {
                const inner = args.find((argument) => argument.name === null)?.node;
                const innerFlow = taintedValueIn(
                    inner,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (innerFlow) {
                    return {
                        ...innerFlow,
                        sanitizedContexts: [
                            ...new Set([...(innerFlow.sanitizedContexts || []), 'file_path'])
                        ],
                        steps: [
                            ...(innerFlow.steps || []),
                            {
                                kind: 'sanitizer',
                                from: callee,
                                to: 'basename path segment',
                                line: lineColumnAt(source, part.from).line
                            }
                        ]
                    };
                }
            }
            if (callee === 'str' || callee === 'builtins.str') {
                const inner = args.find((argument) => argument.name === null)?.node;
                const innerFlow = taintedValueIn(
                    inner,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (innerFlow) return innerFlow;
            }
            if (HTML_ESCAPERS.has(callee)) {
                const quoteArgument = args.find((argument) => argument.name === 'quote');
                const quoteDisabled = quoteArgument &&
                    textOf(source, quoteArgument.node).trim() === 'False';
                if (!quoteDisabled) {
                    const input = args.find((argument) => argument.name === null)?.node ||
                        args.find((argument) => ['s', 'value'].includes(argument.name))?.node;
                    const flow = taintedValueIn(
                        input,
                        tainted,
                        aliases,
                        requestNames,
                        source,
                        functionSummaries,
                        propertySensitiveObjects
                    );
                    if (flow) {
                        return {
                            ...flow,
                            sanitizedContexts: [
                                ...new Set([...(flow.sanitizedContexts || []), 'html'])
                            ],
                            steps: [
                                ...(flow.steps || []),
                                {
                                    kind: 'sanitizer',
                                    from: callee,
                                    to: 'HTML output',
                                    line: lineColumnAt(source, part.from).line
                                }
                            ]
                        };
                    }
                }
            }
            const summary = functionSummaries.get(callee);
            if (summary) {
                const args = argumentNodes(part, source);
                for (const parameter of summary.returnParameters) {
                    const argument = args.find((entry) => entry.name === parameter.name) ||
                        args.filter((entry) => entry.name === null)[parameter.index];
                    const flow = taintedValueIn(
                        argument?.node,
                        tainted,
                        aliases,
                        requestNames,
                        source,
                        functionSummaries,
                        propertySensitiveObjects
                    );
                    if (!flow) continue;
                    return {
                        source: flow.source,
                        sanitizedContexts: flow.sanitizedContexts || [],
                        steps: [
                            ...(flow.steps || []),
                            {
                                kind: summary.crossFile
                                    ? 'cross_file_function_return'
                                    : 'function_return',
                                from: summary.name,
                                to: 'call result',
                                line: lineColumnAt(source, part.from).line,
                                ...(summary.crossFile
                                    ? {
                                        fromModule: summary.fromModule,
                                        toModule: summary.toModule
                                    }
                                    : {})
                            }
                        ]
                    };
                }
                for (const property of summary.returnProperties) {
                    const argument = args.find((entry) => entry.name === property.name) ||
                        args.filter((entry) => entry.name === null)[property.index];
                    if (argument?.node?.name !== 'VariableName') continue;
                    const argumentName = canonicalPath(textOf(source, argument.node), aliases);
                    const flow = tainted.get(
                        `${argumentName}[${JSON.stringify(property.key)}]`
                    );
                    if (!flow) continue;
                    return {
                        source: flow.source,
                        sanitizedContexts: flow.sanitizedContexts || [],
                        steps: [
                            ...(flow.steps || []),
                            {
                                kind: summary.crossFile
                                    ? 'cross_file_function_return'
                                    : 'function_return',
                                from: callee,
                                to: 'call result',
                                line: lineColumnAt(source, part.from).line,
                                ...(summary.crossFile
                                    ? {
                                        fromModule: summary.fromModule,
                                        toModule: summary.toModule
                                    }
                                    : {})
                            }
                        ]
                    };
                }
                continue;
            }
        }
        const name = part.name === 'VariableName'
            ? canonicalPath(textOf(source, part), aliases)
            : null;
        const path = part.name === 'MemberExpression'
            ? canonicalPath(textOf(source, part), aliases)
            : null;
        const property = propertyAccessFor(part, aliases, source);
        const flow = (name && tainted.get(name)) ||
            (property && tainted.get(property.path)) ||
            (path && tainted.get(path));
        if (flow) return flow;
        if (property && propertySensitiveObjects.has(property.base)) {
            const unknownPropertyFlow = tainted.get(`${property.base}[*]`);
            if (unknownPropertyFlow) return unknownPropertyFlow;
        }
        if (property && propertySensitiveObjects.has(property.base)) continue;
        if (part.name === 'MemberExpression') {
            const parts = childrenOf(part);
            const baseNode = parts[0];
            const subscript = parts.find((child) => child.name === 'Subscript');
            if (baseNode?.name === 'VariableName' &&
                subscript &&
                !property &&
                propertySensitiveObjects.has(canonicalPath(textOf(source, baseNode), aliases))) {
                const base = canonicalPath(textOf(source, baseNode), aliases);
                for (const [propertyPath, propertyFlow] of tainted) {
                    if (propertyPath.startsWith(`${base}[`)) return propertyFlow;
                }
                continue;
            }
        }
        const children = childrenOf(part);
        for (let index = children.length - 1; index >= 0; index -= 1) {
            stack.push(children[index]);
        }
    }
    return null;
};

const argumentNodes = (callNode, source) => {
    const args = childrenOf(callNode).find((child) => child.name === 'ArgList');
    if (!args) return [];
    const groups = [];
    let group = [];
    const flush = () => {
        if (!group.length) return;
        const assignmentIndex = group.findIndex((part) => part.name === 'AssignOp');
        if (assignmentIndex > 0) {
            groups.push({
                name: textOf(source, group[0]),
                node: group[assignmentIndex + 1]
            });
        } else {
            groups.push({ name: null, node: group[0] });
        }
        group = [];
    };
    for (const child of childrenOf(args)) {
        if (child.name === ',' || child.name === '(' || child.name === ')') {
            if (child.name === ',') flush();
        } else {
            group.push(child);
        }
    }
    flush();
    return groups;
};

const pickleUnpicklerConstructorFor = (callNode, aliases, source) => {
    const targetParts = childrenOf(childrenOf(callNode)[0]);
    const constructor = targetParts.find((part) => part.name === 'CallExpression');
    const method = targetParts.find((part) => part.name === 'PropertyName');
    if (textOf(source, method) !== 'load' ||
        canonicalPath(
            textOf(source, childrenOf(constructor)[0]),
            aliases
        ) !== 'pickle.Unpickler') {
        return null;
    }
    return constructor;
};

const hasExplicitPlainTextResponseType = (callNode, callee, source) => {
    if (!['django.http.HttpResponse', 'flask.Response'].includes(callee)) return false;
    const args = argumentNodes(callNode, source);
    const keywordType = args.find((argument) =>
        ['content_type', 'mimetype'].includes(argument.name) &&
        /^(['"])text\/plain(?:\s*;\s*[^'"]*)?\1$/i.test(
            textOf(source, argument.node).trim()
        ));
    if (keywordType) return true;
    if (callee !== 'django.http.HttpResponse') return false;
    const positional = args.filter((argument) => argument.name === null);
    return /^(['"])text\/plain(?:\s*;\s*[^'"]*)?\1$/i.test(
        textOf(source, positional[1]?.node).trim()
    );
};

const getSink = (
    callNode,
    aliases,
    tainted,
    requestNames,
    source,
    functionSummaries,
    pathObjects,
    propertySensitiveObjects
) => {
    const parts = childrenOf(callNode);
    const callee = canonicalPath(textOf(source, parts[0]), aliases);
    const args = argumentNodes(callNode, source);
    const positionalArguments = args.filter((argument) => argument.name === null);
    const firstArgument = positionalArguments[0]?.node ||
        args.find((argument) => ['sql', 'query', 'statement', 'where', 'command', 'cmd', 'args', 'source', 'code', 'stream', 'data', 'value', 'url', 'path', 'file', 'filename', 'target', 'content', 'html', 'response']
            .includes(argument.name))?.node;
    const unpicklerConstructor = pickleUnpicklerConstructorFor(callNode, aliases, source);
    const isPickleUnpicklerLoad = Boolean(unpicklerConstructor);
    const isNetworkRequest = NETWORK_REQUEST_METHODS.has(callee);
    const requestTargetArgument = callee === 'requests.request' || callee === 'httpx.request'
        ? args.find((argument) => argument.name === 'url')?.node || positionalArguments[1]?.node
        : firstArgument;
    const flowArgument = isNetworkRequest ? requestTargetArgument : firstArgument;
    const getFlow = (argument) => taintedValueIn(
        argument,
        tainted,
        aliases,
        requestNames,
        source,
        functionSummaries,
        propertySensitiveObjects
    );
    let flow = getFlow(flowArgument);
    if (!flow && isPickleUnpicklerLoad) {
        const constructorArguments = argumentNodes(unpicklerConstructor, source);
        const unpicklerInput = constructorArguments.find((argument) =>
            argument.name === null
        )?.node || constructorArguments.find((argument) =>
            argument.name === 'file'
        )?.node;
        flow = getFlow(unpicklerInput);
    }
    const pathIndexes = PATH_SINK_ARGUMENTS.get(callee);
    if (!flow && pathIndexes) {
        const pathArguments = [
            ...pathIndexes.map((index) => positionalArguments[index]?.node),
            ...args
                .filter((argument) =>
                    ['path', 'file', 'filename', 'src', 'dst', 'source', 'destination']
                        .includes(argument.name)
                )
                .map((argument) => argument.node)
        ];
        for (const argument of pathArguments) {
            flow = getFlow(argument);
            if (flow) break;
        }
    }
    const pathMethodReceiver = callee.match(
        /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/
    );
    const isPathObjectSink = pathMethodReceiver &&
        PATH_OBJECT_METHODS.has(pathMethodReceiver[2]) &&
        pathObjects.has(pathMethodReceiver[1]);
    if (!flow && isPathObjectSink) {
        flow = tainted.get(pathMethodReceiver[1]) || null;
    }
    if (!flow) return null;

    const member = callee.split('.').pop();
    const receiver = callee.slice(0, -(member.length + 1));
    if (HTML_TRUST_BYPASSES.has(callee)) {
        if (flow.sanitizedContexts?.includes('html')) return null;
        return {
            checkId: 'unsafe_html_output_pattern_search',
            ruleId: 'LUM-XSS-002',
            severity: 'Medium',
            title: 'Untrusted data is marked as safe HTML',
            description: 'Untrusted data reaches an API that disables normal HTML escaping, allowing it to be interpreted as markup if rendered.',
            remediation: 'Do not mark untrusted values as safe; preserve template auto-escaping or apply context-aware HTML escaping first.',
            cwe: ['CWE-79'],
            flow,
            sinkExpression: callee
        };
    }
    if (HTML_RESPONSE_SINKS.has(callee)) {
        if (hasExplicitPlainTextResponseType(callNode, callee, source) ||
            flow.sanitizedContexts?.includes('html')) return null;
        return {
            checkId: 'unsafe_html_output_pattern_search',
            ruleId: 'LUM-XSS-001',
            severity: 'High',
            title: 'Untrusted data reaches an unescaped HTML response',
            description: 'Untrusted input reaches a response API that emits content as HTML without template auto-escaping.',
            remediation: 'Use an auto-escaping template or context-aware HTML encoding before constructing a response.',
            cwe: ['CWE-79'],
            flow,
            sinkExpression: callee
        };
    }
    if ((['execute', 'executemany'].includes(member) &&
        /(?:^|\.)(?:cursor|db|conn|connection|session|engine)(?:\.|$)/i.test(receiver)) ||
        (['raw', 'extra'].includes(member) && /(?:^|\.)objects(?:\.|$)/i.test(receiver))) {
        if (flow.sanitizedContexts?.includes('numeric_scalar') ||
            flow.sanitizedContexts?.includes('sql') ||
            flow.sanitizedContexts?.includes('allowlist_literal')) return null;
        return {
            checkId: 'sql_injection_pattern_search',
            ruleId: 'LUM-INJ-001',
            severity: 'High',
            title: 'Potential SQL injection through Python data flow',
            description: 'Untrusted Python input reaches the SQL statement argument of a database execution call.',
            remediation: 'Use parameterized queries and pass untrusted values separately from the SQL statement.',
            cwe: ['CWE-89'],
            flow,
            sinkExpression: callee
        };
    }
    if ((callee === 'os.system' || callee === 'os.popen') ||
        (/^subprocess\.(?:run|call|Popen|check_call|check_output)$/.test(callee) &&
            /\bshell\s*=\s*True\b/.test(source.slice(callNode.from, callNode.to)))) {
        if (flow.sanitizedContexts?.includes('command') ||
            flow.sanitizedContexts?.includes('numeric_scalar') ||
            flow.sanitizedContexts?.includes('allowlist_literal')) return null;
        return {
            checkId: 'os_command_injection_pattern_search',
            ruleId: 'LUM-INJ-002',
            severity: 'High',
            title: 'Potential command injection through Python data flow',
            description: 'Untrusted Python input reaches a shell-based command execution call.',
            remediation: 'Avoid shell execution; pass a fixed executable and validated arguments as a list.',
            cwe: ['CWE-78'],
            flow,
            sinkExpression: callee
        };
    }
    if (pathIndexes || isPathObjectSink) {
        if (flow.sanitizedContexts?.includes('file_path') ||
            flow.sanitizedContexts?.includes('allowlist_literal')) return null;
        return {
            checkId: 'path_traversal_pattern_search',
            ruleId: 'LUM-PTH-001',
            severity: 'Medium',
            title: 'Untrusted data reaches a Python filesystem path',
            description: 'Untrusted input reaches a Python filesystem path argument. Without a verified containment check, the resolved path may escape its intended directory.',
            remediation: 'Resolve paths against a fixed base directory and verify the final path remains within that directory before filesystem access.',
            cwe: ['CWE-22'],
            flow,
            sinkExpression: callee
        };
    }
    if (isNetworkRequest) {
        return {
            checkId: 'ssrf_pattern_search',
            ruleId: 'LUM-SSRF-001',
            severity: 'High',
            title: 'Request-controlled URL reaches a Python network client',
            description: 'Untrusted input reaches a Python network request target. The destination may be attacker-controlled unless hosts and resolved addresses are constrained.',
            remediation: 'Use an allowlist of permitted hosts, reject loopback and private address ranges after DNS resolution, and revalidate every redirect target.',
            cwe: ['CWE-918'],
            flow,
            sinkExpression: callee
        };
    }
    if (REDIRECT_HELPERS.has(callee)) {
        if (flow.sanitizedContexts?.includes('redirect_contained') ||
            flow.sanitizedContexts?.includes('allowlist_literal')) return null;
        return {
            checkId: 'insecure_redirect_pattern_search',
            ruleId: 'LUM-REDIR-001',
            severity: 'Medium',
            title: 'Request-controlled destination reaches a redirect helper',
            description: 'Untrusted input reaches a redirect destination. Without an explicit same-origin or trusted-host check, the redirect may send users to an untrusted site.',
            remediation: 'Allowlist trusted redirect destinations or restrict redirects to validated same-origin relative paths.',
            cwe: ['CWE-601'],
            flow,
            sinkExpression: callee
        };
    }
    if (INLINE_TEMPLATE_RENDERERS.has(callee)) {
        return {
            checkId: 'server_side_template_injection_pattern_search',
            ruleId: 'LUM-TPL-001',
            severity: 'High',
            title: 'Untrusted input reaches a server-side template source',
            description: 'Untrusted input reaches a Flask inline template renderer, where template expressions may be evaluated.',
            remediation: 'Render trusted template files with render_template and pass untrusted values as template context data.',
            cwe: ['CWE-1336'],
            flow,
            sinkExpression: callee
        };
    }
    if (callee === 'jinja2.Template') {
        return {
            checkId: 'server_side_template_injection_pattern_search',
            ruleId: 'LUM-TPL-001',
            severity: 'High',
            title: 'Untrusted input reaches a server-side template source',
            description: 'Untrusted input reaches a Jinja template constructor, where template expressions may be evaluated.',
            remediation: 'Construct templates only from trusted source text and pass untrusted values as template context data.',
            cwe: ['CWE-1336'],
            flow,
            sinkExpression: callee
        };
    }
    if (callee === 'eval' || callee === 'exec' || callee === 'builtins.eval' || callee === 'builtins.exec') {
        return {
            checkId: 'dynamic_code_execution_pattern_search',
            ruleId: 'LUM-DYN-001',
            severity: 'High',
            title: 'Potential dynamic code execution through Python data flow',
            description: 'Untrusted Python input reaches eval or exec.',
            remediation: 'Avoid evaluating input as code; use a constrained parser or explicit operation mapping.',
            cwe: ['CWE-95'],
            flow,
            sinkExpression: callee
        };
    }
    if (['pickle.load', 'pickle.loads', 'marshal.load', 'marshal.loads'].includes(callee) ||
        isPickleUnpicklerLoad) {
        return {
            checkId: 'unsafe_deserialization_pattern_search',
            ruleId: 'LUM-DES-001',
            severity: 'High',
            title: 'Unsafe deserialization of untrusted Python data',
            description: 'Untrusted Python input reaches a deserializer that can construct executable objects.',
            remediation: 'Do not deserialize untrusted pickle or marshal data; use a constrained data format.',
            cwe: ['CWE-502'],
            flow,
            sinkExpression: callee
        };
    }
    if (callee === 'yaml.unsafe_load' ||
        (callee === 'yaml.load' &&
            /\b(?:Loader\s*=\s*(?:yaml\.)?(?:UnsafeLoader|Loader)|UnsafeLoader)\b/.test(
                source.slice(callNode.from, callNode.to)
            ))) {
        return {
            checkId: 'unsafe_deserialization_pattern_search',
            ruleId: 'LUM-DES-002',
            severity: 'High',
            title: 'Unsafe YAML deserialization of untrusted Python data',
            description: 'Untrusted Python input reaches YAML loading with an unsafe loader.',
            remediation: 'Use yaml.safe_load and validate the resulting data against an expected schema.',
            cwe: ['CWE-502'],
            flow,
            sinkExpression: callee
        };
    }
    return null;
};

const isModeledFlowCall = (callNode, aliases, source) => {
    const callee = canonicalPath(textOf(source, childrenOf(callNode)[0]), aliases);
    if (hasExplicitPlainTextResponseType(callNode, callee, source)) return true;
    if (HTML_ESCAPERS.has(callee) ||
        SHELL_QUOTERS.has(callee) ||
        PYTHON_NUMERIC_CONVERSIONS.has(callee) ||
        PYTHON_DECODERS.has(callee) ||
        PYTHON_PATH_BASENAME.has(callee) ||
        callee === 'str' ||
        callee === 'builtins.str' ||
        HTML_RESPONSE_SINKS.has(callee) ||
        HTML_TRUST_BYPASSES.has(callee)) return true;
    if (callee === 'pathlib.Path') return true;
    if (/(?:^|\.)(?:cursor|db|conn|connection|session|engine)\.(?:execute|executemany)$/.test(callee)) {
        return true;
    }
    if (/^subprocess\.(?:run|call|Popen|check_call|check_output)$/.test(callee) &&
        !/\bshell\s*=\s*True\b/.test(source.slice(callNode.from, callNode.to))) {
        return true;
    }
    return [
        'yaml.safe_load',
        'json.loads',
        'pickle.dumps',
        'marshal.dumps',
        'flask.render_template'
    ].includes(callee);
};

const targetNames = (node, aliases, source) => {
    if (!node) return [];
    if (node.name === 'MemberExpression') {
        const property = propertyAccessFor(node, aliases, source);
        return [property?.path || canonicalPath(textOf(source, node), aliases)];
    }
    const names = new Set();
    walkNodes(node, (part) => {
        if (part.name === 'VariableName') {
            names.add(canonicalPath(textOf(source, part), aliases));
        }
    });
    return [...names];
};

const assignmentParts = (node) => {
    const parts = childrenOf(node);
    const operatorIndex = parts.findIndex((part) =>
        part.name === 'AssignOp' || part.name === 'AugAssignOp'
    );
    if (operatorIndex >= 0) {
        return {
            targets: parts.slice(0, operatorIndex),
            values: parts.slice(operatorIndex + 1)
        };
    }
    if (node.name === 'AugAssignStatement') {
        return { targets: parts.slice(0, 1), values: parts.slice(2) };
    }
    return null;
};

const isCollectionExpression = (node) =>
    node?.name === 'TupleExpression' ||
    node?.name === 'ListExpression' ||
    node?.name === 'ArrayExpression';

const collectionElements = (node) => {
    if (!isCollectionExpression(node)) return [node];
    return childrenOf(node)
        .filter((part) => !['(', ')', '[', ']', ','].includes(part.name))
        .flatMap(collectionElements);
};

const staticStringValue = (node, source) => {
    if (node?.name !== 'String') return null;
    const match = textOf(source, node).match(/^(['"])([^\\]*)\1$/);
    return match ? match[2] : null;
};

const staticIntegerValue = (node, source) => {
    if (node?.name !== 'Number') return null;
    const raw = textOf(source, node);
    if (!/^(?:0|[1-9]\d*)$/.test(raw)) return null;
    const value = Number(raw);
    return Number.isSafeInteger(value) ? value : null;
};

const dictionaryEntries = (node, source) => {
    if (node?.name !== 'DictionaryExpression') return null;
    const parts = childrenOf(node).filter((part) =>
        !['{', '}', ','].includes(part.name)
    );
    if (parts.length % 3 !== 0) return null;
    const entries = [];
    for (let index = 0; index < parts.length; index += 3) {
        const key = staticStringValue(parts[index], source);
        if (key === null || parts[index + 1].name !== ':' || !parts[index + 2]) {
            return null;
        }
        entries.push({ key, value: parts[index + 2] });
    }
    return entries;
};

const sequenceEntries = (node) => {
    if (!isCollectionExpression(node) ||
        !['TupleExpression', 'ListExpression', 'ArrayExpression'].includes(node.name)) return null;
    const elements = childrenOf(node).filter((part) =>
        !['(', ')', '[', ']', ','].includes(part.name)
    );
    if (elements.some((part) =>
        ['ComprehensionExpression', 'StarredExpression'].includes(part.name)
    )) return null;
    return elements.map((value, key) => ({ key, value }));
};

const propertyAccessFor = (node, aliases, source) => {
    if (node?.name !== 'MemberExpression') return null;
    const parts = childrenOf(node);
    const baseNode = parts[0];
    const subscript = parts.find((part) => part.name === 'Subscript');
    const keyNode = childrenOf(subscript).find((part) =>
        ['String', 'Number'].includes(part.name)
    );
    const key = keyNode?.name === 'String'
        ? staticStringValue(keyNode, source)
        : staticIntegerValue(keyNode, source);
    if (baseNode?.name !== 'VariableName' || key === null) return null;
    const base = canonicalPath(textOf(source, baseNode), aliases);
    return { base, key, path: `${base}[${JSON.stringify(key)}]` };
};

const objectAccessFor = (node, aliases, source) => {
    if (node?.name !== 'MemberExpression') return null;
    const parts = childrenOf(node);
    const baseNode = parts[0];
    if (baseNode?.name !== 'VariableName' ||
        !parts.some((part) => part.name === 'Subscript')) return null;
    return {
        base: canonicalPath(textOf(source, baseNode), aliases),
        property: propertyAccessFor(node, aliases, source)
    };
};

const functionParameterSources = (functionNode, source, aliases) => {
    const params = childrenOf(functionNode).find((part) => part.name === 'ParamList');
    if (!params) return new Set();
    const sources = new Set();
    const parameters = textOf(source, params);
    const requestTypes = new Set([
        'django.http.HttpRequest',
        'django.core.handlers.wsgi.WSGIRequest',
        'fastapi.Request',
        'starlette.requests.Request',
        'werkzeug.wrappers.Request'
    ]);
    const typedParameter = /(?:^|[,(])\s*([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/g;
    let typedMatch;
    while ((typedMatch = typedParameter.exec(parameters)) !== null) {
        if (requestTypes.has(canonicalPath(typedMatch[2], aliases))) {
            sources.add(typedMatch[1]);
        }
    }
    const wrappedTypedParameter = /(?:^|[,(])\s*([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\[([^\]]+)\]/g;
    const requestTypeWrappers = new Set([
        'typing.Optional',
        'typing.Union',
        'typing_extensions.Optional',
        'typing_extensions.Union'
    ]);
    let wrappedMatch;
    while ((wrappedMatch = wrappedTypedParameter.exec(parameters)) !== null) {
        if (!requestTypeWrappers.has(canonicalPath(wrappedMatch[2], aliases))) continue;
        const innerTypes = wrappedMatch[3].match(/[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*/g) || [];
        if (innerTypes.some((type) =>
            requestTypes.has(canonicalPath(type, aliases))
        )) {
            sources.add(wrappedMatch[1]);
        }
    }
    const annotatedParameter = /(?:^|[,(])\s*([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\[\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*,/g;
    let annotatedMatch;
    while ((annotatedMatch = annotatedParameter.exec(parameters)) !== null) {
        const annotation = canonicalPath(annotatedMatch[2], aliases);
        const requestType = canonicalPath(annotatedMatch[3], aliases);
        if (['typing.Annotated', 'typing_extensions.Annotated'].includes(annotation) &&
            requestTypes.has(requestType)) {
            sources.add(annotatedMatch[1]);
        }
    }
    const fastApiParameter = /(?:^|[,(])\s*([A-Za-z_]\w*)\s*(?::[^,=]+)?\s*=\s*([A-Za-z_]\w*)\s*\(/g;
    const fastApiAnnotations = new Set([
      'fastapi.Query',
      'fastapi.Body',
      'fastapi.Path',
      'fastapi.Header',
      'fastapi.Cookie',
      'fastapi.Form',
      'fastapi.File'
    ]);
    let match;
    while ((match = fastApiParameter.exec(parameters)) !== null) {
      if (fastApiAnnotations.has(canonicalPath(match[2], aliases))) {
        sources.add(match[1]);
      }
    }
    return sources;
};

const functionDecoratorMetadata = (functionNode, source, aliases, classNode = null) => {
    const metadata = {
        requestNames: new Set(),
        routeParams: new Map(),
        isFlaskBeforeRequest: false,
        isFlaskRoute: false
    };
    const flaskImported = [...aliases.values()].some((val) =>
        val === 'flask' || val.startsWith('flask.')
    );
    const djangoImported = [...aliases.values()].some((val) =>
        val === 'django' || val.startsWith('django.')
    );
    const paramNode = childrenOf(functionNode).find((part) => part.name === 'ParamList');
    const paramNames = paramNode
        ? childrenOf(paramNode)
            .filter((part) => part.name === 'VariableName')
            .map((part) => textOf(source, part))
        : [];
    const nonSelfParams = paramNames.filter((p) => p !== 'self' && p !== 'cls');

    const parent = functionNode.parent;
    if (parent?.name === 'DecoratedStatement') {
        const decorators = childrenOf(parent).filter((c) => c.name === 'Decorator');
        for (const dec of decorators) {
            const decText = textOf(source, dec).trim();
            const flaskRouteMatch = flaskImported && decText.match(/^@\s*[A-Za-z_]\w*\.(route|get|post|put|patch|delete)\s*\(([\s\S]*)\)$/i);
            if (flaskRouteMatch) {
                metadata.isFlaskRoute = true;
                const argsText = flaskRouteMatch[2];
                const paramRegex = /<(?:([A-Za-z_]\w*):)?([A-Za-z_]\w*)>/g;
                let pm;
                while ((pm = paramRegex.exec(argsText)) !== null) {
                    const converter = (pm[1] || 'string').toLowerCase();
                    const pName = pm[2];
                    if (paramNames.includes(pName)) {
                        metadata.routeParams.set(
                            pName,
                            converter === 'int' || converter === 'float' ? ['numeric_scalar'] : []
                        );
                    }
                }
            }
            if (flaskImported && /^@\s*[A-Za-z_]\w*\.before_request(?:\s*\(\s*\))?\s*$/.test(decText)) {
                metadata.isFlaskBeforeRequest = true;
            }
            const decCalleeMatch = decText.match(/^@\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/);
            if (decCalleeMatch && djangoImported) {
                const decCallee = canonicalPath(decCalleeMatch[1], aliases);
                if (DJANGO_VIEW_DECORATORS.has(decCallee) && nonSelfParams[0]) {
                    metadata.requestNames.add(nonSelfParams[0]);
                }
            }
        }
    }

    if (djangoImported && classNode) {
        const classHeader = source.slice(classNode.from, childrenOf(classNode).find((c) => c.name === 'Body')?.from || classNode.to);
        const fnName = textOf(source, childrenOf(functionNode).find((c) => c.name === 'VariableName'));
        if (/\b(?:View|APIView|TemplateView|DetailView|ListView|CreateView|UpdateView|DeleteView)\b/.test(classHeader) &&
            ['get', 'post', 'put', 'patch', 'delete', 'head', 'dispatch'].includes(fnName) &&
            nonSelfParams[0]) {
            metadata.requestNames.add(nonSelfParams[0]);
        }
    }

    return metadata;
};

const guardFactForPythonIf = (ifNode, source, aliases) => {
    const parts = childrenOf(ifNode);
    const bodies = parts.filter((part) => part.name === 'Body');
    if (bodies.length !== 1) return null;
    const hasElse = parts.some((part) => part.name === 'else' || part.name === 'elif');
    if (hasElse) return null;
    const bodyStmts = childrenOf(bodies[0]).filter((p) =>
        ![':', 'Newline', 'LineComment'].includes(p.name)
    );
    if (bodyStmts.length === 0) return null;
    const lastStmt = bodyStmts[bodyStmts.length - 1];
    if (!['ReturnStatement', 'RaiseStatement'].includes(lastStmt.name)) return null;

    const condNode = parts[1];
    const condText = textOf(source, condNode).trim();
    const numGuard = condText.match(/^not\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.(?:isdigit|isnumeric)\(\s*\)$/);
    if (numGuard) {
        return {
            target: canonicalPath(numGuard[1], aliases),
            context: 'numeric_scalar',
            description: `${numGuard[1]}.isdigit()`
        };
    }
    const allowlistGuard = condText.match(/^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+not\s+in\s+(?:\{[^}]+\}|\([^)]+\)|\[[^\]]+\]|[A-Z_][A-Z0-9_]*)$/);
    if (allowlistGuard) {
        return {
            target: canonicalPath(allowlistGuard[1], aliases),
            context: 'allowlist_literal',
            description: `${allowlistGuard[1]} allowlist check`
        };
    }
    const pathPrefixGuard = condText.match(/^not\s+([A-Za-z_]\w*)\.startswith\(\s*(?:os\.path\.join\(\s*[^,]+,\s*['"]['"]\s*\)|[A-Za-z_]\w*\s*\+\s*(?:os\.sep|['"][\\/]['"]))\s*\)$/);
    if (pathPrefixGuard) {
        return {
            target: canonicalPath(pathPrefixGuard[1], aliases),
            context: 'file_path',
            description: 'path prefix containment check'
        };
    }
    const commonPathGuard = condText.match(/^os\.path\.commonpath\(\s*\[\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\]\s*\)\s*!=\s*([A-Za-z_]\w*)$/);
    if (commonPathGuard && commonPathGuard[1] === commonPathGuard[3]) {
        return {
            target: canonicalPath(commonPathGuard[2], aliases),
            context: 'file_path',
            description: 'os.path.commonpath containment check'
        };
    }
    return null;
};

const functionReturnSummaries = (root, source, aliases) => {
    const definitions = new Map();
    const duplicates = new Set();
    for (const node of childrenOf(root)) {
        if (node.name !== 'FunctionDefinition') continue;
        const parts = childrenOf(node);
        const name = textOf(source, parts.find((part) => part.name === 'VariableName'));
        const params = parts.find((part) => part.name === 'ParamList');
        const body = parts.find((part) => part.name === 'Body');
        if (!name || !params || !body) continue;
        if (definitions.has(name)) {
            duplicates.add(name);
            continue;
        }

        const parameterNodes = childrenOf(params);
        if (parameterNodes.some((part) =>
            !['(', ')', ',', 'VariableName'].includes(part.name)
        )) continue;
        const parameterNames = parameterNodes
            .filter((part) => part.name === 'VariableName')
            .map((part) => textOf(source, part));
        const returnedNames = new Set();
        const returnedProperties = new Map();
        const localSources = new Map(parameterNames.map((parameterName) => [
            parameterName,
            { kind: 'parameter', name: parameterName }
        ]));
        const statementsIn = (statementBody) => childrenOf(statementBody).filter((part) =>
            ![':', 'Newline', 'LineComment'].includes(part.name)
        );
        const summarizeReturn = (statement) => {
            const expression = childrenOf(statement).slice(1);
            if (expression.length === 1) {
                const value = expression[0];
                if (value.name === 'VariableName') {
                    const valueName = textOf(source, value);
                    const localSource = localSources.get(valueName);
                    if (localSource?.kind === 'parameter') {
                        returnedNames.add(localSource.name);
                        return true;
                    }
                    if (localSource?.kind === 'property') {
                        returnedProperties.set(
                            `${localSource.name}\u0000${localSource.key}`,
                            localSource
                        );
                        return true;
                    }
                    if (localSource?.kind === 'constant') return true;
                    return false;
                }
                const property = propertyAccessFor(value, aliases, source);
                const propertySource = property && localSources.get(property.base);
                if (propertySource?.kind === 'parameter') {
                    const returnedProperty = {
                        name: propertySource.name,
                        key: property.key
                    };
                    returnedProperties.set(
                        `${returnedProperty.name}\u0000${returnedProperty.key}`,
                        returnedProperty
                    );
                    return true;
                }
            }
            let supported = true;
            for (const part of expression) {
                walkNodes(part, (nested) => {
                    if (nested.name === 'CallExpression' ||
                        nested.name === 'FunctionDefinition' ||
                        nested.name === 'ClassDefinition') {
                        supported = false;
                    }
                    if (nested.name !== 'VariableName') return;
                    const identifier = textOf(source, nested);
                    if (!['None', 'True', 'False'].includes(identifier)) {
                        supported = false;
                    }
                });
            }
            return supported;
        };
        const summarizeStatements = (statements, allowAssignments = true) => {
            for (const statement of statements) {
                if (statement.name === 'PassStatement') continue;
                if (statement.name === 'ReturnStatement') {
                    if (!summarizeReturn(statement)) return false;
                    continue;
                }
                if (statement.name === 'AssignStatement' && allowAssignments) {
                    const assignment = assignmentParts(statement);
                    if (!assignment ||
                        assignment.targets.length !== 1 ||
                        assignment.values.length !== 1 ||
                        assignment.targets[0].name !== 'VariableName') return false;
                    const targetName = textOf(source, assignment.targets[0]);
                    const value = assignment.values[0];
                    if (value.name === 'VariableName') {
                        localSources.set(
                            targetName,
                            localSources.get(textOf(source, value)) || { kind: 'unknown' }
                        );
                        continue;
                    }
                    const property = propertyAccessFor(value, aliases, source);
                    const propertySource = property && localSources.get(property.base);
                    if (propertySource?.kind === 'parameter') {
                        localSources.set(targetName, {
                            kind: 'property',
                            name: propertySource.name,
                            key: property.key
                        });
                        continue;
                    }
                    if (['String', 'Number', 'Boolean', 'None'].includes(value.name)) {
                        localSources.set(targetName, { kind: 'constant' });
                        continue;
                    }
                    localSources.set(targetName, { kind: 'unknown' });
                    continue;
                }
                if (statement.name === 'MatchStatement') {
                    const matchBody = childrenOf(statement).find((part) =>
                        part.name === 'MatchBody'
                    );
                    const clauses = childrenOf(matchBody).filter((part) =>
                        part.name === 'MatchClause'
                    );
                    if (!clauses.length) return false;
                    for (const clause of clauses) {
                        const clauseParts = childrenOf(clause);
                        if (clauseParts.some((part) => part.name === 'Guard')) return false;
                        const branchBody = clauseParts.find((part) => part.name === 'Body');
                        if (!branchBody ||
                            !summarizeStatements(statementsIn(branchBody), false)) return false;
                    }
                    continue;
                }
                if (statement.name !== 'IfStatement') return false;
                const parts = childrenOf(statement);
                if (parts.some((part) => part.name === 'elif')) return false;
                const condition = parts[1];
                const bodies = parts.filter((part) => part.name === 'Body');
                if (!bodies.length) return false;
                const hasElse = parts.some((part) => part.name === 'else');
                const value = condition?.name === 'Boolean'
                    ? textOf(source, condition).trim()
                    : null;
                const reachableBodies = value === 'True'
                    ? [bodies[0]]
                    : value === 'False'
                        ? hasElse ? [bodies[1]] : []
                        : bodies;
                for (const branchBody of reachableBodies) {
                    if (!branchBody ||
                        !summarizeStatements(statementsIn(branchBody), false)) return false;
                }
            }
            return true;
        };
        const supported = summarizeStatements(statementsIn(body));
        if (!supported) continue;
        definitions.set(name, {
            name,
            returnParameters: parameterNames
                .map((parameter, index) => ({ name: parameter, index }))
                .filter((parameter) => returnedNames.has(parameter.name)),
            returnProperties: [...returnedProperties.values()].map(({ name, key }) => ({
                name,
                index: parameterNames.indexOf(name),
                key
            }))
        });
    }

    for (const name of duplicates) definitions.delete(name);
    return definitions;
};

const localFunctionDefinitions = (root, source) => {
    const definitions = new Map();
    const duplicates = new Set();
    const addDefinition = (node, key, className = null) => {
        const parts = childrenOf(node);
        const name = textOf(source, parts.find((part) => part.name === 'VariableName'));
        const params = parts.find((part) => part.name === 'ParamList');
        const body = parts.find((part) => part.name === 'Body');
        if (!name || !params || !body) return;

        const parameterNodes = childrenOf(params);
        if (parameterNodes.some((part) =>
            !['(', ')', ',', 'VariableName'].includes(part.name)
        )) return;
        if (definitions.has(key)) {
            duplicates.add(key);
            return;
        }
        definitions.set(key, {
            name,
            className,
            body,
            parameterNames: parameterNodes
                .filter((part) => part.name === 'VariableName')
                .map((part) => textOf(source, part))
        });
    };
    for (const node of childrenOf(root)) {
        if (node.name === 'FunctionDefinition') {
            const name = textOf(
                source,
                childrenOf(node).find((part) => part.name === 'VariableName')
            );
            addDefinition(node, name);
            continue;
        }
        if (node.name !== 'ClassDefinition') continue;
        const classParts = childrenOf(node);
        const className = textOf(
            source,
            classParts.find((part) => part.name === 'VariableName')
        );
        const body = classParts.find((part) => part.name === 'Body');
        if (!className || !body) continue;
        for (const method of childrenOf(body)) {
            if (method.name !== 'FunctionDefinition') continue;
            const methodName = textOf(
                source,
                childrenOf(method).find((part) => part.name === 'VariableName')
            );
            addDefinition(method, `${className}.${methodName}`, className);
        }
    }

    for (const key of duplicates) definitions.delete(key);
    return definitions;
};

const weakCryptographyFindings = (root, source, aliases) => {
    const findings = [];
    const legacyCiphers = new Map([
        ['Crypto.Cipher.DES.new', 'DES'],
        ['Crypto.Cipher.ARC2.new', 'RC2'],
        ['Crypto.Cipher.ARC4.new', 'RC4'],
        ['Crypto.Cipher.Blowfish.new', 'Blowfish'],
        ['Cryptodome.Cipher.DES.new', 'DES'],
        ['Cryptodome.Cipher.ARC2.new', 'RC2'],
        ['Cryptodome.Cipher.ARC4.new', 'RC4'],
        ['Cryptodome.Cipher.Blowfish.new', 'Blowfish']
    ]);
    const scopes = [root];
    walkNodes(root, (node) => {
        if (node !== root &&
            (node.name === 'FunctionDefinition' || node.name === 'ClassDefinition')) {
            scopes.push(node);
        }
    });
    const localBindingsByScope = new WeakMap();
    const localBindings = (scope) => {
        if (localBindingsByScope.has(scope)) return localBindingsByScope.get(scope);
        const bindings = new Set();
        const parameters = childrenOf(scope).find((part) => part.name === 'ParamList');
        if (parameters) {
            walkNodes(parameters, (node) => {
                if (node.name === 'VariableName') bindings.add(textOf(source, node));
            });
        }
        const body = scope === root
            ? root
            : childrenOf(scope).find((part) => part.name === 'Body');
        if (body) {
            walkNodes(body, (node) => {
                if (node !== scope &&
                    (node.name === 'FunctionDefinition' || node.name === 'ClassDefinition')) {
                    const name = textOf(
                        source,
                        childrenOf(node).find((part) => part.name === 'VariableName')
                    );
                    if (name) bindings.add(name);
                    return;
                }
                if (node.name !== 'AssignStatement' &&
                    node.name !== 'AugAssignStatement') return;
                const parts = assignmentParts(node);
                for (const target of parts?.targets || []) {
                    for (const element of collectionElements(target)) {
                        if (element.name === 'VariableName') {
                            bindings.add(textOf(source, element));
                        }
                    }
                }
            }, { skipFunctions: true });
        }
        localBindingsByScope.set(scope, bindings);
        return bindings;
    };

    walkNodes(root, (node) => {
        if (node.name !== 'CallExpression') return;
        const callee = canonicalPath(textOf(source, childrenOf(node)[0]), aliases);
        const rawRootName = textOf(source, childrenOf(node)[0])
            .match(/^[A-Za-z_]\w*/)?.[0];
        const enclosingScope = scopes
            .filter((scope) => scope.from <= node.from && scope.to >= node.to)
            .sort((left, right) =>
                (left.to - left.from) - (right.to - right.from)
            )[0] || root;
        if (rawRootName && localBindings(enclosingScope).has(rawRootName)) return;
        const legacyCipher = legacyCiphers.get(callee);
        const cipherModule = callee.match(/^(Crypto|Cryptodome)\.Cipher\.AES\.new$/)?.[1];
        const args = argumentNodes(node, source);
        const modeArgument = args.find((argument) => argument.name === 'mode')?.node ||
            args.filter((argument) => argument.name === null)[1]?.node;
        const mode = modeArgument
            ? canonicalPath(textOf(source, modeArgument), aliases)
            : null;
        const isAesEcb = Boolean(cipherModule && mode === `${cipherModule}.Cipher.AES.MODE_ECB`);
        if (legacyCipher || isAesEcb) {
            const algorithm = legacyCipher || 'AES in ECB mode';
            const location = lineColumnAt(source, node.from);
            findings.push({
                ruleId: isAesEcb ? 'LUM-CRYPTO-003' : 'LUM-CRYPTO-002',
                checkId: 'weak_cryptography_pattern_search',
                category: 'weak_cryptography',
                severity: 'Medium',
                confidence: 'Medium',
                cwe: ['CWE-327'],
                title: `Use of legacy cipher configuration ${algorithm}`,
                description: isAesEcb
                    ? 'The code constructs AES in ECB mode, which exposes repeated plaintext blocks and does not provide semantic security.'
                    : `The code constructs the legacy ${algorithm} cipher, which is not appropriate for new security-sensitive encryption.`,
                remediation: 'Use a modern authenticated-encryption scheme such as AES-GCM or ChaCha20-Poly1305 with safe key and nonce handling.',
                severityRationale: `Medium: ${algorithm} is a legacy or insecure cipher configuration, but the security context and actual use are not established.`,
                evidence: `${algorithm} cipher construction`,
                line: location.line,
                column: location.column,
                sourceSpan: { start: node.from, end: node.to },
                origin: 'python_ast_analysis'
            });
        }
        const genericAlgorithmArgument = callee === 'hashlib.new'
            ? argumentNodes(node, source).find((argument) => argument.name === null)?.node
            : null;
        const genericAlgorithm = textOf(source, genericAlgorithmArgument)
            .trim()
            .match(/^(['"])(md5|sha1)\1$/i)?.[2]
            ?.toLowerCase();
        const hashAlgorithm = callee === 'hashlib.md5'
            ? 'md5'
            : callee === 'hashlib.sha1'
                ? 'sha1'
                : callee === 'hashlib.new' ? genericAlgorithm : null;
        if (!hashAlgorithm || /\busedforsecurity\s*=\s*False\b/.test(textOf(source, node))) return;
        const location = lineColumnAt(source, node.from);
        findings.push({
            ruleId: 'LUM-CRYPTO-001',
            checkId: 'weak_cryptography_pattern_search',
            category: 'weak_cryptography',
            severity: 'Medium',
            confidence: 'Medium',
            cwe: ['CWE-328'],
            title: `Use of weak cryptographic hash algorithm ${hashAlgorithm.toUpperCase()}`,
            description: `The application requests hashlib.${hashAlgorithm}(). This algorithm is unsuitable where collision resistance is a security requirement; the call's security purpose is not established.`,
            remediation: 'Use SHA-256 or a stronger modern hash for security-sensitive digests. For password storage, use a password-hashing function such as Argon2id, scrypt, or bcrypt.',
            severityRationale: `Medium: ${hashAlgorithm.toUpperCase()} does not provide adequate collision resistance for security-sensitive uses, but the purpose of this digest is unknown.`,
            evidence: `hashlib.${hashAlgorithm}() invocation`,
            line: location.line,
            column: location.column,
            sourceSpan: { start: node.from, end: node.to },
            origin: 'python_ast_analysis'
        });
    });
    return findings;
};

const sourceFindings = (source, tree, aliases, externalFunctionSummaries = new Map()) => {
    const findings = [];
    const rootTaint = new Map();
    const findingKeys = new Set();
    const limitations = new Set();
    const functionSummaries = new Map(functionReturnSummaries(tree.topNode, source, aliases));
    for (const [name, summary] of externalFunctionSummaries) {
        if (!functionSummaries.has(name)) functionSummaries.set(name, summary);
    }
    const localFunctions = localFunctionDefinitions(tree.topNode, source);
    const pickleUnpicklerConstructors = new Set();
    walkNodes(tree.topNode, (node) => {
        if (node.name !== 'CallExpression') return;
        const constructor = pickleUnpicklerConstructorFor(node, aliases, source);
        if (constructor) pickleUnpicklerConstructors.add(constructor.from);
    });
    let interproceduralInvocationCount = 0;
    const maxInterproceduralInvocations = 100;
    const maxInterproceduralDepth = 5;

    const analyzeScope = (
        scopeNode,
        inheritedTaint,
        requestNames,
        callStack = new Set(),
        callDepth = 0,
        inheritedPropertySensitiveObjects = new Set(),
        classContext = null
    ) => {
        const tainted = new Map(inheritedTaint);
        const pathObjects = new Set();
        const propertySensitiveObjects = new Set(inheritedPropertySensitiveObjects);
        const propertyWrites = new Set();
        const callReturnTaints = new Map();
        let returnFlow = null;
        const clearPropertyState = (target) => {
            propertySensitiveObjects.delete(target);
            for (const key of tainted.keys()) {
                if (key.startsWith(`${target}[`)) tainted.delete(key);
            }
        };
        for (const name of requestNames) {
            if (!tainted.has(name)) {
                tainted.set(name, {
                    source: { expression: `request parameter ${name}` },
                    steps: []
                });
            }
        }
        const events = [];
        const controlFlowRanges = [];
        const unreachableRanges = [];
        const branchSnapshots = new WeakMap();
        walkNodes(scopeNode, (node) => {
            if (node !== scopeNode &&
                (node.name === 'FunctionDefinition' || node.name === 'ClassDefinition')) {
                return;
            }
            if (node.name !== 'IfStatement') return;
            const parts = childrenOf(node);
            const condition = parts[1];
            if (condition?.name !== 'Boolean') return;
            const value = textOf(source, condition).trim();
            const bodies = parts.filter((part) => part.name === 'Body');
            const unreachableBody = value === 'False'
                ? bodies[0]
                : value === 'True'
                    ? bodies[1]
                    : null;
            if (unreachableBody) {
                unreachableRanges.push({ start: unreachableBody.from, end: unreachableBody.to });
            }
        }, { skipFunctions: true });

        unreachableRanges.sort((left, right) => left.start - right.start);
        const mergedUnreachableRanges = [];
        for (const range of unreachableRanges) {
            const previous = mergedUnreachableRanges.at(-1);
            if (previous && range.start <= previous.end) {
                previous.end = Math.max(previous.end, range.end);
            } else {
                mergedUnreachableRanges.push({ ...range });
            }
        }
        const isUnreachable = (node) => {
            let lower = 0;
            let upper = mergedUnreachableRanges.length;
            while (lower < upper) {
                const middle = Math.floor((lower + upper) / 2);
                if (mergedUnreachableRanges[middle].start <= node.from) lower = middle + 1;
                else upper = middle;
            }
            const range = mergedUnreachableRanges[lower - 1];
            return Boolean(range && node.from >= range.start && node.to <= range.end);
        };

        walkNodes(scopeNode, (node) => {
            if (node !== scopeNode &&
                (node.name === 'FunctionDefinition' || node.name === 'ClassDefinition')) {
                return;
            }
            if (isUnreachable(node)) return;
            if (node.name === 'IfStatement') {
                const condition = childrenOf(node)[1];
                if (condition?.name !== 'Boolean') {
                    const guard = guardFactForPythonIf(node, source, aliases);
                    if (guard) {
                        events.push({ type: 'guardApply', node, guard, offset: node.to });
                    } else {
                        controlFlowRanges.push({ start: node.from, end: node.to });
                        limitations.add('PYTHON_BRANCH_FLOW_APPROXIMATED');
                        events.push({ type: 'branchStart', node, offset: node.from });
                        events.push({ type: 'branchMerge', node, offset: node.to });
                    }
                }
            } else if (node.name === 'MatchStatement') {
                controlFlowRanges.push({ start: node.from, end: node.to });
                limitations.add('PYTHON_BRANCH_FLOW_APPROXIMATED');
                events.push({ type: 'branchStart', node, offset: node.from });
                events.push({ type: 'branchMerge', node, offset: node.to });
            } else if (node.name === 'ForStatement') {
                controlFlowRanges.push({ start: node.from, end: node.to });
                limitations.add('PYTHON_BRANCH_FLOW_APPROXIMATED');
                const parts = childrenOf(node);
                const inIndex = parts.findIndex((part) => part.name === 'in');
                const targetParts = inIndex > 1
                    ? parts.slice(1, inIndex).filter((part) =>
                        !['(', ')', '[', ']', ','].includes(part.name)
                    )
                    : [];
                const iterable = inIndex >= 0 ? parts[inIndex + 1] : null;
                const body = parts.find((part) => part.name === 'Body');
                if (body && iterable) {
                    events.push({ type: 'loopBind', node, targets: targetParts, iterable, offset: body.from });
                    events.push({ type: 'loopMerge', node, offset: node.to });
                }
            } else if (['WhileStatement', 'TryStatement'].includes(node.name)) {
                controlFlowRanges.push({ start: node.from, end: node.to });
                limitations.add('PYTHON_BRANCH_FLOW_APPROXIMATED');
            }
            if (node.name === 'AssignStatement' || node.name === 'AugAssignStatement') {
                events.push({ type: 'assignment', node, offset: node.to });
            } else if (node.name === 'CallExpression') {
                events.push({ type: 'call', node, offset: node.from });
            } else if (node.name === 'ReturnStatement') {
                events.push({ type: 'return', node, offset: node.to });
            }
        }, { skipFunctions: true });

        events.sort((left, right) =>
            left.offset - right.offset ||
            (left.type === right.type ? 0 : ({
                branchStart: -2,
                call: -1,
                loopBind: -1,
                assignment: 0,
                guardApply: 1,
                return: 1,
                branchMerge: 2,
                loopMerge: 2
            }[left.type] - {
                branchStart: -2,
                call: -1,
                loopBind: -1,
                assignment: 0,
                guardApply: 1,
                return: 1,
                branchMerge: 2,
                loopMerge: 2
            }[right.type])) ||
            left.node.from - right.node.from
        );

        for (const event of events) {
            if (event.type === 'guardApply') {
                const existing = tainted.get(event.guard.target);
                if (existing) {
                    tainted.set(event.guard.target, {
                        ...existing,
                        sanitizedContexts: [
                            ...new Set([...(existing.sanitizedContexts || []), event.guard.context])
                        ],
                        steps: [
                            ...(existing.steps || []),
                            {
                                kind: 'branch_guard',
                                guard: event.guard.description,
                                from: event.guard.description,
                                to: event.guard.target,
                                line: lineColumnAt(source, event.node.from).line
                            }
                        ]
                    });
                }
                continue;
            }
            if (event.type === 'loopBind') {
                branchSnapshots.set(event.node, new Map(tainted));
                if (!event.targets.length ||
                    event.targets.some((target) => target.name !== 'VariableName')) {
                    limitations.add('PYTHON_LOOP_TARGET_FLOW_UNSUPPORTED');
                    continue;
                }
                let flowsByTarget;
                if (event.targets.length === 1) {
                    flowsByTarget = [taintedValueIn(
                        event.iterable,
                        tainted,
                        aliases,
                        requestNames,
                        source,
                        functionSummaries,
                        propertySensitiveObjects
                    )];
                } else {
                    const rows = sequenceEntries(event.iterable);
                    const valuesByRow = rows?.map((row) => sequenceEntries(row.value));
                    if (!valuesByRow ||
                        valuesByRow.some((values) =>
                            !values || values.length !== event.targets.length
                        )) {
                        limitations.add('PYTHON_LOOP_TARGET_FLOW_UNSUPPORTED');
                        continue;
                    }
                    flowsByTarget = event.targets.map((_, targetIndex) =>
                        valuesByRow.map((values) => taintedValueIn(
                            values[targetIndex].value,
                            tainted,
                            aliases,
                            requestNames,
                            source,
                            functionSummaries,
                            propertySensitiveObjects
                        )).find(Boolean) || null
                    );
                }
                for (let index = 0; index < event.targets.length; index += 1) {
                    const target = canonicalPath(textOf(source, event.targets[index]), aliases);
                    const flow = flowsByTarget[index];
                    if (!flow) {
                        tainted.delete(target);
                        continue;
                    }
                    tainted.set(target, {
                        ...flow,
                        steps: [
                            ...(flow.steps || []),
                            {
                                kind: 'loop_iteration',
                                from: flow.source.expression,
                                to: target,
                                line: lineColumnAt(source, event.node.from).line
                            }
                        ]
                    });
                }
                continue;
            }
            if (event.type === 'loopMerge') {
                const snapshot = branchSnapshots.get(event.node);
                if (!snapshot) continue;
                for (const [name, flow] of snapshot) {
                    if (!tainted.has(name)) tainted.set(name, flow);
                }
                continue;
            }
            if (event.type === 'branchStart') {
                branchSnapshots.set(event.node, new Map(tainted));
                continue;
            }
            if (event.type === 'branchMerge') {
                const snapshot = branchSnapshots.get(event.node);
                if (!snapshot) continue;
                const branchParts = childrenOf(event.node);
                const matchClauses = event.node.name === 'MatchStatement'
                    ? childrenOf(branchParts.find((part) => part.name === 'MatchBody'))
                        .filter((part) => part.name === 'MatchClause')
                    : [];
                const bodies = event.node.name === 'MatchStatement'
                    ? matchClauses.map((clause) =>
                        childrenOf(clause).find((part) => part.name === 'Body')
                    ).filter(Boolean)
                    : branchParts.filter((part) => part.name === 'Body');
                if (!bodies.length) continue;
                const hasElse = event.node.name === 'MatchStatement'
                    ? matchClauses.some((clause) => {
                        const clauseParts = childrenOf(clause);
                        return !clauseParts.some((part) => part.name === 'Guard') &&
                            clauseParts.some((part) => part.name === 'CapturePattern');
                    })
                    : branchParts.some((part) => part.name === 'else');
                const changedTargets = new Set();
                const branchStates = [];
                let canMerge = true;
                for (const body of bodies) {
                    const branchState = new Map(snapshot);
                    const statements = childrenOf(body).filter((part) =>
                        ![':', 'Newline', 'LineComment'].includes(part.name)
                    );
                    for (const statement of statements) {
                        if (statement.name === 'PassStatement') continue;
                        if (statement.name !== 'AssignStatement') {
                            canMerge = false;
                            break;
                        }
                        const assignment = assignmentParts(statement);
                        if (!assignment ||
                            assignment.targets.length !== 1 ||
                            assignment.values.length !== 1 ||
                            assignment.values[0].name === 'DictionaryExpression' ||
                            !['VariableName', 'MemberExpression'].includes(assignment.targets[0].name)) {
                            canMerge = false;
                            break;
                        }
                        const targets = targetNames(assignment.targets[0], aliases, source);
                        if (targets.length !== 1) {
                            canMerge = false;
                            break;
                        }
                        const target = targets[0];
                        changedTargets.add(target);
                        const flow = taintedValueIn(
                            assignment.values[0],
                            branchState,
                            aliases,
                            requestNames,
                            source,
                            functionSummaries,
                            propertySensitiveObjects
                        );
                        if (flow) {
                            branchState.set(target, {
                                ...flow,
                                steps: [
                                    ...(flow.steps || []),
                                    {
                                        kind: 'assignment',
                                        from: flow.source.expression,
                                        to: target,
                                        line: lineColumnAt(source, statement.from).line
                                    }
                                ]
                            });
                        } else {
                            branchState.delete(target);
                        }
                    }
                    if (!canMerge) break;
                    branchStates.push(branchState);
                }
                if (!canMerge) continue;
                if (!hasElse) branchStates.push(snapshot);
                const mergeLine = lineColumnAt(source, event.node.from).line;
                for (const target of changedTargets) {
                    const flow = branchStates
                        .map((branchState) => branchState.get(target))
                        .find(Boolean);
                    if (!flow) {
                        tainted.delete(target);
                        continue;
                    }
                    tainted.set(target, {
                        ...flow,
                        steps: [
                            ...(flow.steps || []),
                            {
                                kind: 'branch_merge',
                                from: 'conditional branches',
                                to: target,
                                line: mergeLine
                            }
                        ]
                    });
                }
                continue;
            }
            if (event.type === 'assignment') {
                const assignmentIsConditional = controlFlowRanges.some((range) =>
                    event.node.from >= range.start && event.node.to <= range.end
                );
                const parts = assignmentParts(event.node);
                if (!parts) continue;
                const location = lineColumnAt(source, event.node.from);
                const targetNodes = parts.targets.filter((part) => part.name !== ',');
                const valueNodes = parts.values.filter((part) => part.name !== ',');
                const targetElements = targetNodes.flatMap(collectionElements);
                const valueElements = valueNodes.length === 1
                    ? collectionElements(valueNodes[0])
                    : valueNodes;
                const isDestructuring = targetNodes.length > 1 ||
                    targetNodes.some(isCollectionExpression);
                const canUnpackPrecisely = isDestructuring &&
                    targetElements.length > 1 &&
                    targetElements.length === valueElements.length &&
                    targetElements.every((target) =>
                        target.name === 'VariableName' || target.name === 'MemberExpression'
                    );
                let assignments = canUnpackPrecisely
                    ? targetElements.map((target, index) => ({
                        target,
                        value: valueElements[index]
                    }))
                    : null;

                if (!assignments) {
                    let flow = null;
                    for (const value of parts.values) {
                        flow = flow || taintedValueIn(
                            value,
                            tainted,
                            aliases,
                            requestNames,
                            source,
                            functionSummaries,
                            propertySensitiveObjects
                        ) || callReturnTaints.get(value.from) || null;
                    }
                    const targets = parts.targets.flatMap((part) =>
                        targetNames(part, aliases, source).map((targetName) => ({
                            targetName,
                            target: part
                        }))
                    );
                    if (!flow) {
                        for (const { target, targetName } of targets) {
                            if (targetName.startsWith('self.')) {
                                propertyWrites.add(targetName);
                                limitations.add('PYTHON_CLASS_FIELD_FLOW_UNSUPPORTED');
                            }
                            const objectAccess = objectAccessFor(target, aliases, source);
                            if (!objectAccess) continue;
                            propertySensitiveObjects.add(objectAccess.base);
                            if (objectAccess.property) {
                                propertyWrites.add(objectAccess.property.path);
                            } else {
                                limitations.add('PYTHON_DYNAMIC_PROPERTY_WRITE_UNSUPPORTED');
                            }
                        }
                        const value = valueNodes.length === 1 ? valueNodes[0] : null;
                        const valueAlias = value?.name === 'VariableName'
                            ? canonicalPath(textOf(source, value), aliases)
                            : null;
                        const isStructuredAssignment = dictionaryEntries(value, source) ||
                            sequenceEntries(value) ||
                            (valueAlias && propertySensitiveObjects.has(valueAlias));
                        if (!isStructuredAssignment && !assignmentIsConditional) {
                            for (const { targetName } of targets) {
                                clearPropertyState(targetName);
                                tainted.delete(targetName);
                                pathObjects.delete(targetName);
                            }
                        }
                        if (!isStructuredAssignment) continue;
                    }
                    if (isDestructuring) {
                        limitations.add('PYTHON_COLLECTION_FLOW_UNSUPPORTED');
                    }
                    assignments = targets.map(({ targetName, target }) => ({
                        targetName,
                        target,
                        flow,
                        value: valueNodes.length === 1 ? valueNodes[0] : null
                    }));
                }

                for (const assignment of assignments) {
                    const flow = assignment.flow || taintedValueIn(
                        assignment.value,
                        tainted,
                        aliases,
                        requestNames,
                        source,
                        functionSummaries,
                        propertySensitiveObjects
                    );
                    const value = assignment.value;
                    const dictionary = dictionaryEntries(value, source);
                    const sequence = sequenceEntries(value);
                    const structuredEntries = dictionary || sequence;
                    const valueAlias = value?.name === 'VariableName'
                        ? canonicalPath(textOf(source, value), aliases)
                        : null;
                    const targets = assignment.targetName
                        ? [assignment.targetName]
                        : targetNames(assignment.target, aliases, source);
                    const assignedProperty = propertyAccessFor(
                        assignment.target,
                        aliases,
                        source
                    );
                    const assignedObjectAccess = objectAccessFor(
                        assignment.target,
                        aliases,
                        source
                    );
                    if (assignedProperty) propertyWrites.add(assignedProperty.path);
                    else if (assignedObjectAccess && flow) {
                        propertyWrites.add(`${assignedObjectAccess.base}[*]`);
                    }
                    for (const target of targets) {
                        if (assignedObjectAccess) {
                            propertySensitiveObjects.add(assignedObjectAccess.base);
                            if (!assignedProperty) {
                                limitations.add('PYTHON_DYNAMIC_PROPERTY_WRITE_UNSUPPORTED');
                            }
                        }
                        if (assignedProperty?.path === target) {
                            propertySensitiveObjects.add(assignedProperty.base);
                        }
                        if (valueAlias === target) continue;
                        if (!assignmentIsConditional) {
                            clearPropertyState(target);
                        }
                        if (structuredEntries) {
                            tainted.delete(target);
                            propertySensitiveObjects.add(target);
                            pathObjects.delete(target);
                            for (const entry of structuredEntries) {
                                const propertyFlow = taintedValueIn(
                                    entry.value,
                                    tainted,
                                    aliases,
                                    requestNames,
                                    source,
                                    functionSummaries,
                                    propertySensitiveObjects
                                );
                                if (propertyFlow) {
                                    tainted.set(`${target}[${JSON.stringify(entry.key)}]`, {
                                        source: propertyFlow.source,
                                        sanitizedContexts: propertyFlow.sanitizedContexts || [],
                                        steps: [
                                            ...(propertyFlow.steps || []),
                                            {
                                                kind: 'property_assignment',
                                                from: propertyFlow.source.expression,
                                                to: `${target}[${JSON.stringify(entry.key)}]`,
                                                line: location.line
                                            }
                                        ]
                                    });
                                }
                            }
                            if (sequence && flow) {
                                tainted.set(target, {
                                    source: flow.source,
                                    sanitizedContexts: flow.sanitizedContexts || [],
                                    steps: [
                                        ...(flow.steps || []),
                                        {
                                            kind: 'collection_assignment',
                                            from: flow.source.expression,
                                            to: target,
                                            line: location.line
                                        }
                                    ]
                                });
                            }
                            continue;
                        }
                        if (valueAlias && propertySensitiveObjects.has(valueAlias)) {
                            tainted.delete(target);
                            propertySensitiveObjects.add(target);
                            pathObjects.delete(target);
                            for (const [propertyPath, propertyFlow] of tainted) {
                                if (!propertyPath.startsWith(`${valueAlias}[`)) continue;
                                tainted.set(
                                    `${target}${propertyPath.slice(valueAlias.length)}`,
                                    propertyFlow
                                );
                            }
                            if (!flow) continue;
                        }
                        if (!flow) {
                            if (!assignmentIsConditional) {
                                clearPropertyState(target);
                                tainted.delete(target);
                                pathObjects.delete(target);
                            }
                            if (!valueAlias || !propertySensitiveObjects.has(valueAlias)) continue;
                        }
                        const valueCallee = value?.name === 'CallExpression'
                            ? canonicalPath(textOf(source, childrenOf(value)[0]), aliases)
                            : null;
                        if (valueCallee === 'pathlib.Path' ||
                            (valueAlias && pathObjects.has(valueAlias))) {
                            pathObjects.add(target);
                        } else if (!assignmentIsConditional) {
                            pathObjects.delete(target);
                        }
                        if (target.startsWith('self.')) {
                            propertyWrites.add(target);
                            limitations.add('PYTHON_CLASS_FIELD_FLOW_UNSUPPORTED');
                        }
                        const previous = tainted.get(target);
                        const stateKey = assignedObjectAccess && !assignedProperty
                            ? `${assignedObjectAccess.base}[*]`
                            : target;
                        tainted.set(stateKey, {
                            source: flow.source,
                            sanitizedContexts: flow.sanitizedContexts || [],
                            steps: [
                                ...(flow.steps || []),
                                {
                                    kind: 'assignment',
                                    from: flow.source.expression,
                                    to: stateKey,
                                    line: location.line
                                },
                                ...(previous?.steps || [])
                            ]
                        });
                    }
                }
                continue;
            }

            const sink = getSink(
                event.node,
                aliases,
                tainted,
                requestNames,
                source,
                functionSummaries,
                pathObjects,
                propertySensitiveObjects
            );
            if (event.type === 'return') {
                const expression = childrenOf(event.node).at(-1);
                const flow = taintedValueIn(
                    expression,
                    tainted,
                    aliases,
                    requestNames,
                    source,
                    functionSummaries,
                    propertySensitiveObjects
                );
                if (flow) {
                    if (classContext) returnFlow = returnFlow || flow;
                    else limitations.add('PYTHON_RETURN_FLOW_UNSUPPORTED');
                }
                continue;
            }
            if (!sink) {
                const callArguments = argumentNodes(event.node, source);
                const hasTaintedArgument = callArguments.some((argument) => {
                    if (taintedValueIn(
                        argument.node,
                        tainted,
                        aliases,
                        requestNames,
                        source,
                        functionSummaries,
                        propertySensitiveObjects
                    )) return true;
                    if (argument.node?.name !== 'VariableName') return false;
                    const argumentName = canonicalPath(textOf(source, argument.node), aliases);
                    return propertySensitiveObjects.has(argumentName) &&
                        [...tainted.keys()].some((propertyPath) =>
                            propertyPath.startsWith(`${argumentName}[`)
                        );
                });
                const callee = canonicalPath(
                    textOf(source, childrenOf(event.node)[0]),
                    aliases
                );
                const methodName = callee.match(/^self\.([A-Za-z_]\w*)$/)?.[1];
                const localFunctionKey = classContext && methodName
                    ? `${classContext}.${methodName}`
                    : callee;
                const localFunction = localFunctions.get(localFunctionKey);
                const isBoundClassMethod = Boolean(
                    localFunction?.className &&
                    classContext === localFunction.className &&
                    methodName
                );
                if (localFunction && !functionSummaries.has(callee)) {
                    if (callStack.has(localFunctionKey) ||
                        callDepth >= maxInterproceduralDepth ||
                        interproceduralInvocationCount >= maxInterproceduralInvocations) {
                        limitations.add('PYTHON_INTERPROCEDURAL_LIMIT_EXCEEDED');
                        continue;
                    }

                    const args = argumentNodes(event.node, source);
                    const positionalArgs = args.filter((argument) => argument.name === null);
                    const calleeTaint = new Map();
                    const calleePropertySensitiveObjects = new Set();
                    const objectArguments = [];
                    localFunction.parameterNames.forEach((parameterName, index) => {
                        const implicitSelf = isBoundClassMethod &&
                            index === 0 &&
                            parameterName === 'self';
                        const argument = implicitSelf
                            ? null
                            : args.find((entry) => entry.name === parameterName) ||
                              positionalArgs[index - (isBoundClassMethod ? 1 : 0)];
                        if (implicitSelf) {
                            objectArguments.push({
                                parameterName,
                                callerName: 'self',
                                instanceFields: true
                            });
                            for (const [fieldPath, fieldFlow] of tainted) {
                                if (fieldPath.startsWith('self.')) {
                                    calleeTaint.set(fieldPath, fieldFlow);
                                }
                            }
                            return;
                        }
                        const argumentName = argument?.node?.name === 'VariableName'
                            ? canonicalPath(textOf(source, argument.node), aliases)
                            : null;
                        if (argumentName && propertySensitiveObjects.has(argumentName)) {
                            calleePropertySensitiveObjects.add(parameterName);
                            objectArguments.push({
                                parameterName,
                                callerName: argumentName
                            });
                            for (const [propertyPath, propertyFlow] of tainted) {
                                if (!propertyPath.startsWith(`${argumentName}[`)) continue;
                                calleeTaint.set(
                                    `${parameterName}${propertyPath.slice(argumentName.length)}`,
                                    propertyFlow
                                );
                            }
                        }
                        const flow = taintedValueIn(
                            argument?.node,
                            tainted,
                            aliases,
                            requestNames,
                            source,
                            functionSummaries,
                            propertySensitiveObjects
                        );
                        if (!flow) return;
                        calleeTaint.set(parameterName, {
                            source: flow.source,
                            sanitizedContexts: flow.sanitizedContexts || [],
                            steps: [
                                ...(flow.steps || []),
                                {
                                    kind: 'function_argument',
                                    from: callee,
                                    to: parameterName,
                                    line: lineColumnAt(source, event.node.from).line
                                }
                            ]
                        });
                    });
                    interproceduralInvocationCount += 1;
                    const nextCallStack = new Set(callStack);
                    nextCallStack.add(localFunctionKey);
                    const calleeResult = analyzeScope(
                        localFunction.body,
                        calleeTaint,
                        new Set(),
                        nextCallStack,
                        callDepth + 1,
                        calleePropertySensitiveObjects,
                        localFunction.className
                    );
                    if (calleeResult.returnFlow) {
                        callReturnTaints.set(event.node.from, {
                            ...calleeResult.returnFlow,
                            steps: [
                                ...(calleeResult.returnFlow.steps || []),
                                {
                                    kind: 'function_return',
                                    from: localFunctionKey,
                                    to: `return value of ${localFunctionKey}`,
                                    line: lineColumnAt(source, event.node.from).line
                                }
                            ]
                        });
                    }
                    for (const objectArgument of objectArguments) {
                        const parameterPrefixes = objectArgument.instanceFields
                            ? [`${objectArgument.parameterName}[`, `${objectArgument.parameterName}.`]
                            : [`${objectArgument.parameterName}[`];
                        for (const writtenPath of calleeResult.propertyWrites) {
                            if (!parameterPrefixes.some((prefix) => writtenPath.startsWith(prefix))) continue;
                            const callerPath = `${objectArgument.callerName}${writtenPath.slice(objectArgument.parameterName.length)}`;
                            if (writtenPath.endsWith('[*]')) {
                                const flow = calleeResult.tainted.get(writtenPath);
                                if (flow) {
                                    tainted.set(callerPath, {
                                        ...flow,
                                        steps: [
                                            ...(flow.steps || []),
                                            {
                                                kind: 'function_property_mutation',
                                                from: `${localFunctionKey}.${writtenPath}`,
                                                to: callerPath,
                                                line: lineColumnAt(source, event.node.from).line
                                            }
                                        ]
                                    });
                                }
                                continue;
                            }
                            const flow = calleeResult.tainted.get(writtenPath);
                            if (flow) {
                                tainted.set(callerPath, {
                                    ...flow,
                                    steps: [
                                        ...(flow.steps || []),
                                        {
                                            kind: 'function_property_mutation',
                                            from: `${localFunctionKey}.${writtenPath}`,
                                            to: callerPath,
                                            line: lineColumnAt(source, event.node.from).line
                                        }
                                    ]
                                });
                            }
                            else tainted.delete(callerPath);
                        }
                    }
                    continue;
                }
                if (hasTaintedArgument &&
                    !functionSummaries.has(callee) &&
                    !isModeledFlowCall(event.node, aliases, source) &&
                    !pickleUnpicklerConstructors.has(event.node.from)) {
                    limitations.add('PYTHON_INTERPROCEDURAL_FLOW_UNSUPPORTED');
                }
                continue;
            }
            const location = lineColumnAt(source, event.node.from);
            const key = `${sink.ruleId}:${event.node.from}:${event.node.to}`;
            if (findingKeys.has(key)) continue;
            findingKeys.add(key);
            findings.push({
                ...sink,
                line: location.line,
                column: location.column,
                sourceSpan: { start: event.node.from, end: event.node.to },
                description: `${sink.description} This finding does not establish attacker control or exploitability.`,
                evidence: `${sink.sinkExpression} receives untrusted input (<redacted>)`,
                confidence: 'Medium',
                severityRationale: 'The parsed source-to-sink path is present, but exploitability is not established.',
                isTaintConfirmed: true,
                taintTrace: {
                    source: {
                        expression: sink.flow.source.expression,
                        path: sink.flow.source.expression
                    },
                    steps: sink.flow.steps || [],
                    sink: { expression: sink.sinkExpression },
                    sanitized: false
                }
            });
        }

        return { tainted, propertyWrites, returnFlow };
    };

    const moduleTaint = analyzeScope(tree.topNode, rootTaint, new Set()).tainted;
    const classScopes = [];
    walkNodes(tree.topNode, (node) => {
        if (node.name !== 'ClassDefinition') return;
        const parts = childrenOf(node);
        const name = textOf(source, parts.find((part) => part.name === 'VariableName'));
        const body = parts.find((part) => part.name === 'Body');
        if (name && body) classScopes.push({ name, body, node });
    });
    const flaskSharedTaint = new Map(moduleTaint);
    const seenBeforeRequest = new Set();
    walkNodes(tree.topNode, (node) => {
        if (node.name !== 'FunctionDefinition' || seenBeforeRequest.has(node.from)) return;
        seenBeforeRequest.add(node.from);
        const decMeta = functionDecoratorMetadata(node, source, aliases);
        if (!decMeta.isFlaskBeforeRequest) return;
        const body = childrenOf(node).find((part) => part.name === 'Body');
        if (!body) return;
        const bfRes = analyzeScope(body, moduleTaint, new Set(), new Set(), 0, new Set(), null);
        for (const [k, v] of bfRes.tainted.entries()) {
            if (k.startsWith('g.') || k.startsWith('flask.g.')) {
                const attr = k.startsWith('flask.g.') ? k.slice('flask.g.'.length) : k.slice('g.'.length);
                flaskSharedTaint.set(`g.${attr}`, v);
                flaskSharedTaint.set(`flask.g.${attr}`, v);
            }
        }
    });
    const seenFunctions = new Set();
    walkNodes(tree.topNode, (node) => {
        if (node.name !== 'FunctionDefinition' || seenFunctions.has(node.from)) return;
        seenFunctions.add(node.from);
        const body = childrenOf(node).find((part) => part.name === 'Body');
        const name = textOf(
            source,
            childrenOf(node).find((part) => part.name === 'VariableName')
        );
        const containingClassEntry = classScopes
            .filter(({ body: classBody }) =>
                classBody.from <= node.from && classBody.to >= node.to
            )
            .sort((left, right) =>
                (left.body.to - left.body.from) - (right.body.to - right.body.from)
            )[0] || null;
        const containingClass = containingClassEntry?.name || null;
        const decMeta = functionDecoratorMetadata(node, source, aliases, containingClassEntry?.node || null);
        const requestNames = new Set([
            ...functionParameterSources(node, source, aliases),
            ...decMeta.requestNames
        ]);
        const initialTaint = new Map(decMeta.isFlaskRoute ? flaskSharedTaint : moduleTaint);
        for (const [paramName, contexts] of decMeta.routeParams.entries()) {
            initialTaint.set(paramName, {
                source: { expression: `Flask route parameter <${paramName}>` },
                sanitizedContexts: contexts,
                steps: []
            });
        }
        if (body) {
            analyzeScope(
                body,
                initialTaint,
                requestNames,
                new Set(name ? [containingClass ? `${containingClass}.${name}` : name] : []),
                0,
                new Set(),
                containingClass
            );
        }
    });

    findings.push(...weakCryptographyFindings(tree.topNode, source, aliases));
    return { findings, limitations: [...limitations] };
};

export function analyzePythonSource(source, options = {}) {
    if (typeof source !== 'string') {
        return {
            findings: [],
            parseStatus: 'failed',
            isPartial: true,
            errors: [{ code: 'PYTHON_SOURCE_INVALID' }],
            metrics: { nodeCount: 0 }
        };
    }

    const maxSourceBytes = options.maxSourceBytes ?? MAX_SOURCE_BYTES;
    const maxNodeCount = options.maxNodeCount ?? MAX_NODE_COUNT;
    if (Buffer.byteLength(source, 'utf8') > maxSourceBytes) {
        return {
            findings: [],
            parseStatus: 'failed',
            isPartial: true,
            errors: [{ code: 'PYTHON_SOURCE_SIZE_EXCEEDED' }],
            metrics: { nodeCount: 0 }
        };
    }

    const tree = parser.parse(source);
    let nodeCount = 0;
    let nodeLimitExceeded = false;
    let hasSyntaxError = false;
    const cursor = tree.cursor();
    do {
        nodeCount += 1;
        if (cursor.type.isError) hasSyntaxError = true;
        if (nodeCount > maxNodeCount) {
            nodeLimitExceeded = true;
            break;
        }
    } while (cursor.next());

    const errors = [];
    if (nodeLimitExceeded) errors.push({ code: 'PYTHON_NODE_LIMIT_EXCEEDED' });
    if (hasSyntaxError) errors.push({ code: 'PYTHON_SYNTAX_ERROR' });
    if (nodeLimitExceeded) {
        return {
            findings: [],
            parseStatus: 'partial',
            isPartial: true,
            errors,
            metrics: { nodeCount }
        };
    }

    const aliases = collectImports(tree.topNode, source);
    if (typeof options.filePath === 'string') {
        resolveRelativeImportAliases(tree, source, options.filePath, aliases);
    }
    const analysis = sourceFindings(
        source,
        tree,
        aliases,
        options.externalFunctionSummaries instanceof Map
            ? options.externalFunctionSummaries
            : new Map()
    );
    const findings = analysis.findings;
    if (hasSyntaxError) {
        for (let index = 0; index < findings.length; index += 1) {
            findings[index] = {
                ...findings[index],
                confidence: 'Low'
            };
        }
    }
    errors.push(...analysis.limitations.map((code) => ({ code })));
    const isPartial = hasSyntaxError || analysis.limitations.length > 0;
    return {
        findings,
        parseStatus: isPartial ? 'partial' : 'complete',
        isPartial,
        errors,
        metrics: { nodeCount }
    };
}

const pythonModuleName = (filePath) => String(filePath)
    .replace(/\\/g, '/')
    .replace(/\.pyi?$/i, '')
    .replace(/(?:^|\/)__init__$/i, '')
    .split('/')
    .filter(Boolean)
    .join('.');

const resolveRelativeImportAliases = (tree, source, filePath, aliases) => {
    const pathParts = pythonModuleName(filePath).split('.').filter(Boolean);
    const isPackageInitializer = /(?:^|\/)__init__\.pyi?$/i.test(
        String(filePath).replace(/\\/g, '/')
    );
    const packageParts = isPackageInitializer ? pathParts : pathParts.slice(0, -1);
    const relativeAliases = [];
    walkNodes(tree.topNode, (node) => {
        if (node.name !== 'ImportStatement') return;
        const importText = textOf(source, node);
        const match = importText.match(/^\s*from\s+(\.+)([\w.]*)\s+import\s+(.+)/);
        if (!match) return;

        const parentParts = packageParts.slice(
            0,
            Math.max(0, packageParts.length - match[1].length + 1)
        );
        const importedModuleParts = match[2].split('.').filter(Boolean);
        for (const entry of match[3].split(',')) {
            const importedMatch = entry.trim().match(
                /^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/
            );
            if (!importedMatch) continue;
            const importedName = importedMatch[1];
            const localName = importedMatch[2] || importedName;
            const qualifiedName = [
                ...parentParts,
                ...importedModuleParts,
                importedName
            ].filter(Boolean).join('.');
            if (!qualifiedName) continue;
            aliases.set(localName, qualifiedName);
            relativeAliases.push(localName);
        }
    });
    return relativeAliases;
};

const parseFunctionSummaries = (source, filePath) => {
    if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) return [];
    const tree = parser.parse(source);
    let nodeCount = 0;
    const cursor = tree.cursor();
    do {
        nodeCount += 1;
        if (nodeCount > MAX_NODE_COUNT || cursor.type.isError) return [];
    } while (cursor.next());
    const moduleName = pythonModuleName(filePath);
    const aliases = collectImports(tree.topNode, source);
    return [...functionReturnSummaries(tree.topNode, source, aliases)].map(
        ([functionName, summary]) => ({
            moduleName,
            functionName,
            qualifiedName: moduleName ? `${moduleName}.${functionName}` : functionName,
            summary: { ...summary }
        })
    );
};

const importedFunctionSummaries = (aliases, records, currentModuleName, limitations) => {
    const resolved = new Map();
    const available = records.filter((record) => record.moduleName !== currentModuleName);
    for (const [, importedPath] of aliases) {
        const explicitMatches = available.filter((record) =>
            record.qualifiedName === importedPath ||
            record.qualifiedName.endsWith(`.${importedPath}`)
        );
        if (explicitMatches.length === 1) {
            const record = explicitMatches[0];
            resolved.set(importedPath, {
                ...record.summary,
                name: importedPath,
                crossFile: true,
                fromModule: record.moduleName,
                toModule: currentModuleName
            });
            continue;
        }
        if (explicitMatches.length > 1) {
            limitations.add('python_cross_file_import_ambiguous');
            continue;
        }

        const moduleMatches = [...new Set(available
            .filter((record) =>
                record.moduleName === importedPath ||
                record.moduleName.endsWith(`.${importedPath}`)
            )
            .map((record) => record.moduleName))];
        if (moduleMatches.length > 1) {
            limitations.add('python_cross_file_import_ambiguous');
            continue;
        }
        if (moduleMatches.length === 1) {
            for (const record of available.filter((candidate) =>
                candidate.moduleName === moduleMatches[0]
            )) {
                const importedName = `${importedPath}.${record.functionName}`;
                resolved.set(importedName, {
                    ...record.summary,
                    name: importedName,
                    crossFile: true,
                    fromModule: record.moduleName,
                    toModule: currentModuleName
                });
            }
        }
    }
    return resolved;
};

export function analyzePythonProject(modules, options = {}) {
    const entries = modules instanceof Map
        ? [...modules]
        : Object.entries(modules || {});
    const sources = entries.filter(([filePath, source]) =>
        typeof filePath === 'string' && typeof source === 'string'
    ).sort(([left], [right]) => left.localeCompare(right));
    const limitations = new Set();
    const boundedSources = [];
    let projectBytes = 0;
    for (const entry of sources) {
        if (boundedSources.length >= MAX_PYTHON_PROJECT_MODULES) {
            limitations.add('python_cross_file_module_limit_exceeded');
            break;
        }
        const sourceBytes = Buffer.byteLength(entry[1], 'utf8');
        if (projectBytes + sourceBytes > MAX_PYTHON_PROJECT_BYTES) {
            limitations.add('python_cross_file_project_byte_limit_exceeded');
            break;
        }
        boundedSources.push(entry);
        projectBytes += sourceBytes;
    }
    const summaries = boundedSources.flatMap(([filePath, source]) =>
        parseFunctionSummaries(source, filePath)
    );
    const findings = [];
    for (const [filePath, source] of boundedSources) {
        if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
            limitations.add('python_cross_file_source_limit_exceeded');
            continue;
        }
        const tree = parser.parse(source);
        let nodeCount = 0;
        let syntaxError = false;
        const cursor = tree.cursor();
        do {
            nodeCount += 1;
            if (nodeCount > MAX_NODE_COUNT) break;
            if (cursor.type.isError) syntaxError = true;
        } while (cursor.next());
        if (nodeCount > MAX_NODE_COUNT || syntaxError) continue;
        const aliases = collectImports(tree.topNode, source);
        const relativeAliases = resolveRelativeImportAliases(
            tree,
            source,
            filePath,
            aliases
        );
        const externalFunctionSummaries = importedFunctionSummaries(
            aliases,
            summaries,
            pythonModuleName(filePath),
            limitations
        );
        if (relativeAliases.some((name) =>
            !externalFunctionSummaries.has(aliases.get(name))
        )) {
            limitations.add('python_cross_file_relative_import_unresolved');
        }
        if (externalFunctionSummaries.size === 0) continue;
        const result = analyzePythonSource(source, {
            ...options,
            filePath,
            externalFunctionSummaries
        });
        for (const finding of result.findings) {
            if (!finding.taintTrace?.steps?.some((step) =>
                step.kind === 'cross_file_function_return'
            )) continue;
            findings.push({ ...finding, filePath });
        }
        for (const error of result.errors || []) limitations.add(error.code);
    }
    return { findings, limitations: [...limitations].sort() };
}
