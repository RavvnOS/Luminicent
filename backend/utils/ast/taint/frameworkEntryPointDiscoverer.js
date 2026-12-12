import { getNodeLocation, getStringValue, getMemberExpressionPath, walkAST } from '../traversal.js';
import { normalizePosixPath } from './projectRegistry.js';

export const FRAMEWORK_ROUTE_METHODS = Object.freeze(new Set([
  'get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'all', 'use'
]));

const EXPRESS_MODULE = 'express';
const FASTIFY_MODULE = 'fastify';
const KOA_MODULE = 'koa';
const KOA_ROUTER_MODULE = '@koa/router';
const NEXT_PAGES_API_PATH = /(?:^|\/)pages\/api\/.+\.[cm]?[jt]sx?$/i;
const NEXT_APP_ROUTE_PATH = /(?:^|\/)app\/(?:.+\/)?route\.[cm]?[jt]sx?$/i;
const NEXT_MIDDLEWARE_PATH = /(?:^|\/)(?:src\/)?middleware\.[cm]?[jt]sx?$/i;
const NEXT_APP_HTTP_METHODS = new Set([
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'
]);
const FASTIFY_PRE_HANDLER_HOOKS = new Map([
  ['onRequest', 0],
  ['preParsing', 1],
  ['preValidation', 2],
  ['preHandler', 3]
]);
const MAX_MIDDLEWARE_CHAIN = 10;
const FASTIFY_REQUEST_HOOKS = new Set([
  'onRequest',
  'preParsing',
  'preValidation',
  'preHandler',
  'preSerialization',
  'onSend',
  'onResponse',
  'onError',
  'onTimeout',
  'onRequestAbort'
]);
const FASTIFY_NON_REQUEST_HOOKS = new Set([
  'onReady',
  'onRoute',
  'onRegister',
  'onClose'
]);
const NEST_ROUTE_DECORATORS = new Map([
  ['Get', 'get'],
  ['Post', 'post'],
  ['Put', 'put'],
  ['Patch', 'patch'],
  ['Delete', 'delete'],
  ['Options', 'options'],
  ['Head', 'head'],
  ['All', 'all']
]);
const NEST_PARAMETER_DECORATORS = new Map([
  ['Query', 'query'],
  ['Param', 'params'],
  ['Body', 'body'],
  ['Headers', 'headers']
]);

function addUnique(values, value) {
  if (value && !values.includes(value)) values.push(value);
}

function staticMemberName(node) {
  if (node?.type !== 'MemberExpression') return null;
  if (!node.computed && node.property?.type === 'Identifier') return node.property.name;
  return getStringValue(node.property);
}

function decoratorCallName(decorator) {
  const expression = decorator?.expression;
  const callee = expression?.type === 'CallExpression'
    ? expression.callee
    : expression;
  return callee?.type === 'Identifier' ? callee.name : null;
}

function staticRoutePathString(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions?.length === 0) {
    return node.quasis?.map((q) => q.value?.cooked ?? q.value?.raw ?? '').join('') ?? '';
  }
  return null;
}

function pathPrefixMatches(prefixPath, routePath) {
  if (!prefixPath || prefixPath === '/') return true;
  if (!routePath) return 'uncertain';
  const normalizedPrefix = prefixPath.replace(/\/+$/, '') || '/';
  const normalizedRoute = routePath === '/' ? '/' : routePath.replace(/\/+$/, '');
  return normalizedRoute === normalizedPrefix ||
    normalizedRoute.startsWith(`${normalizedPrefix}/`);
}

function nestDecoratorBindings(ast) {
  const bindings = new Map();
  for (const statement of ast.program?.body || []) {
    if (statement.type !== 'ImportDeclaration' ||
        statement.source?.value !== '@nestjs/common' ||
        statement.importKind === 'type') continue;
    for (const specifier of statement.specifiers || []) {
      if (specifier.type !== 'ImportSpecifier' || specifier.importKind === 'type') continue;
      const importedName = specifier.imported?.name || specifier.imported?.value;
      const localName = specifier.local?.name;
      if (localName && importedName) bindings.set(localName, importedName);
    }
  }
  return bindings;
}

function nestConstructorDiMap(controllerNode, modulePath, options) {
  const diProperties = {};
  const ctor = (controllerNode.body?.body || []).find((member) =>
    ['ClassMethod', 'ClassPrivateMethod'].includes(member.type) &&
    member.kind === 'constructor'
  );
  if (!ctor) return diProperties;

  const symbols = options.symbolRegistry?.getSymbols?.(modulePath) || [];
  const imports = options.symbolRegistry;
  for (const param of ctor.params || []) {
    const isParamProp = param?.type === 'TSParameterProperty';
    const inner = isParamProp ? param.parameter : param;
    if (inner?.type !== 'Identifier') continue;
    const fieldName = inner.name;
    const typeRef = inner.typeAnnotation?.typeAnnotation;
    const typeName = typeRef?.typeName?.type === 'Identifier'
      ? typeRef.typeName.name
      : null;
    if (!fieldName || !typeName) continue;

    // Resolve typeName locally or via symbol registry import
    const localClass = symbols.find((s) =>
      (s.kind === 'class' || s.kind === 'default-class') && s.localName === typeName
    );
    if (localClass) {
      diProperties[fieldName] = {
        className: localClass.localName,
        targetModulePath: modulePath,
        symbolId: localClass.id
      };
      continue;
    }
    const relation = imports?.getImport?.(modulePath, typeName);
    if (relation?.resolutionStatus === 'resolved' && relation.targetModulePath) {
      const targetSymbols = imports.getSymbols(relation.targetModulePath) || [];
      const targetClass = targetSymbols.find((s) =>
        s.id === relation.symbolId ||
        ((s.kind === 'class' || s.kind === 'default-class') &&
          (s.exportedName === relation.importedName || s.localName === relation.importedName))
      );
      diProperties[fieldName] = {
        className: targetClass?.localName || relation.importedName || typeName,
        targetModulePath: relation.targetModulePath,
        symbolId: targetClass?.id || relation.symbolId || null
      };
    }
  }
  return diProperties;
}

function nestParameterSources(methodNode, bindings) {
  const sources = [];
  for (const [parameterIndex, parameter] of (methodNode.params || []).entries()) {
    const decorators = parameter.type === 'TSParameterProperty'
      ? parameter.parameter?.decorators || []
      : parameter.decorators || [];
    for (const decorator of decorators) {
      const importedName = bindings.get(decoratorCallName(decorator));
      const property = NEST_PARAMETER_DECORATORS.get(importedName);
      if (!property) {
        if (importedName === 'Req' || importedName === 'Request') {
          sources.push({ parameterIndex, requestObject: true });
        }
        continue;
      }
      const expression = decorator.expression;
      const sourceKey = expression?.type === 'CallExpression'
        ? getStringValue(expression.arguments?.[0])
        : null;
      sources.push({ parameterIndex, property, sourceKey });
    }
  }
  return sources;
}

function requireModule(node, specifier) {
  return node?.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    node.callee.name === 'require' &&
    getStringValue(node.arguments?.[0]) === specifier;
}

function isStaticPath(node) {
  if (!node) return false;
  if (node.type === 'StringLiteral' || node.type === 'RegExpLiteral') return true;
  if (node.type === 'TemplateLiteral') return node.expressions?.length === 0;
  if (node.type === 'ArrayExpression') {
    return node.elements?.every((item) => item && isStaticPath(item)) || false;
  }
  return false;
}

function declarationNames(node, names = []) {
  if (!node) return names;
  if (node.type === 'Identifier') {
    names.push(node.name);
  } else if (node.type === 'ObjectPattern') {
    for (const property of node.properties || []) {
      if (property.type === 'RestElement') declarationNames(property.argument, names);
      else declarationNames(property.value, names);
    }
  } else if (node.type === 'ArrayPattern') {
    for (const element of node.elements || []) declarationNames(element, names);
  } else if (node.type === 'AssignmentPattern') {
    declarationNames(node.left, names);
  } else if (node.type === 'RestElement') {
    declarationNames(node.argument, names);
  } else if (node.type === 'TSParameterProperty') {
    declarationNames(node.parameter, names);
  }
  return names;
}

function rootIdentifier(node) {
  let current = node;
  while (current?.type === 'MemberExpression') current = current.object;
  return current?.type === 'Identifier' ? current.name : null;
}

function collectFrameworkBindings(ast, budgetManager, limitations) {
  const expressBindings = new Set();
  const fastifyBindings = new Set();
  const koaFactoryBindings = new Set();
  const routerFactoryBindings = new Set();
  const koaRouterFactoryBindings = new Set();
  const routerBindings = new Set();
  const routerCandidates = new Set();
  const koaAppCandidates = new Set();
  const koaRouterCandidates = new Set();
  const fastifyServerCandidates = new Set();
  const declarations = new Map();
  const variableDeclarators = [];
  const calls = [];
  const reassignedBindings = new Set();
  const mutatedObjects = new Set();
  const aliasSources = new Map();
  const aliasesBySource = new Map();

  const recordDeclaration = (name) => {
    declarations.set(name, (declarations.get(name) || 0) + 1);
  };
  const registerRouterFactory = (name) => {
    if (name) routerFactoryBindings.add(name);
  };

  let visits = 0;
  let stoppedForDuration = false;
  const traversal = walkAST(ast, {
    enter(_node, _parent, context) {
      visits++;
      if (visits % 128 !== 0) return;
      const duration = budgetManager?.check('maxAnalysisDurationMs');
      if (duration && !duration.allowed) {
        addUnique(limitations, duration.code);
        stoppedForDuration = true;
        context.stop();
      }
    },
    ImportDeclaration(node) {
      const source = node.source?.value;
      if (source === KOA_MODULE) {
        for (const specifier of node.specifiers || []) {
          if (node.importKind === 'type' || specifier.importKind === 'type') continue;
          if (specifier.type !== 'ImportDefaultSpecifier' &&
              specifier.type !== 'ImportNamespaceSpecifier') continue;
          const localName = specifier.local?.name;
          if (!localName) continue;
          recordDeclaration(localName);
          koaFactoryBindings.add(localName);
        }
        return;
      }
      if (source === KOA_ROUTER_MODULE) {
        for (const specifier of node.specifiers || []) {
          if (node.importKind === 'type' || specifier.importKind === 'type') continue;
          if (specifier.type !== 'ImportDefaultSpecifier' &&
              specifier.type !== 'ImportNamespaceSpecifier') continue;
          const localName = specifier.local?.name;
          if (!localName) continue;
          recordDeclaration(localName);
          koaRouterFactoryBindings.add(localName);
        }
        return;
      }
      if (source !== EXPRESS_MODULE && source !== FASTIFY_MODULE) return;
      for (const specifier of node.specifiers || []) {
        if (node.importKind === 'type' || specifier.importKind === 'type') continue;
        const localName = specifier.local?.name;
        if (!localName) continue;
        recordDeclaration(localName);
        if (source === FASTIFY_MODULE) {
          if (specifier.type === 'ImportDefaultSpecifier' ||
              specifier.type === 'ImportNamespaceSpecifier') {
            fastifyBindings.add(localName);
          }
          continue;
        }
        if (specifier.type === 'ImportSpecifier') {
          const importedName = specifier.imported?.name || specifier.imported?.value;
          if (importedName === 'Router') {
            registerRouterFactory(localName);
          } else if (importedName === 'default') {
            expressBindings.add(localName);
          }
        } else {
          expressBindings.add(localName);
        }
      }
    },
    VariableDeclarator(node) {
      variableDeclarators.push(node);
      for (const name of declarationNames(node.id)) recordDeclaration(name);
      if (node.id?.type === 'Identifier' && node.init?.type === 'Identifier') {
        aliasSources.set(node.id.name, node.init.name);
        if (!aliasesBySource.has(node.init.name)) aliasesBySource.set(node.init.name, new Set());
        aliasesBySource.get(node.init.name).add(node.id.name);
      }
    },
    AssignmentExpression(node) {
      if (node.left?.type === 'Identifier') reassignedBindings.add(node.left.name);
      else if (node.left?.type === 'MemberExpression') {
        const name = rootIdentifier(node.left.object);
        if (name) mutatedObjects.add(name);
      } else {
        for (const name of declarationNames(node.left)) reassignedBindings.add(name);
      }
    },
    ForInStatement(node) {
      if (node.left?.type !== 'VariableDeclaration') {
        for (const name of declarationNames(node.left)) reassignedBindings.add(name);
      }
    },
    ForOfStatement(node) {
      if (node.left?.type !== 'VariableDeclaration') {
        for (const name of declarationNames(node.left)) reassignedBindings.add(name);
      }
    },
    UpdateExpression(node) {
      if (node.argument?.type === 'Identifier') reassignedBindings.add(node.argument.name);
    },
    UnaryExpression(node) {
      if (node.operator === 'delete' && node.argument?.type === 'MemberExpression') {
        const name = rootIdentifier(node.argument.object);
        if (name) mutatedObjects.add(name);
      }
    },
    CallExpression(node) {
      calls.push(node);
      const owner = node.callee?.type === 'MemberExpression' &&
        node.callee.object?.type === 'Identifier'
        ? node.callee.object.name
        : null;
      const method = staticMemberName(node.callee);
      const reflectiveMutation =
        (owner === 'Object' && ['assign', 'defineProperty'].includes(method)) ||
        (owner === 'Reflect' && method === 'set');
      const target = reflectiveMutation ? node.arguments?.[0] : null;
      const name = target?.type === 'Identifier' ? target.name : rootIdentifier(target);
      if (name) mutatedObjects.add(name);
    },
    FunctionDeclaration(node) {
      if (node.id?.name) recordDeclaration(node.id.name);
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    FunctionExpression(node) {
      if (node.id?.name) recordDeclaration(node.id.name);
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    ArrowFunctionExpression(node) {
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    ObjectMethod(node) {
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    ClassMethod(node) {
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    ClassPrivateMethod(node) {
      for (const param of node.params || []) {
        for (const name of declarationNames(param)) recordDeclaration(name);
      }
    },
    CatchClause(node) {
      for (const name of declarationNames(node.param)) recordDeclaration(name);
    }
  });
  if (traversal.nodeLimitExceeded || traversal.depthLimitExceeded) {
    addUnique(limitations, 'framework_discovery_traversal_limit_exceeded');
  }
  if (stoppedForDuration) {
    return {
      routerBindings,
      koaAppBindings: new Set(),
      koaRouterBindings: new Set(),
      fastifyServerBindings: new Set(),
      isExpressFactory: () => false,
      isFastifyFactory: () => false,
      isRouterFactoryCall: () => false,
      declarations,
      stoppedForDuration
    };
  }

  for (const declarator of variableDeclarators) {
    const init = declarator.init;
    if (declarator.id?.type === 'Identifier') {
      if (requireModule(init, EXPRESS_MODULE)) expressBindings.add(declarator.id.name);
      if (requireModule(init, FASTIFY_MODULE)) fastifyBindings.add(declarator.id.name);
      if (requireModule(init, KOA_MODULE)) koaFactoryBindings.add(declarator.id.name);
      if (requireModule(init, KOA_ROUTER_MODULE)) {
        koaRouterFactoryBindings.add(declarator.id.name);
      }
    } else if (declarator.id?.type === 'ObjectPattern' && requireModule(init, EXPRESS_MODULE)) {
      for (const property of declarator.id.properties || []) {
        const importedName = property.key?.name || getStringValue(property.key);
        const local = property.value?.type === 'Identifier' ? property.value.name : null;
        if (importedName === 'Router') registerRouterFactory(local);
      }
    }
  }

  const usable = (name) =>
    declarations.get(name) === 1 && !reassignedBindings.has(name);
  const isExpressFactory = (node) => {
    if (node?.type === 'Identifier') return expressBindings.has(node.name) && usable(node.name);
    if (node?.type === 'CallExpression' && requireModule(node, EXPRESS_MODULE)) return true;
    return false;
  };
  const isFastifyFactory = (node) => {
    if (node?.type === 'Identifier') return fastifyBindings.has(node.name) && usable(node.name);
    if (node?.type === 'CallExpression' && requireModule(node, FASTIFY_MODULE)) return true;
    return false;
  };
  const isKoaFactory = (node) => {
    if (node?.type === 'Identifier') {
      return koaFactoryBindings.has(node.name) && usable(node.name);
    }
    return requireModule(node, KOA_MODULE);
  };
  const isKoaFactoryCall = (node) =>
    ['CallExpression', 'NewExpression'].includes(node?.type) &&
    isKoaFactory(node.callee);
  const isKoaRouterFactory = (node) => {
    if (node?.type === 'Identifier') {
      return koaRouterFactoryBindings.has(node.name) && usable(node.name);
    }
    return requireModule(node, KOA_ROUTER_MODULE);
  };
  const isRouterFactory = (node) => {
    if (node?.type === 'Identifier') {
      return (routerFactoryBindings.has(node.name) ||
        koaRouterFactoryBindings.has(node.name)) && usable(node.name);
    }
    if (node?.type === 'MemberExpression') {
      return staticMemberName(node) === 'Router' &&
        (isExpressFactory(node.object) || requireModule(node.object, EXPRESS_MODULE));
    }
    return isKoaRouterFactory(node);
  };
  const isRouterFactoryCall = (node) =>
    ['CallExpression', 'NewExpression'].includes(node?.type) &&
    isRouterFactory(node.callee);
  const isKoaRouterFactoryCall = (node) =>
    ['CallExpression', 'NewExpression'].includes(node?.type) &&
    isKoaRouterFactory(node.callee);

  const isExpressAppCall = (node) =>
    node?.type === 'CallExpression' && isExpressFactory(node.callee);
  const isFastifyAppCall = (node) =>
    node?.type === 'CallExpression' && isFastifyFactory(node.callee);

  for (let pass = 0; pass < 2; pass++) {
    const addBinding = (set, name) => {
      if (name && usable(name)) {
        set.add(name);
      }
    };
    for (const declarator of variableDeclarators) {
      if (declarator.id?.type !== 'Identifier') continue;
      const name = declarator.id.name;
      const init = declarator.init;
      if (init?.type === 'Identifier') {
        if (isExpressFactory(init)) addBinding(expressBindings, name);
        if (isFastifyFactory(init)) addBinding(fastifyBindings, name);
        if (isKoaFactory(init)) addBinding(koaFactoryBindings, name);
        if (isRouterFactory(init)) addBinding(routerFactoryBindings, name);
        if (isKoaRouterFactory(init)) addBinding(koaRouterFactoryBindings, name);
        if (routerCandidates.has(init.name)) addBinding(routerCandidates, name);
        if (koaAppCandidates.has(init.name)) {
          addBinding(koaAppCandidates, name);
          addBinding(routerCandidates, name);
        }
        if (koaRouterCandidates.has(init.name)) {
          addBinding(koaRouterCandidates, name);
          addBinding(routerCandidates, name);
        }
        if (fastifyServerCandidates.has(init.name)) {
          addBinding(fastifyServerCandidates, name);
          addBinding(routerCandidates, name);
        }
      }
      if (isExpressAppCall(init) || isRouterFactoryCall(init)) {
        addBinding(routerCandidates, name);
      }
      if (isKoaFactoryCall(init)) {
        addBinding(routerCandidates, name);
        addBinding(koaAppCandidates, name);
      }
      if (isKoaRouterFactoryCall(init)) {
        addBinding(routerCandidates, name);
        addBinding(koaRouterCandidates, name);
      }
      if (isFastifyAppCall(init)) {
        addBinding(fastifyServerCandidates, name);
        addBinding(routerCandidates, name);
      }
    }
  }

  const reachesMutatedObject = (name, visited = new Set()) => {
    if (visited.has(name)) return false;
    visited.add(name);
    if (mutatedObjects.has(name)) return true;
    const source = aliasSources.get(name);
    if (source && reachesMutatedObject(source, visited)) return true;
    for (const alias of aliasesBySource.get(name) || []) {
      if (reachesMutatedObject(alias, visited)) return true;
    }
    return false;
  };
  const preliminaryRouterBindings = new Set(
    [...routerCandidates].filter((name) =>
      usable(name) && !reachesMutatedObject(name)
    )
  );
  const isPreliminaryRouterReceiver = (node) =>
    (node?.type === 'Identifier' && preliminaryRouterBindings.has(node.name)) ||
    isRouterFactoryCall(node);
  for (const call of calls) {
    const callee = call.callee;
    const method = callee?.type === 'MemberExpression'
      ? staticMemberName(callee)
      : null;
    const receiverVerified = callee?.type === 'MemberExpression' &&
      isPreliminaryRouterReceiver(callee.object);
    const isKoaRoutesCall =
      receiverVerified &&
      callee.object?.type === 'Identifier' &&
      koaRouterCandidates.has(callee.object.name) &&
      method === 'routes';
    if (receiverVerified &&
        (FRAMEWORK_ROUTE_METHODS.has(method) || method === 'route' || isKoaRoutesCall)) {
      continue;
    }
    for (const argument of call.arguments || []) {
      const isKoaMountedRoutes =
        argument?.type === 'CallExpression' &&
        argument.callee?.type === 'MemberExpression' &&
        staticMemberName(argument.callee) === 'routes' &&
        argument.callee.object?.type === 'Identifier' &&
        koaRouterCandidates.has(argument.callee.object.name);
      if (isKoaMountedRoutes) continue;
      if (argument?.type === 'Identifier' &&
          routerCandidates.has(argument.name) &&
          callee?.type === 'MemberExpression' &&
          FRAMEWORK_ROUTE_METHODS.has(staticMemberName(callee))) {
        // Mounted sub-router argument in router.use('/prefix', subRouter)
        continue;
      }
      if (argument?.type === 'Identifier' && routerCandidates.has(argument.name)) {
        mutatedObjects.add(argument.name);
      }
    }
  }
  for (const name of routerCandidates) {
    if (usable(name) && !reachesMutatedObject(name)) routerBindings.add(name);
  }
  for (const name of koaRouterCandidates) {
    if (usable(name) && !reachesMutatedObject(name)) {
      routerBindings.add(name);
    }
  }
  const koaAppBindings = new Set(
    [...koaAppCandidates].filter((name) =>
      usable(name) && !reachesMutatedObject(name)
    )
  );
  const koaRouterBindings = new Set(
    [...koaRouterCandidates].filter((name) =>
      usable(name) && !reachesMutatedObject(name)
    )
  );
  const fastifyServerBindings = new Set(
    [...fastifyServerCandidates].filter((name) =>
      usable(name) && !reachesMutatedObject(name)
    )
  );

  return {
    routerBindings: new Set([...routerBindings].filter(usable)),
    routerCandidates,
    koaAppBindings,
    koaRouterBindings,
    fastifyServerBindings,
    isExpressFactory,
    isFastifyFactory,
    isRouterFactoryCall,
    declarations,
    reassignedBindings,
    mutatedObjects,
    reachesMutatedObject,
    stoppedForDuration
  };
}

function resolveFunctionReference(node, modulePath, options) {
  const registry = options.functionRegistries.get(modulePath);
  const descriptorsBySymbolId = options.functionDescriptorsBySymbolId;
  if (!node) return { status: 'unresolved' };
  if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression' || node.type === 'ObjectMethod' ||
      node.type === 'ClassMethod' || node.type === 'ClassPrivateMethod') {
    return { status: 'resolved', node, modulePath, importExport: null };
  }

  if (node.type === 'Identifier') {
    const localDescriptor = registry?.getFunction(node.name);
    if (localDescriptor?.node) {
      return {
        status: 'resolved',
        node: localDescriptor.node,
        modulePath,
        importExport: null
      };
    }
    return resolveImportedReference(node.name, null, modulePath, options);
  }

  if (node.type === 'MemberExpression') {
    const memberName = staticMemberName(node);
    if (!memberName || node.object?.type !== 'Identifier') return { status: 'unresolved' };
    const localName = node.object.name;
    const localDescriptor = registry?.getFunction(`${localName}.${memberName}`);
    if (localDescriptor?.node) {
      return {
        status: 'resolved',
        node: localDescriptor.node,
        modulePath,
        importExport: null
      };
    }
    return resolveImportedReference(localName, memberName, modulePath, options);
  }

  return { status: 'unresolved' };
}

function resolveReExportedFunction(specifier, sourceSpecifier, modulePath, options) {
  const exportedName = specifier.exported?.name || specifier.exported?.value;
  if (typeof options.symbolRegistry?.resolveExport !== 'function') {
    return { status: 'unresolved' };
  }
  const resolution = options.symbolRegistry.resolveExport(modulePath, exportedName, { report: false });
  if (resolution.status !== 'resolved' || !resolution.symbol) {
    return { status: resolution.status };
  }
  const symbol = resolution.symbol;
  const descriptor = options.functionDescriptorsBySymbolId?.get(symbol.id);
  const node = descriptor?.node || symbol.node;
  if (!node || ![
    'FunctionDeclaration',
    'FunctionExpression',
    'ArrowFunctionExpression'
  ].includes(node.type)) {
    return { status: 'unresolved' };
  }
  return {
    status: 'resolved',
    node,
    modulePath: symbol.modulePath,
    importExport: {
      sourceSpecifier,
      localName: specifier.local?.name || specifier.local?.value || exportedName,
      importedName: specifier.local?.name || specifier.local?.value || exportedName,
      exportedName,
      reExportChain: (resolution.reExportChain || []).map((item) => ({ ...item }))
    }
  };
}

function resolveImportedReference(localName, memberName, modulePath, options) {
  const relation = options.symbolRegistry.getImport(modulePath, localName);
  if (!relation) return { status: 'unresolved' };
  if (relation.resolutionStatus === 'external') return { status: 'external' };
  if (relation.resolutionStatus === 'ambiguous') return { status: 'ambiguous' };
  if (relation.resolutionStatus !== 'resolved' || !relation.targetModulePath) {
    return { status: 'unresolved' };
  }

  let symbol = null;
  let reExportChain = relation.reExportChain || [];
  if (relation.isNamespace) {
    if (!memberName) {
      const localImport = options.symbolRegistry.getSymbols(modulePath)
        .find((candidate) => candidate.id === relation.localSymbolId);
      if (localImport?.node?.type === 'ImportNamespaceSpecifier') {
        return { status: 'unresolved' };
      }
    }
    const exported = options.symbolRegistry.resolveExport(
      relation.targetModulePath,
      memberName || 'default',
      { report: false }
    );
    if (exported.status !== 'resolved') return { status: exported.status };
    symbol = exported.symbol;
    reExportChain = exported.reExportChain || [];
  } else {
    const resolved = relation.symbolId
      ? options.symbolRegistry.getSymbols(relation.targetModulePath)
        .find((candidate) => candidate.id === relation.symbolId)
      : null;
    symbol = resolved;
  }

  let descriptor = symbol ? options.functionDescriptorsBySymbolId.get(symbol.id) : null;
  if ((!descriptor || !descriptor.node) && memberName && symbol) {
    const targetRegistry = options.functionRegistries.get(relation.targetModulePath);
    descriptor = targetRegistry?.getFunction(`${symbol.localName}.${memberName}`) ||
      targetRegistry?.getFunction(`${symbol.exportedName}.${memberName}`);
  }
  if (!descriptor?.node) return { status: 'unresolved' };

  return {
    status: 'resolved',
    node: descriptor.node,
    modulePath: relation.targetModulePath,
    importExport: {
      sourceSpecifier: relation.sourceSpecifier,
      localName,
      importedName: relation.isNamespace ? (memberName || 'default') : relation.importedName,
      exportedName: memberName || relation.importedName,
      reExportChain: reExportChain.map((item) => ({ ...item }))
    }
  };
}

function flattenHandlerCandidates(node, result = []) {
  if (node?.type === 'ArrayExpression') {
    for (const item of node.elements || []) {
      if (item?.type === 'SpreadElement') result.push({ node: item, spread: true });
      else if (item) flattenHandlerCandidates(item, result);
    }
  } else {
    result.push({ node, spread: node?.type === 'SpreadElement' });
  }
  return result;
}

function routeBuilderReceiver(node, isRouterReceiver) {
  return node?.type === 'CallExpression' &&
    node.callee?.type === 'MemberExpression' &&
    staticMemberName(node.callee) === 'route' &&
    isRouterReceiver(node.callee.object);
}

function isRouterReceiver(node, frameworkBindings) {
  if (node?.type === 'Identifier') {
    return frameworkBindings.routerBindings.has(node.name) &&
      frameworkBindings.declarations.get(node.name) === 1;
  }
  return frameworkBindings.isRouterFactoryCall(node);
}

function registrationMethod(node) {
  const property = staticMemberName(node);
  return property && FRAMEWORK_ROUTE_METHODS.has(property) ? property : null;
}

function hasHandlerCandidate(args, method, chainedRoute) {
  const candidates = chainedRoute || method === 'use' ? args : args.slice(1);
  return candidates.some((argument) =>
    argument?.type === 'FunctionExpression' ||
    argument?.type === 'ArrowFunctionExpression' ||
    argument?.type === 'Identifier' ||
    argument?.type === 'MemberExpression' ||
    argument?.type === 'ArrayExpression'
  );
}

function addEntry(entriesByModule, target, registration) {
  let moduleEntries = entriesByModule.get(target.modulePath);
  if (!moduleEntries) {
    moduleEntries = new Map();
    entriesByModule.set(target.modulePath, moduleEntries);
  }
  let registrations = moduleEntries.get(target.node);
  if (!registrations) {
    registrations = [];
    moduleEntries.set(target.node, registrations);
  }
  const key = `${registration.modulePath}:${registration.line}:${registration.method}:${registration.importExport?.localName || ''}`;
  if (!registrations.some((item) => item.key === key)) {
    registrations.push({
      ...registration,
      handlerModulePath: target.modulePath,
      key
    });
    registrations.sort((left, right) => left.key.localeCompare(right.key));
  }
}

function addNextMiddlewareEntryPoint(ast, modulePath, options, entriesByModule, limitations) {
  if (!NEXT_MIDDLEWARE_PATH.test(modulePath)) return;
  let reference = null;
  let statementNode = null;
  for (const statement of ast.program?.body || []) {
    if (statement.type === 'ExportNamedDeclaration') {
      const decl = statement.declaration;
      if (decl?.type === 'FunctionDeclaration' && decl.id?.name === 'middleware') {
        reference = decl;
        statementNode = statement;
        break;
      }
      if (decl?.type === 'VariableDeclaration') {
        const match = (decl.declarations || []).find((v) => v.id?.name === 'middleware');
        if (match?.init) {
          reference = match.init;
          statementNode = statement;
          break;
        }
      }
      const spec = (statement.specifiers || []).find((s) =>
        (s.exported?.name || s.exported?.value) === 'middleware'
      );
      if (spec) {
        reference = spec.local || spec.exported;
        statementNode = statement;
        break;
      }
    } else if (statement.type === 'ExportDefaultDeclaration') {
      reference = statement.declaration;
      statementNode = statement;
    }
  }
  if (!reference || !statementNode) {
    addUnique(limitations, 'framework_handler_unresolved');
    return;
  }
  const resolved = resolveFunctionReference(reference, modulePath, options);
  if (resolved.status !== 'resolved') {
    addUnique(limitations, resolved.status === 'ambiguous'
      ? 'framework_handler_ambiguous'
      : 'framework_handler_unresolved');
    return;
  }
  const location = getNodeLocation(statementNode);
  addEntry(entriesByModule, resolved, {
    modulePath,
    line: location.line,
    column: location.column,
    method: 'next-middleware',
    frameworkName: 'Next.js Middleware',
    importExport: resolved.importExport
  });
}

function addNextPagesApiEntryPoint(ast, modulePath, options, entriesByModule, limitations) {
  if (!NEXT_PAGES_API_PATH.test(modulePath)) return;
  const defaultExport = ast.program?.body?.find((statement) =>
    statement.type === 'ExportDefaultDeclaration'
  );
  if (!defaultExport) {
    addUnique(limitations, 'framework_handler_unresolved');
    return;
  }
  const resolved = resolveFunctionReference(defaultExport.declaration, modulePath, options);
  if (resolved.status !== 'resolved') {
    addUnique(limitations, resolved.status === 'ambiguous'
      ? 'framework_handler_ambiguous'
      : 'framework_handler_unresolved');
    return;
  }
  const location = getNodeLocation(defaultExport);
  addEntry(entriesByModule, resolved, {
    modulePath,
    line: location.line,
    column: location.column,
    method: 'next-api',
    frameworkName: 'Next.js Pages API',
    importExport: resolved.importExport
  });
}

function addNextAppRouteEntryPoints(ast, modulePath, options, entriesByModule, limitations) {
  if (!NEXT_APP_ROUTE_PATH.test(modulePath)) return;
  const routeHandlers = [];
  for (const statement of ast.program?.body || []) {
    if (statement.type !== 'ExportNamedDeclaration') continue;
    const declaration = statement.declaration;
    if (declaration?.type === 'FunctionDeclaration' &&
        NEXT_APP_HTTP_METHODS.has(declaration.id?.name)) {
      routeHandlers.push({ method: declaration.id.name, reference: declaration });
    } else if (declaration?.type === 'VariableDeclaration') {
      for (const variable of declaration.declarations || []) {
        if (NEXT_APP_HTTP_METHODS.has(variable.id?.name) &&
            ['ArrowFunctionExpression', 'FunctionExpression'].includes(variable.init?.type)) {
          routeHandlers.push({ method: variable.id.name, reference: variable.init });
        }
      }
    }
    for (const specifier of statement.specifiers || []) {
      const method = specifier.exported?.name || specifier.exported?.value;
      if (NEXT_APP_HTTP_METHODS.has(method)) {
        routeHandlers.push({
          method,
          reference: specifier.local,
          ...(statement.source
            ? {
              resolved: resolveReExportedFunction(
                specifier,
                statement.source.value,
                modulePath,
                options
              )
            }
            : {})
        });
      }
    }
  }

  if (routeHandlers.length === 0) {
    addUnique(limitations, 'framework_handler_unresolved');
    return;
  }
  let resolvedCount = 0;
  for (const { method, reference, resolved: exportedReference } of routeHandlers) {
    const resolved = exportedReference || resolveFunctionReference(reference, modulePath, options);
    if (resolved.status !== 'resolved') {
      addUnique(limitations, resolved.status === 'ambiguous'
        ? 'framework_handler_ambiguous'
        : 'framework_handler_unresolved');
      continue;
    }
    const location = getNodeLocation(reference);
    addEntry(entriesByModule, resolved, {
      modulePath,
      line: location.line,
      column: location.column,
      method: 'next-app-api',
      httpMethod: method,
      frameworkName: 'Next.js App Router',
      importExport: resolved.importExport
    });
    resolvedCount++;
  }
  if (resolvedCount === 0) addUnique(limitations, 'framework_handler_unresolved');
}

function addNestControllerEntryPoints(ast, modulePath, options, entriesByModule, limitations) {
  const decoratorBindings = nestDecoratorBindings(ast);
  if (![...decoratorBindings.values()].includes('Controller')) return;

  const declarations = [];
  for (const statement of ast.program?.body || []) {
    const declaration = statement.type === 'ExportNamedDeclaration'
      ? statement.declaration
      : statement;
    if (declaration?.type === 'ClassDeclaration') declarations.push(declaration);
  }

  for (const controller of declarations) {
    const isController = (controller.decorators || []).some((decorator) =>
      decoratorBindings.get(decoratorCallName(decorator)) === 'Controller'
    );
    if (!isController) continue;

    const diProperties = nestConstructorDiMap(controller, modulePath, options);
    const classCustomEnhancers = (controller.decorators || []).some((decorator) =>
      ['UseGuards', 'UsePipes', 'UseInterceptors'].includes(
        decoratorBindings.get(decoratorCallName(decorator))
      )
    );

    for (const methodNode of controller.body?.body || []) {
      if (!['ClassMethod', 'ClassPrivateMethod'].includes(methodNode.type) ||
          !methodNode.body) continue;
      const routeDecorator = (methodNode.decorators || []).find((decorator) =>
        NEST_ROUTE_DECORATORS.has(decoratorBindings.get(decoratorCallName(decorator)))
      );
      if (!routeDecorator) continue;

      const methodCustomEnhancers = (methodNode.decorators || []).some((decorator) =>
        ['UseGuards', 'UsePipes', 'UseInterceptors'].includes(
          decoratorBindings.get(decoratorCallName(decorator))
        )
      );
      if (classCustomEnhancers || methodCustomEnhancers) {
        // Custom guards/pipes are not executed or assumed safe sanitizers
        addUnique(limitations, 'framework_middleware_unresolved');
      }

      const importedRouteDecorator = decoratorBindings.get(decoratorCallName(routeDecorator));
      const method = NEST_ROUTE_DECORATORS.get(importedRouteDecorator);
      const parameterSources = nestParameterSources(methodNode, decoratorBindings);
      if (methodNode.params?.length && parameterSources.length === 0) {
        addUnique(limitations, 'unsupported_framework_request_parameter');
      }

      const resolved = resolveFunctionReference(methodNode, modulePath, options);
      if (resolved.status !== 'resolved') {
        addUnique(limitations, resolved.status === 'ambiguous'
          ? 'framework_handler_ambiguous'
          : 'framework_handler_unresolved');
        continue;
      }
      const location = getNodeLocation(routeDecorator);
      addEntry(entriesByModule, resolved, {
        modulePath,
        line: location.line,
        column: location.column,
        method: `nest-${method}`,
        frameworkName: 'NestJS',
        parameterSources,
        diProperties
      });
    }
  }
}

function buildMiddlewareChainItem(resolved, meta = {}) {
  return {
    node: resolved.node,
    modulePath: resolved.modulePath,
    registrationModulePath: meta.registrationModulePath || resolved.modulePath,
    line: meta.line ?? null,
    column: meta.column ?? null,
    method: meta.method || 'use',
    frameworkName: meta.frameworkName || 'Express',
    lifecycleHook: meta.lifecycleHook || null,
    pathPrefix: meta.pathPrefix ?? null,
    importExport: resolved.importExport || null
  };
}

function findReceiverKey(calleeObject, modulePath, bindings) {
  if (calleeObject?.type === 'Identifier' &&
      bindings.routerBindings.has(calleeObject.name) &&
      bindings.declarations.get(calleeObject.name) === 1) {
    return `${modulePath}::${calleeObject.name}`;
  }
  return `${modulePath}::anon@${calleeObject?.start ?? 0}`;
}

function resolveMountedChildRouter(argument, modulePath, bindings, exportedRouters, options) {
  let targetIdentifier = null;
  let isKoaRoutes = false;
  if (argument?.type === 'Identifier') {
    targetIdentifier = argument.name;
  } else if (argument?.type === 'CallExpression' &&
      argument.callee?.type === 'MemberExpression' &&
      staticMemberName(argument.callee) === 'routes' &&
      argument.callee.object?.type === 'Identifier') {
    targetIdentifier = argument.callee.object.name;
    isKoaRoutes = true;
  }
  if (!targetIdentifier) return null;

  if (bindings.routerBindings.has(targetIdentifier) &&
      (!isKoaRoutes || bindings.koaRouterBindings.has(targetIdentifier))) {
    return { targetKey: `${modulePath}::${targetIdentifier}` };
  }
  const relation = options.symbolRegistry?.getImport?.(modulePath, targetIdentifier);
  if (relation?.resolutionStatus === 'resolved' && relation.targetModulePath) {
    const exportedName = relation.isNamespace ? 'default' : (relation.importedName || 'default');
    const routerKey = exportedRouters.get(`${relation.targetModulePath}#${exportedName}`);
    if (routerKey) return { targetKey: routerKey };
  }
  return null;
}

export function discoverFrameworkEntryPoints(options = {}) {
  const entriesByModule = new Map();
  const limitations = options.limitations || [];
  let stoppedForDuration = false;
  const receiverTimeline = new Map(); // receiverKey -> Array<middleware|hook|routeEntry>
  const exportedRouters = new Map(); // `${modulePath}#${exportName}` -> receiverKey
  const mountLinks = []; // { parentKey, childKey, pathPrefix, snapshotCount, orderUncertain }
  const registrationsByReceiver = new Map(); // receiverKey -> Array<{ target, registration, routePath }>

  const modulePaths = [...(options.projectRegistry?.modules?.keys() || [])]
    .map(normalizePosixPath)
    .sort((left, right) => left.localeCompare(right));

  // Pass 1: Collect router bindings & exported routers across modules for cross-file mount resolution
  const bindingsByModule = new Map();
  const astByModule = new Map();
  for (const modulePath of modulePaths) {
    const duration = options.budgetManager?.check('maxAnalysisDurationMs');
    if (duration && !duration.allowed) {
      addUnique(limitations, duration.code);
      stoppedForDuration = true;
      break;
    }
    const parsed = options.projectRegistry.getAst(modulePath, { limitations });
    if (!parsed?.ast) continue;
    const bindings = collectFrameworkBindings(
      parsed.ast,
      options.budgetManager,
      limitations
    );
    if (bindings.stoppedForDuration) {
      stoppedForDuration = true;
      break;
    }
    astByModule.set(modulePath, parsed.ast);
    bindingsByModule.set(modulePath, bindings);

    // Record exported router identifiers so parent apps can mount them via app.use('/prefix', router)
    for (const statement of parsed.ast.program?.body || []) {
      if (statement.type === 'ExportDefaultDeclaration' &&
          statement.declaration?.type === 'Identifier' &&
          bindings.routerBindings.has(statement.declaration.name)) {
        exportedRouters.set(`${modulePath}#default`, `${modulePath}::${statement.declaration.name}`);
      } else if (statement.type === 'ExportNamedDeclaration') {
        for (const decl of statement.declaration?.declarations || []) {
          if (decl.id?.type === 'Identifier' && bindings.routerBindings.has(decl.id.name)) {
            exportedRouters.set(`${modulePath}#${decl.id.name}`, `${modulePath}::${decl.id.name}`);
          }
        }
        for (const spec of statement.specifiers || []) {
          const localName = spec.local?.name;
          const expName = spec.exported?.name || spec.exported?.value || localName;
          if (localName && expName && bindings.routerBindings.has(localName)) {
            exportedRouters.set(`${modulePath}#${expName}`, `${modulePath}::${localName}`);
          }
        }
      } else if (statement.type === 'ExpressionStatement' &&
          statement.expression?.type === 'AssignmentExpression') {
        const assign = statement.expression;
        const leftPath = getMemberExpressionPath(assign.left);
        if (leftPath === 'module.exports' &&
            assign.right?.type === 'Identifier' &&
            bindings.routerBindings.has(assign.right.name)) {
          exportedRouters.set(`${modulePath}#default`, `${modulePath}::${assign.right.name}`);
        } else if (leftPath?.startsWith('exports.') &&
            assign.right?.type === 'Identifier' &&
            bindings.routerBindings.has(assign.right.name)) {
          const expName = leftPath.slice('exports.'.length);
          exportedRouters.set(`${modulePath}#${expName}`, `${modulePath}::${assign.right.name}`);
        }
      }
    }
  }

  for (const modulePath of modulePaths) {
    if (stoppedForDuration) break;
    const ast = astByModule.get(modulePath);
    const bindings = bindingsByModule.get(modulePath);
    if (!ast || !bindings) continue;

    const duration = options.budgetManager?.check('maxAnalysisDurationMs');
    if (duration && !duration.allowed) {
      addUnique(limitations, duration.code);
      stoppedForDuration = true;
      break;
    }

    const CONTROL_FLOW_NODES = new Set([
      'IfStatement',
      'ConditionalExpression',
      'SwitchStatement',
      'ForStatement',
      'ForInStatement',
      'ForOfStatement',
      'WhileStatement',
      'DoWhileStatement',
      'TryStatement',
      'LogicalExpression'
    ]);
    let controlFlowDepth = 0;
    const moduleWork = { count: 0 };
    const traversal = walkAST(ast, {
      enter(node, _parent, context) {
        if (CONTROL_FLOW_NODES.has(node.type)) controlFlowDepth++;
        moduleWork.count++;
        if (moduleWork.count % 128 === 0) {
          const currentDuration = options.budgetManager?.check('maxAnalysisDurationMs');
          if (currentDuration && !currentDuration.allowed) {
            addUnique(limitations, currentDuration.code);
            stoppedForDuration = true;
            context.stop();
            return;
          }
        }

        if (node.type !== 'CallExpression' || node.callee?.type !== 'MemberExpression') return;
        const callee = node.callee;
        const staticMethodName = staticMemberName(callee);
        const fastifyReceiver = callee.object?.type === 'Identifier' &&
          bindings.fastifyServerBindings.has(callee.object.name) &&
          bindings.declarations.get(callee.object.name) === 1;
        const koaAppReceiver = callee.object?.type === 'Identifier' &&
          bindings.koaAppBindings.has(callee.object.name) &&
          bindings.declarations.get(callee.object.name) === 1;
        const koaReceiver = koaAppReceiver || (callee.object?.type === 'Identifier' &&
          bindings.koaRouterBindings.has(callee.object.name) &&
          bindings.declarations.get(callee.object.name) === 1);
        const method = registrationMethod(callee) ||
          (fastifyReceiver && staticMethodName === 'route' ? 'route' : null);
        const chainedRoute = routeBuilderReceiver(
          callee.object,
          (receiver) => isRouterReceiver(receiver, bindings)
        );
        const supportedReceiver = isRouterReceiver(callee.object, bindings) ||
          fastifyReceiver ||
          chainedRoute;
        const args = node.arguments || [];
        if (!supportedReceiver) {
          if (method && hasHandlerCandidate(args, method, chainedRoute)) {
            addUnique(limitations, 'framework_router_identity_ambiguous');
          } else if (staticMethodName === 'addHook' && args.length >= 2) {
            addUnique(limitations, 'framework_router_identity_ambiguous');
          } else if (
            callee.computed &&
            isStaticPath(args[0]) &&
            args.slice(1).some((argument) =>
              argument?.type === 'FunctionExpression' ||
              argument?.type === 'ArrowFunctionExpression' ||
              argument?.type === 'Identifier' ||
              argument?.type === 'MemberExpression'
            )
          ) {
            addUnique(limitations, 'dynamic_route_registration_detected');
            addUnique(limitations, 'framework_router_identity_ambiguous');
          }
          return;
        }

        const inConditionalControlFlow = controlFlowDepth > 0;
        const receiverNode = chainedRoute ? callee.object.callee.object : callee.object;
        const receiverKey = findReceiverKey(receiverNode, modulePath, bindings);
        if (!receiverTimeline.has(receiverKey)) receiverTimeline.set(receiverKey, []);
        const timeline = receiverTimeline.get(receiverKey);

        if (fastifyReceiver && staticMethodName === 'addHook') {
          const lifecycleHook = getStringValue(args[0]);
          if (!lifecycleHook) {
            addUnique(limitations, 'dynamic_framework_hook_registration_detected');
            return;
          }
          if (!FASTIFY_REQUEST_HOOKS.has(lifecycleHook)) {
            if (!FASTIFY_NON_REQUEST_HOOKS.has(lifecycleHook)) {
              addUnique(limitations, 'unsupported_framework_hook');
            }
            return;
          }

          const handlerIndex = args[1]?.type === 'ObjectExpression' ? 2 : 1;
          const handler = args[handlerIndex];
          if (!handler) {
            addUnique(limitations, 'framework_handler_unresolved');
            return;
          }
          const resolved = resolveFunctionReference(handler, modulePath, options);
          if (resolved.status === 'external') {
            addUnique(limitations, 'framework_handler_external_boundary');
            return;
          }
          if (resolved.status !== 'resolved') {
            addUnique(limitations, resolved.status === 'ambiguous'
              ? 'framework_handler_ambiguous'
              : 'framework_handler_unresolved');
            return;
          }
          const hookLocation = getNodeLocation(node);
          const registration = {
            modulePath,
            line: hookLocation.line,
            column: hookLocation.column,
            method: 'fastify-hook',
            frameworkName: 'Fastify',
            lifecycleHook,
            importExport: resolved.importExport,
            middlewareOrderUncertain: inConditionalControlFlow
          };
          addEntry(entriesByModule, resolved, registration);
          if (FASTIFY_PRE_HANDLER_HOOKS.has(lifecycleHook)) {
            if (inConditionalControlFlow) addUnique(limitations, 'framework_middleware_order_uncertain');
            timeline.push({
              kind: 'fastify_hook',
              hookRank: FASTIFY_PRE_HANDLER_HOOKS.get(lifecycleHook),
              item: buildMiddlewareChainItem(resolved, {
                registrationModulePath: modulePath,
                line: hookLocation.line,
                column: hookLocation.column,
                method: 'fastify-hook',
                frameworkName: 'Fastify',
                lifecycleHook
              }),
              orderUncertain: inConditionalControlFlow
            });
          }
          return;
        }

        if (!method) {
          if (callee.computed || staticMethodName === null) {
            addUnique(limitations, 'dynamic_route_registration_detected');
          }
          return;
        }

        let handlerStart = chainedRoute ? 0 : 1;
        let routePathStr = chainedRoute
          ? staticRoutePathString(callee.object.arguments?.[0])
          : staticRoutePathString(args[0]);
        let fastifyRouteHandlers = null;
        let fastifyPreHandlers = null;
        let routeOrderUncertain = inConditionalControlFlow;
        if (fastifyReceiver && method === 'route') {
          const routeOptions = args[0];
          if (routeOptions?.type !== 'ObjectExpression') {
            addUnique(limitations, 'dynamic_route_registration_detected');
            return;
          }
          const routePathNode = (routeOptions.properties || []).find((property) => {
            const key = property.key?.name || getStringValue(property.key);
            return key === 'url' || key === 'path';
          })?.value;
          if (!isStaticPath(routePathNode)) {
            addUnique(limitations, 'dynamic_route_registration_detected');
            routeOrderUncertain = true;
          }
          routePathStr = staticRoutePathString(routePathNode);
          fastifyPreHandlers = [];
          fastifyRouteHandlers = [];
          for (const property of routeOptions.properties || []) {
            const key = property.key?.name || getStringValue(property.key);
            if (key === 'preHandler') {
              fastifyPreHandlers.push(property.value);
            } else if (key === 'handler') {
              fastifyRouteHandlers.push(property.value);
            }
          }
          if (!fastifyPreHandlers.length && !fastifyRouteHandlers.length) {
            addUnique(limitations, 'framework_handler_unresolved');
            return;
          }
          fastifyRouteHandlers = [...fastifyPreHandlers, ...fastifyRouteHandlers];
        }
        if (chainedRoute) {
          const routePath = callee.object.arguments?.[0];
          if (!isStaticPath(routePath)) {
            addUnique(limitations, 'dynamic_route_registration_detected');
            routeOrderUncertain = true;
          }
          if (method === 'use') {
            addUnique(limitations, 'dynamic_route_registration_detected');
            return;
          }
        } else if (method === 'use') {
          if (!args.length) return;
          const first = args[0];
          const firstIsPath = isStaticPath(first);
          const firstIsCandidate = first?.type === 'FunctionExpression' ||
            first?.type === 'ArrowFunctionExpression' ||
            first?.type === 'Identifier' ||
            first?.type === 'MemberExpression' ||
            first?.type === 'ArrayExpression';
          if (firstIsPath) {
            handlerStart = 1;
            routePathStr = staticRoutePathString(first);
          } else if (firstIsCandidate) {
            const resolved = first.type === 'ArrayExpression'
              ? null
              : resolveFunctionReference(first, modulePath, options);
            const mounted = first.type === 'Identifier' || first.type === 'CallExpression'
              ? resolveMountedChildRouter(first, modulePath, bindings, exportedRouters, options)
              : null;
            if (resolved?.status === 'resolved' || mounted || first.type === 'ArrayExpression') {
              handlerStart = 0;
              routePathStr = '/';
            } else if (args.length > 1) {
              handlerStart = 1;
              routePathStr = null;
              routeOrderUncertain = true;
              addUnique(limitations, 'dynamic_route_registration_detected');
            } else {
              handlerStart = 0;
              routePathStr = '/';
              routeOrderUncertain = true;
            }
          } else {
            handlerStart = 1;
            routePathStr = null;
            routeOrderUncertain = true;
            addUnique(limitations, 'dynamic_route_registration_detected');
          }
        } else if (!fastifyRouteHandlers &&
            (!args.length || !isStaticPath(args[0]))) {
          addUnique(limitations, 'dynamic_route_registration_detected');
          routeOrderUncertain = true;
        }

        const routeLocation = getNodeLocation(node);
        const handlerArguments = fastifyRouteHandlers || args.slice(handlerStart);
        const frameworkName = fastifyReceiver ? 'Fastify' : koaReceiver ? 'Koa' : 'Express';
        const precedingSnapshot = timeline.slice();
        const inlineResolvedHandlers = [];

        for (const argument of handlerArguments) {
          if (fastifyReceiver && argument?.type === 'ObjectExpression') continue;
          for (const candidate of flattenHandlerCandidates(argument)) {
            if (candidate.spread) {
              addUnique(limitations, 'dynamic_route_registration_detected');
              addUnique(limitations, 'framework_middleware_order_uncertain');
              routeOrderUncertain = true;
              continue;
            }
            if (method === 'use') {
              const mounted = resolveMountedChildRouter(
                candidate.node,
                modulePath,
                bindings,
                exportedRouters,
                options
              );
              if (mounted) {
                mountLinks.push({
                  parentKey: receiverKey,
                  childKey: mounted.targetKey,
                  pathPrefix: routePathStr || '/',
                  precedingItems: [
                    ...precedingSnapshot,
                    ...inlineResolvedHandlers.map((item) => ({
                      kind: 'use',
                      pathPrefix: routePathStr || '/',
                      item,
                      orderUncertain: routeOrderUncertain
                    }))
                  ],
                  orderUncertain: routeOrderUncertain
                });
                continue;
              }
            }

            const resolved = resolveFunctionReference(candidate.node, modulePath, options);
            if (resolved.status === 'external') {
              addUnique(limitations, 'framework_handler_external_boundary');
              if (method === 'use') {
                timeline.push({ kind: 'unresolved', pathPrefix: routePathStr || '/', orderUncertain: true });
              } else {
                routeOrderUncertain = true;
              }
              continue;
            }
            if (resolved.status !== 'resolved') {
              addUnique(limitations, resolved.status === 'ambiguous'
                ? 'framework_handler_ambiguous'
                : 'framework_handler_unresolved');
              if (method === 'use') {
                addUnique(limitations, 'framework_middleware_unresolved');
                timeline.push({ kind: 'unresolved', pathPrefix: routePathStr || '/', orderUncertain: true });
              } else {
                routeOrderUncertain = true;
              }
              continue;
            }

            // Build ordered middleware chain for this handler callback
            const chain = [];
            let chainUncertain = routeOrderUncertain;
            const targetRoutePath = method === 'use' ? (routePathStr || '/') : routePathStr;
            const fastifyHooks = [];
            for (const entry of precedingSnapshot) {
              if (entry.orderUncertain) chainUncertain = true;
              if (entry.kind === 'unresolved') {
                if (method === 'use' || pathPrefixMatches(entry.pathPrefix, targetRoutePath) !== false) {
                  chainUncertain = true;
                }
                continue;
              }
              if (entry.kind === 'fastify_hook') {
                fastifyHooks.push(entry);
                continue;
              }
              if (entry.kind === 'use') {
                const match = pathPrefixMatches(entry.pathPrefix, targetRoutePath);
                if (match === 'uncertain') {
                  chainUncertain = true;
                } else if (match === true) {
                  chain.push(entry.item);
                }
              }
            }
            if (fastifyHooks.length > 0) {
              fastifyHooks.sort((a, b) => a.hookRank - b.hookRank || (a.item.line || 0) - (b.item.line || 0));
              for (const hookEntry of fastifyHooks) {
                chain.push(hookEntry.item);
              }
            }
            for (const priorInline of inlineResolvedHandlers) {
              chain.push(priorInline);
            }
            if (chain.length > MAX_MIDDLEWARE_CHAIN) {
              addUnique(limitations, 'framework_middleware_chain_limit_exceeded');
              chain.length = MAX_MIDDLEWARE_CHAIN;
              chainUncertain = true;
            }
            if (chainUncertain && chain.length > 0) {
              addUnique(limitations, 'framework_middleware_order_uncertain');
            }

            const registration = {
              modulePath,
              line: routeLocation.line,
              column: routeLocation.column,
              method,
              frameworkName,
              routePath: targetRoutePath,
              importExport: resolved.importExport,
              middlewareChain: chainUncertain ? [] : chain,
              uncertainMiddlewareChain: chainUncertain ? chain : [],
              middlewareOrderUncertain: chainUncertain
            };
            addEntry(entriesByModule, resolved, registration);
            if (!registrationsByReceiver.has(receiverKey)) {
              registrationsByReceiver.set(receiverKey, []);
            }
            registrationsByReceiver.get(receiverKey).push({
              target: resolved,
              routePath: targetRoutePath,
              registration
            });

            const mwItem = buildMiddlewareChainItem(resolved, {
              registrationModulePath: modulePath,
              line: routeLocation.line,
              column: routeLocation.column,
              method,
              frameworkName,
              pathPrefix: routePathStr || '/'
            });
            inlineResolvedHandlers.push(mwItem);
            if (method === 'use') {
              if (inConditionalControlFlow) addUnique(limitations, 'framework_middleware_order_uncertain');
              timeline.push({
                kind: 'use',
                pathPrefix: routePathStr || '/',
                item: mwItem,
                orderUncertain: routeOrderUncertain
              });
            }
          }
        }
      },
      leave(node) {
        if (CONTROL_FLOW_NODES.has(node.type)) controlFlowDepth = Math.max(0, controlFlowDepth - 1);
      }
    });
    if (traversal.nodeLimitExceeded || traversal.depthLimitExceeded) {
      addUnique(limitations, 'framework_discovery_traversal_limit_exceeded');
    }
    if (!stoppedForDuration) {
      addNextPagesApiEntryPoint(ast, modulePath, options, entriesByModule, limitations);
      addNextAppRouteEntryPoints(ast, modulePath, options, entriesByModule, limitations);
      addNextMiddlewareEntryPoint(ast, modulePath, options, entriesByModule, limitations);
      addNestControllerEntryPoints(ast, modulePath, options, entriesByModule, limitations);
    }
  }

  // Pass 2: Propagate parent router `.use(...)` middleware onto mounted child routers
  for (const link of mountLinks) {
    if (link.orderUncertain) {
      addUnique(limitations, 'framework_middleware_order_uncertain');
      continue;
    }
    const childEntries = registrationsByReceiver.get(link.childKey) || [];
    for (const child of childEntries) {
      const reg = child.registration;
      const parentChain = [];
      let uncertain = false;
      for (const prev of link.precedingItems) {
        if (prev.orderUncertain || prev.kind === 'unresolved') {
          uncertain = true;
          continue;
        }
        if (prev.kind === 'use') {
          const composedRoute = link.pathPrefix && link.pathPrefix !== '/' && child.routePath
            ? `${link.pathPrefix.replace(/\/+$/, '')}${child.routePath === '/' ? '' : child.routePath}`
            : child.routePath;
          const match = pathPrefixMatches(prev.pathPrefix, composedRoute || link.pathPrefix);
          if (match === true) parentChain.push(prev.item);
          else if (match === 'uncertain') uncertain = true;
        }
      }
      if (uncertain) {
        reg.middlewareOrderUncertain = true;
        addUnique(limitations, 'framework_middleware_order_uncertain');
      } else if (parentChain.length > 0 && !reg.middlewareOrderUncertain) {
        const merged = [...parentChain, ...(reg.middlewareChain || [])];
        reg.middlewareChain = merged.slice(0, MAX_MIDDLEWARE_CHAIN);
        if (merged.length > MAX_MIDDLEWARE_CHAIN) {
          addUnique(limitations, 'framework_middleware_chain_limit_exceeded');
        }
      }
    }
  }

  return {
    entriesByModule,
    limitations,
    stoppedForDuration,
    entryPointCount: [...entriesByModule.values()]
      .reduce((count, entries) => count + entries.size, 0)
  };
}
