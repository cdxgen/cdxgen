export const getStaticNumberValue = (astNode) => {
  if (!astNode) {
    return undefined;
  }
  if (astNode.type === "NumericLiteral") {
    return astNode.value;
  }
  if (astNode.type === "UnaryExpression" && astNode.operator === "-") {
    const argumentValue = getStaticNumberValue(astNode.argument);
    return typeof argumentValue === "number" ? -argumentValue : undefined;
  }
  return undefined;
};

const getStaticPrimitiveValue = (astNode, getLiteralStringValue) => {
  if (!astNode) {
    return undefined;
  }
  const stringValue = getLiteralStringValue(astNode);
  if (stringValue !== undefined) {
    return stringValue;
  }
  const numberValue = getStaticNumberValue(astNode);
  if (numberValue !== undefined) {
    return numberValue;
  }
  if (astNode.type === "BooleanLiteral") {
    return astNode.value;
  }
  if (astNode.type === "NullLiteral") {
    return null;
  }
  return undefined;
};

/**
 * Flatten a scalar or nested-array value into a single-level array of
 * individual resolved values.
 *
 * @param {*} value Scalar, array, or nested array of values.
 * @returns {Array} Flat array of individual values (empty for undefined).
 */
export const toResolvedValueArray = (value) => {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    return [value];
  }
  return value.flatMap((entry) => toResolvedValueArray(entry));
};

// Resolved objects are deduplicated by content while their property names and
// values add up to at most this many characters, and by identity beyond that.
const MAX_CONTENT_KEY_SIZE = 512;

// Sizes of the objects built by resolveStaticValue(), which are not changed
// afterwards. They share the objects they were built from, so each size is
// recorded once, from the sizes of the members, when the object is built.
const resolvedObjectSizes = new WeakMap();

/**
 * Approximate the serialized size of a resolved value without serializing it.
 *
 * @param {*} value Resolved value to measure.
 * @returns {number} Characters in the property names and values of the value.
 */
const resolvedValueSize = (value) => {
  if (typeof value === "string") {
    return value.length;
  }
  if (Array.isArray(value)) {
    return value.reduce(
      (size, candidate) => size + resolvedValueSize(candidate),
      0,
    );
  }
  if (value && typeof value === "object") {
    return resolvedObjectSizes.get(value) ?? Number.POSITIVE_INFINITY;
  }
  return 1;
};

/**
 * Build a stable dedup key for a resolved value. Primitives and small objects
 * are keyed by a string that is prefixed with the type so that distinct types
 * never collide. Larger objects are their own key, because the size of their
 * serialized form is not bounded by the size of the source.
 *
 * @param {*} value Resolved value to key.
 * @returns {string|object} Stable dedup key (e.g. "string:abc", "object:{...}", or the object itself).
 */
export const resolvedValueKey = (value) => {
  if (value && typeof value === "object") {
    if (resolvedValueSize(value) > MAX_CONTENT_KEY_SIZE) {
      return value;
    }
    return `object:${JSON.stringify(value)}`;
  }
  return `${typeof value}:${String(value)}`;
};

/**
 * Merge one or more scalar/array resolved values into a single deduplicated
 * value, returning a scalar when only one unique value remains.
 *
 * @param {...*} values Resolved values to merge.
 * @returns {*} Merged scalar, deduplicated array, or undefined when empty.
 */
export const mergeResolvedValues = (...values) => {
  const mergedValues = [];
  const seen = new Set();
  for (const value of values) {
    for (const candidate of toResolvedValueArray(value)) {
      const key = resolvedValueKey(candidate);
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      mergedValues.push(candidate);
    }
  }
  if (!mergedValues.length) {
    return undefined;
  }
  return mergedValues.length === 1 ? mergedValues[0] : mergedValues;
};

/**
 * Filter the resolved values within a scalar/array by a predicate and re-merge
 * the surviving values.
 *
 * @param {*} value Scalar or array of resolved values.
 * @param {(candidate: *) => boolean} predicate Predicate function to retain values.
 * @returns {*} Re-merged filtered result.
 */
export const filterResolvedValues = (value, predicate) => {
  return mergeResolvedValues(
    ...toResolvedValueArray(value).filter((candidate) => predicate(candidate)),
  );
};

/**
 * Determine whether every resolved value within a scalar/array satisfies the
 * given predicate.
 *
 * @param {*} value Scalar or array of resolved values.
 * @param {(candidate: *) => boolean} predicate Predicate function to test.
 * @returns {boolean} True when there is at least one value and all satisfy the predicate.
 */
export const hasOnlyResolvedValues = (value, predicate) => {
  const resolvedValues = toResolvedValueArray(value);
  return resolvedValues.length > 0 && resolvedValues.every(predicate);
};

// String transforms compute a value from the scanned source instead of copying
// it, and the result of one statement is the input of the next. Chained
// replacements multiply the length of a string, and a different replacement in
// each arm of a conditional doubles the number of candidates. Algorithm names
// are short and few, so anything larger is left unresolved.
const MAX_TRANSFORMED_STRING_LENGTH = 128;
const MAX_TRANSFORMED_VALUE_COUNT = 32;

const applyStringTransformToResolvedValue = (value, transform) => {
  const candidates = toResolvedValueArray(value);
  if (candidates.length > MAX_TRANSFORMED_VALUE_COUNT) {
    return undefined;
  }
  const transformedValues = [];
  for (const candidate of candidates) {
    if (
      typeof candidate !== "string" ||
      candidate.length > MAX_TRANSFORMED_STRING_LENGTH
    ) {
      continue;
    }
    const transformedValue = transform(candidate);
    if (transformedValue.length <= MAX_TRANSFORMED_STRING_LENGTH) {
      transformedValues.push(transformedValue);
    }
  }
  return mergeResolvedValues(...transformedValues);
};

/**
 * Read a named property from a statically-resolved object or array value,
 * mapping across array elements when the value is an array.
 *
 * @param {object|Array} objectValue Resolved object or array value.
 * @param {string} propertyName Property name to read.
 * @returns {*} The property value, a merged array of results, or undefined.
 */
export const getStaticObjectProperty = (objectValue, propertyName) => {
  if (Array.isArray(objectValue)) {
    return mergeResolvedValues(
      ...objectValue.map((entry) =>
        getStaticObjectProperty(entry, propertyName),
      ),
    );
  }
  if (!objectValue || typeof objectValue !== "object") {
    return undefined;
  }
  return objectValue[propertyName];
};

const intersectResolvedValues = (leftValue, rightValue) => {
  const rightValueKeys = new Set(
    toResolvedValueArray(rightValue).map((value) => resolvedValueKey(value)),
  );
  return mergeResolvedValues(
    ...toResolvedValueArray(leftValue).filter((value) =>
      rightValueKeys.has(resolvedValueKey(value)),
    ),
  );
};

const createStaticNarrowingMap = (identifierName, value) => {
  if (!identifierName || value === undefined) {
    return undefined;
  }
  return new Map([[identifierName, value]]);
};

const mergeStaticNarrowingMapsForAnd = (operandMaps) => {
  const mergedMap = new Map();
  for (const operandMap of operandMaps) {
    for (const [identifierName, value] of operandMap) {
      if (!mergedMap.has(identifierName)) {
        mergedMap.set(identifierName, value);
        continue;
      }
      const intersectedValue = intersectResolvedValues(
        mergedMap.get(identifierName),
        value,
      );
      if (intersectedValue === undefined) {
        return undefined;
      }
      mergedMap.set(identifierName, intersectedValue);
    }
  }
  return mergedMap;
};

const mergeStaticNarrowingMapsForOr = (operandMaps) => {
  const [firstMap] = operandMaps;
  if (operandMaps.some((operandMap) => operandMap.size !== firstMap.size)) {
    return undefined;
  }
  const mergedMap = new Map();
  for (const identifierName of firstMap.keys()) {
    const values = [];
    for (const operandMap of operandMaps) {
      if (!operandMap.has(identifierName)) {
        return undefined;
      }
      values.push(operandMap.get(identifierName));
    }
    mergedMap.set(identifierName, mergeResolvedValues(values));
  }
  return mergedMap;
};

// Flatten a chain of the same logical operator, e.g. `a && b && c`, into its
// operands so that the narrowings are merged once per chain and not once more,
// over everything collected so far, at every operator.
const collectLogicalOperands = (astNode) => {
  const operands = [];
  const pendingNodes = [astNode];
  while (pendingNodes.length) {
    const node = pendingNodes.pop();
    if (
      node?.type === "LogicalExpression" &&
      node.operator === astNode.operator
    ) {
      pendingNodes.push(node.right, node.left);
    } else {
      operands.push(node);
    }
  }
  return operands;
};

const getConditionComparisonIdentifier = (astNode) => {
  return astNode?.type === "Identifier" ? astNode.name : undefined;
};

const getConditionComparisonValue = (astNode, getLiteralStringValue) => {
  return getStaticPrimitiveValue(astNode, getLiteralStringValue);
};

/**
 * Derive narrowed identifier-to-value bindings from a conditional AST node,
 * given whether the branch was taken.
 *
 * Handles parenthesized/type-cast wrappers, logical (&&, ||) and unary (!)
 * expressions, and equality (==, ===, !=, !==) comparisons between an
 * identifier and a literal.
 *
 * @param {object} astNode The conditional AST node to analyze.
 * @param {boolean} branchTaken Whether the consequent (true) or alternate (false) branch applies.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @returns {Map<string, *>|undefined} Map of identifier name to narrowed value, or undefined.
 */
export const deriveStaticNarrowingsFromCondition = (
  astNode,
  branchTaken,
  getLiteralStringValue,
) => {
  if (!astNode) {
    return undefined;
  }
  if (
    [
      "ParenthesizedExpression",
      "TSAsExpression",
      "TSNonNullExpression",
      "TSSatisfiesExpression",
      "TypeCastExpression",
    ].includes(astNode.type)
  ) {
    return deriveStaticNarrowingsFromCondition(
      astNode.expression,
      branchTaken,
      getLiteralStringValue,
    );
  }
  if (astNode.type === "UnaryExpression" && astNode.operator === "!") {
    return deriveStaticNarrowingsFromCondition(
      astNode.argument,
      !branchTaken,
      getLiteralStringValue,
    );
  }
  if (astNode.type === "LogicalExpression") {
    if (!branchTaken || !["&&", "||"].includes(astNode.operator)) {
      return undefined;
    }
    const operandMaps = [];
    for (const operand of collectLogicalOperands(astNode)) {
      const operandMap = deriveStaticNarrowingsFromCondition(
        operand,
        true,
        getLiteralStringValue,
      );
      if (!operandMap) {
        return undefined;
      }
      operandMaps.push(operandMap);
    }
    return astNode.operator === "&&"
      ? mergeStaticNarrowingMapsForAnd(operandMaps)
      : mergeStaticNarrowingMapsForOr(operandMaps);
  }
  if (astNode.type !== "BinaryExpression") {
    return undefined;
  }
  const leftIdentifier = getConditionComparisonIdentifier(astNode.left);
  const rightIdentifier = getConditionComparisonIdentifier(astNode.right);
  const leftValue = getConditionComparisonValue(
    astNode.left,
    getLiteralStringValue,
  );
  const rightValue = getConditionComparisonValue(
    astNode.right,
    getLiteralStringValue,
  );
  const identifierName = leftIdentifier || rightIdentifier;
  const comparisonValue = leftIdentifier ? rightValue : leftValue;
  if (!identifierName || comparisonValue === undefined) {
    return undefined;
  }
  if (["===", "=="].includes(astNode.operator) && branchTaken) {
    return createStaticNarrowingMap(identifierName, comparisonValue);
  }
  if (["!==", "!="].includes(astNode.operator) && !branchTaken) {
    return createStaticNarrowingMap(identifierName, comparisonValue);
  }
  return undefined;
};

// Array literals longer than this resolve to their first elements only.
const MAX_RESOLVED_ARRAY_ELEMENTS = 64;

// Bounds of the same-module helper resolution: a helper takes at most this
// many constant arguments, a helper body holds at most this many return
// statements to read, and the value combinations the arguments of one call
// resolve to stay under this count. Anything wider stays unresolved.
const MAX_HELPER_ARGUMENTS = 8;
const MAX_HELPER_RETURN_NODES = 8;
const MAX_HELPER_COMBINATIONS = 4;

// A body that iterates or guards its returns with try and finally can return
// more values than its return statements state, so a helper with one of
// these stays unread.
const HELPER_BODY_REFUSED_NODE_TYPES = new Set([
  "DoWhileStatement",
  "ForInStatement",
  "ForOfStatement",
  "ForStatement",
  "TryStatement",
  "WhileStatement",
]);

// The parameter list a helper body can be resolved with: every parameter a
// plain identifier, optionally with a default of its own. A rest parameter or
// a destructured parameter never binds, so a helper with one is not collected.
const helperParameterName = (patternNode) => {
  if (patternNode?.type === "Identifier") {
    return { name: patternNode.name };
  }
  if (patternNode?.type === "AssignmentPattern") {
    const innerName = helperParameterName(patternNode.left);
    return innerName
      ? { name: innerName.name, defaultNode: patternNode.right }
      : undefined;
  }
  return undefined;
};

const helperParametersOf = (params) => {
  if (!Array.isArray(params) || params.length > MAX_HELPER_ARGUMENTS) {
    return undefined;
  }
  const parameters = [];
  for (const param of params) {
    const parameter = helperParameterName(param);
    if (!parameter) {
      return undefined;
    }
    parameters.push(parameter);
  }
  return parameters;
};

// The value expressions a function body returns: every return statement the
// body holds, however its ifs nest them, in source order. An arrow with an
// expression body is its own return value.
const helperReturnNodesOf = (body) => {
  if (!body) {
    return undefined;
  }
  if (body.type !== "BlockStatement") {
    return [body];
  }
  const returns = [];
  const pending = [body];
  while (pending.length) {
    const node = pending.pop();
    if (!node || typeof node.type !== "string") {
      continue;
    }
    if (HELPER_BODY_REFUSED_NODE_TYPES.has(node.type)) {
      return undefined;
    }
    if (node.type === "ReturnStatement") {
      if (!node.argument) {
        return undefined;
      }
      returns.push(node.argument);
      continue;
    }
    // The returns of a nested function belong to that function, not to the
    // one being read.
    if (
      node !== body &&
      [
        "ArrowFunctionExpression",
        "FunctionDeclaration",
        "FunctionExpression",
      ].includes(node.type)
    ) {
      continue;
    }
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end") {
        continue;
      }
      const value = node[key];
      if (Array.isArray(value)) {
        for (const entry of value) {
          if (entry && typeof entry.type === "string") {
            pending.push(entry);
          }
        }
      } else if (value && typeof value.type === "string") {
        pending.push(value);
      }
    }
  }
  return returns.length && returns.length <= MAX_HELPER_RETURN_NODES
    ? returns
    : undefined;
};

// The constants a helper body declares at its top level, in source order:
// jose's helpers build the algorithm object in a local `const` before the
// return states it, so the call's resolution reads the local with the
// parameters bound. A body with more than MAX_HELPER_RETURN_NODES of them
// is left to the plain return reading.
const helperBodyLocals = (body) => {
  if (body?.type !== "BlockStatement") {
    return [];
  }
  const locals = [];
  for (const statement of body.body || []) {
    if (statement.type !== "VariableDeclaration") {
      continue;
    }
    for (const declarator of statement.declarations || []) {
      if (declarator.id?.type === "Identifier" && declarator.init) {
        locals.push({ name: declarator.id.name, initNode: declarator.init });
      }
    }
  }
  return locals.length && locals.length <= MAX_HELPER_RETURN_NODES
    ? locals
    : [];
};

/**
 * Collect the same-module helpers whose returned value a call site can read
 * conservatively: functions whose parameters are plain identifiers and whose
 * body binds nothing but plain constants before its return statements. The
 * helper map holds the parameter names, those constants and the return
 * expressions, so a call with constant arguments resolves the returns with
 * the arguments and the body's own constants bound.
 *
 * @param {object} programNode The Program node of the file
 * @returns {Map<string, {parameters: {name: string, defaultNode?: object}[], locals: {name: string, initNode: object}[], returns: object[]}>} Helper bodies by name
 */
export const collectStaticHelperBodies = (programNode) => {
  const helpers = new Map();
  const declaredCounts = new Map();
  const declare = (name, params, body) => {
    if (!name) {
      return;
    }
    declaredCounts.set(name, (declaredCounts.get(name) || 0) + 1);
    const parameters = helperParametersOf(params);
    const returns = body ? helperReturnNodesOf(body) : undefined;
    if (parameters && returns) {
      helpers.set(name, {
        parameters,
        locals: helperBodyLocals(body),
        returns,
      });
    }
  };
  // Only a function the program body itself declares is a helper: a nested
  // function of the same name is another binding.
  for (const statement of programNode?.body || []) {
    const declaration =
      statement?.type === "ExportNamedDeclaration" ||
      statement?.type === "ExportDefaultDeclaration"
        ? statement.declaration
        : statement;
    if (declaration?.type === "FunctionDeclaration") {
      declare(declaration.id?.name, declaration.params, declaration.body);
    } else if (declaration?.type === "VariableDeclaration") {
      for (const declarator of declaration.declarations || []) {
        if (declarator.id?.type !== "Identifier") {
          continue;
        }
        const init = declarator.init;
        if (
          declaration.kind === "const" &&
          (init?.type === "ArrowFunctionExpression" ||
            init?.type === "FunctionExpression")
        ) {
          declare(declarator.id.name, init.params, init.body);
        } else {
          // A `let` or `var` function, or a plain value, still takes the
          // name: a second declaration makes the name ambiguous.
          declaredCounts.set(
            declarator.id.name,
            (declaredCounts.get(declarator.id.name) || 0) +
              (declaration.kind === "const" ? 1 : 2),
          );
        }
      }
    }
  }
  // A name assigned anywhere in the file, or declared more than once at the
  // top level, is not a stable helper.
  const pending = [programNode];
  while (pending.length) {
    const node = pending.pop();
    if (!node || typeof node.type !== "string") {
      continue;
    }
    if (node.type === "AssignmentExpression") {
      for (const name of parameterShadowNames([node.left])) {
        helpers.delete(name);
      }
    } else if (
      node.type === "UpdateExpression" &&
      node.argument?.type === "Identifier"
    ) {
      helpers.delete(node.argument.name);
    }
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end") {
        continue;
      }
      const value = node[key];
      if (Array.isArray(value)) {
        for (const entry of value) {
          if (entry && typeof entry.type === "string") {
            pending.push(entry);
          }
        }
      } else if (value && typeof value.type === "string") {
        pending.push(value);
      }
    }
  }
  for (const [name, count] of declaredCounts) {
    if (count > 1) {
      helpers.delete(name);
    }
  }
  return helpers;
};

// The names a function's parameters bind: every identifier its patterns
// declare. A parameter shadows the outer bindings of the same name at
// runtime, so a body read of one is a read of a value the call did not fix,
// never a read of the module-level binding.
const parameterShadowNames = (params) => {
  const names = new Set();
  const pending = Array.isArray(params) ? [...params] : [];
  while (pending.length) {
    const node = pending.pop();
    if (!node || typeof node.type !== "string") {
      continue;
    }
    switch (node.type) {
      case "Identifier":
        names.add(node.name);
        break;
      case "AssignmentPattern":
        pending.push(node.left);
        break;
      case "RestElement":
        pending.push(node.argument);
        break;
      case "ObjectPattern":
        for (const property of node.properties || []) {
          pending.push(
            property.type === "RestElement"
              ? property.argument
              : property.value,
          );
        }
        break;
      case "ArrayPattern":
        for (const element of node.elements || []) {
          pending.push(element);
        }
        break;
      default:
        break;
    }
  }
  return names;
};

// A name-to-value lookup that layers one helper call's own bindings (the
// call's argument values, then the body's resolved constants) over the
// file's own map, for the duration of that one resolution. A name the layer
// holds is a binding the resolution itself fixed, so an object literal
// inside the helper may read it whatever the file-wide policy says about
// the same name elsewhere. A shadowed name is a parameter no argument and
// no resolvable default binds: it answers present but unknown, so the body
// never reads the file-wide binding of the same name through it.
const layeredValueLookup = (baseMap, overrides, shadowedNames = undefined) => ({
  has: (name) =>
    Boolean(shadowedNames?.has(name)) ||
    overrides.has(name) ||
    baseMap.has(name),
  get: (name) => {
    if (shadowedNames?.has(name)) {
      return undefined;
    }
    return overrides.has(name) ? overrides.get(name) : baseMap.get(name);
  },
  holdsOwn: (name) => !shadowedNames?.has(name) && overrides.has(name),
});

const isPrimitiveResolved = (value) =>
  value === null || ["boolean", "number", "string"].includes(typeof value);

// Shared tail of the resolver arguments, kept in one place so the helper
// branches below stay readable.
const resolverTail = (
  depth,
  memberReadGuard,
  bindingNameFollowable,
  staticHelperReturns,
) => [depth, memberReadGuard, bindingNameFollowable, staticHelperReturns];

// Resolve a call to a same-module helper with constant arguments: every
// argument must resolve to a primitive, the parameter defaults apply for
// arguments the call does not pass, and the value is what the body's return
// expressions resolve to with those bindings. An argument the
// call cannot fix refuses the whole call: a helper result built from an
// unknown value is unknown.
const resolveHelperCallValue = (
  callNode,
  helper,
  staticValueByName,
  getLiteralStringValue,
  getMemberExpressionPropertyName,
  depth,
  memberReadGuard,
  bindingNameFollowable,
  staticHelperReturns,
) => {
  const callArguments = callNode.arguments || [];
  if (callArguments.length > helper.parameters.length) {
    return undefined;
  }
  const overrides = new Map();
  const shadowedNames = new Set();
  let combinations = 1;
  for (let index = 0; index < helper.parameters.length; index++) {
    const parameter = helper.parameters[index];
    const argumentNode = callArguments[index];
    if (argumentNode) {
      if (argumentNode.type === "SpreadElement") {
        return undefined;
      }
      const argumentValue = resolveStaticValue(
        argumentNode,
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        ...resolverTail(
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        ),
      );
      if (!isPrimitiveResolved(argumentValue)) {
        return undefined;
      }
      combinations *= toResolvedValueArray(argumentValue).length;
      if (combinations > MAX_HELPER_COMBINATIONS) {
        return undefined;
      }
      overrides.set(parameter.name, argumentValue);
    } else if (parameter.defaultNode) {
      // An absent argument takes the default it declares.
      const defaultValue = resolveStaticValue(
        parameter.defaultNode,
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        ...resolverTail(
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        ),
      );
      if (isPrimitiveResolved(defaultValue)) {
        overrides.set(parameter.name, defaultValue);
      } else {
        shadowedNames.add(parameter.name);
      }
    } else {
      // Neither the call nor a default fixes this parameter, and at runtime
      // it shadows the outer binding of the same name: the body reads an
      // unknown through it, never the module-level constant.
      shadowedNames.add(parameter.name);
    }
  }
  const lookup = layeredValueLookup(
    staticValueByName,
    overrides,
    shadowedNames,
  );
  // The body's own constants resolve with the parameters bound, in source
  // order, and layer over the file map exactly like the parameters: a
  // constant the body cannot fix shadows the file-wide binding of its name
  // rather than falling through to it.
  for (const local of helper.locals) {
    const localValue = resolveStaticValue(
      local.initNode,
      lookup,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      ...resolverTail(
        depth + 1,
        memberReadGuard,
        bindingNameFollowable,
        staticHelperReturns,
      ),
    );
    if (localValue === undefined) {
      shadowedNames.add(local.name);
    } else {
      overrides.set(local.name, localValue);
    }
  }
  return mergeResolvedValues(
    ...helper.returns
      .slice(0, MAX_HELPER_RETURN_NODES)
      .map((returnNode) =>
        resolveStaticValue(
          returnNode,
          lookup,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          ...resolverTail(
            depth + 1,
            memberReadGuard,
            bindingNameFollowable,
            staticHelperReturns,
          ),
        ),
      ),
  );
};

// Resolve a function valued where it stands: the objects its return
// statements state merge as the alternatives the code names. The parameters
// bind nothing here and shadow the outer bindings of their names, so a
// return that reads one stays as wide as its resolvable parts.
const resolveFunctionReturnValues = (
  functionNode,
  staticValueByName,
  getLiteralStringValue,
  getMemberExpressionPropertyName,
  depth,
  memberReadGuard,
  bindingNameFollowable,
  staticHelperReturns,
) => {
  const returns = helperReturnNodesOf(functionNode.body);
  if (!returns) {
    return undefined;
  }
  const lookup = layeredValueLookup(
    staticValueByName,
    new Map(),
    parameterShadowNames(functionNode.params),
  );
  return mergeResolvedValues(
    ...returns
      .slice(0, MAX_HELPER_RETURN_NODES)
      .map((returnNode) =>
        resolveStaticValue(
          returnNode,
          lookup,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          ...resolverTail(
            depth + 1,
            memberReadGuard,
            bindingNameFollowable,
            staticHelperReturns,
          ),
        ),
      ),
  );
};

/**
 * Best-effort static resolution of an AST node to a concrete value.
 *
 * Resolves literals, identifiers (via the provided name→value map),
 * conditional and logical expressions, member expressions, array and object
 * expressions, template literals, and binary concatenation. Recursion is
 * bounded by a depth limit to avoid unbounded analysis.
 *
 * @param {object} astNode The AST node to resolve.
 * @param {Map<string, *>} staticValueByName Map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @param {number} [depth=0] Current recursion depth (capped internally).
 * @param {((memberNode: object) => boolean)|undefined} [memberReadGuard=undefined] Guard that refuses an unsound member read.
 * @param {((name: string) => boolean)|undefined} [bindingNameFollowable=undefined] When given, a literal position follows a bare identifier only for a name it accepts.
 * @param {{has: function(string): boolean, get: function(string): object}|undefined} [staticHelperReturns=undefined] Lookup of the same-module helper bodies whose returns a call with constant arguments resolves; `has` answers only for a name that means the helper at the call.
 * @returns {*} The resolved value, or undefined when it cannot be determined.
 */
export const resolveStaticValue = (
  astNode,
  staticValueByName,
  getLiteralStringValue,
  getMemberExpressionPropertyName,
  depth = 0,
  memberReadGuard = undefined,
  bindingNameFollowable = undefined,
  staticHelperReturns = undefined,
) => {
  if (!astNode || depth > 6) {
    return undefined;
  }
  const primitiveValue = getStaticPrimitiveValue(
    astNode,
    getLiteralStringValue,
  );
  if (primitiveValue !== undefined) {
    return primitiveValue;
  }
  // `!0`, `-1` and `+alg.slice(-3)`-style numeric coercions of a value the
  // code fixes stay constants under the same rules as the value itself.
  if (astNode.type === "UnaryExpression") {
    const argumentValue = resolveStaticValue(
      astNode.argument,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    // A merged set of alternatives is an array, not one value to negate.
    if (!["string", "number", "boolean"].includes(typeof argumentValue)) {
      return undefined;
    }
    if (astNode.operator === "!") {
      return !argumentValue;
    }
    if (astNode.operator === "-") {
      return typeof argumentValue === "number" ? -argumentValue : undefined;
    }
    if (astNode.operator === "+") {
      if (typeof argumentValue === "number") {
        return argumentValue;
      }
      if (
        typeof argumentValue === "string" &&
        /^-?\d+$/.test(argumentValue.trim())
      ) {
        return Number(argumentValue);
      }
      return undefined;
    }
    return undefined;
  }
  if (astNode.type === "Identifier") {
    if (staticValueByName.has(astNode.name)) {
      return staticValueByName.get(astNode.name);
    }
    return undefined;
  }
  if (
    [
      "ParenthesizedExpression",
      "TSAsExpression",
      "TSNonNullExpression",
      "TSSatisfiesExpression",
      "TypeCastExpression",
    ].includes(astNode.type)
  ) {
    return resolveStaticValue(
      astNode.expression,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
  }
  if (astNode.type === "ConditionalExpression") {
    const testValue = resolveStaticValue(
      astNode.test,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    const consequentValue = resolveStaticValue(
      astNode.consequent,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    const alternateValue = resolveStaticValue(
      astNode.alternate,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    if (typeof testValue === "boolean") {
      return testValue ? consequentValue : alternateValue;
    }
    return mergeResolvedValues(consequentValue, alternateValue);
  }
  if (astNode.type === "LogicalExpression") {
    const leftValue = resolveStaticValue(
      astNode.left,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    const rightValue = resolveStaticValue(
      astNode.right,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    // A computed container read can miss at run time, so the fallback of
    // `HASHES[kind] || "sha256"` stays a candidate beside the strings.
    if (
      ["||", "??"].includes(astNode.operator) &&
      memberReadGuard?.containerRead?.(astNode.left, (indexNode) =>
        resolveStaticValue(
          indexNode,
          staticValueByName,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        ),
      )?.chosen
    ) {
      return mergeResolvedValues(leftValue, rightValue);
    }
    if (astNode.operator === "||") {
      if (leftValue === undefined) {
        return rightValue;
      }
      if (hasOnlyResolvedValues(leftValue, (candidate) => Boolean(candidate))) {
        return leftValue;
      }
      if (hasOnlyResolvedValues(leftValue, (candidate) => !candidate)) {
        return rightValue;
      }
      return mergeResolvedValues(
        filterResolvedValues(leftValue, (candidate) => Boolean(candidate)),
        rightValue,
      );
    }
    if (astNode.operator === "??") {
      if (leftValue === undefined) {
        return rightValue;
      }
      if (
        hasOnlyResolvedValues(
          leftValue,
          (candidate) => candidate !== null && candidate !== undefined,
        )
      ) {
        return leftValue;
      }
      if (
        hasOnlyResolvedValues(
          leftValue,
          (candidate) => candidate === null || candidate === undefined,
        )
      ) {
        return rightValue;
      }
      return mergeResolvedValues(
        filterResolvedValues(
          leftValue,
          (candidate) => candidate !== null && candidate !== undefined,
        ),
        rightValue,
      );
    }
    if (astNode.operator === "&&") {
      if (leftValue === undefined) {
        return undefined;
      }
      if (hasOnlyResolvedValues(leftValue, (candidate) => !candidate)) {
        return leftValue;
      }
      if (hasOnlyResolvedValues(leftValue, (candidate) => Boolean(candidate))) {
        return rightValue;
      }
      return mergeResolvedValues(
        filterResolvedValues(leftValue, (candidate) => !candidate),
        rightValue,
      );
    }
  }
  if (astNode.type === "ArrayExpression") {
    // The elements resolve as alternatives, as a conditional's branches do,
    // so `algorithms: ["RS256", "ES256"]` yields both names. An element that
    // names a binding is not followed when the binding may name an object or
    // may be bound again, for the same reason an object literal's
    // binding-valued property is not: the literal holds a second path to the
    // binding's value, and a write through another path to its object is
    // recorded where this read never looks.
    return mergeResolvedValues(
      ...(astNode.elements || [])
        .slice(0, MAX_RESOLVED_ARRAY_ELEMENTS)
        .map((element) =>
          element &&
          element.type !== "SpreadElement" &&
          !(
            element.type === "Identifier" &&
            bindingNameFollowable &&
            !bindingNameFollowable(element.name) &&
            !staticValueByName.holdsOwn?.(element.name)
          )
            ? resolveStaticValue(
                element,
                staticValueByName,
                getLiteralStringValue,
                getMemberExpressionPropertyName,
                depth + 1,
                memberReadGuard,
                bindingNameFollowable,
                staticHelperReturns,
              )
            : undefined,
        ),
    );
  }
  if (astNode.type === "ObjectExpression") {
    const objectValue = {};
    let objectSize = 0;
    for (const property of astNode.properties || []) {
      if (property.type !== "ObjectProperty") {
        continue;
      }
      const keyName = getMemberExpressionPropertyName(property.key);
      if (!keyName) {
        continue;
      }
      // A property whose value names a binding is not followed when the
      // binding may name an object or may be bound again: the literal holds
      // a second path to the binding's value, and a write through any other
      // path to its object is recorded under its own name, which a read
      // through this literal never consults. A binding written once whose
      // value is a primitive names no object and cannot be rebound, so its
      // name is followed. A string literal, a member read or any
      // other expression states its own path and is unaffected, as is a
      // spread, which resolves nothing either way.
      if (
        property.value?.type === "Identifier" &&
        bindingNameFollowable &&
        !bindingNameFollowable(property.value.name) &&
        // A helper resolution's own binding layer fixes the value a
        // parameter or body constant holds, so the literal reads it.
        !staticValueByName.holdsOwn?.(property.value.name)
      ) {
        continue;
      }
      // A function-valued property resolves through the returns its body
      // states: the algorithm objects a resolver yields for one curve or
      // another are the alternatives the code itself names, so they merge
      // the way a conditional's branches do.
      if (
        staticHelperReturns &&
        (property.value.type === "ArrowFunctionExpression" ||
          property.value.type === "FunctionExpression")
      ) {
        const functionValue = resolveFunctionReturnValues(
          property.value,
          staticValueByName,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          ...resolverTail(
            depth + 1,
            memberReadGuard,
            bindingNameFollowable,
            staticHelperReturns,
          ),
        );
        if (functionValue !== undefined) {
          objectValue[keyName] = functionValue;
          objectSize += keyName.length + resolvedValueSize(functionValue);
          continue;
        }
      }
      const resolvedValue = resolveStaticValue(
        property.value,
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        depth + 1,
        memberReadGuard,
        bindingNameFollowable,
        staticHelperReturns,
      );
      if (resolvedValue !== undefined) {
        objectValue[keyName] = resolvedValue;
        objectSize += keyName.length + resolvedValueSize(resolvedValue);
      }
    }
    if (!Object.keys(objectValue).length) {
      return undefined;
    }
    resolvedObjectSizes.set(objectValue, objectSize);
    return objectValue;
  }
  if (
    astNode.type === "MemberExpression" ||
    astNode.type === "OptionalMemberExpression"
  ) {
    const resolveOperand = (operandNode) =>
      resolveStaticValue(
        operandNode,
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        depth + 1,
        memberReadGuard,
        bindingNameFollowable,
        staticHelperReturns,
      );
    // A read of a container of string literals yields the strings it can
    // pick (issue 5053).
    const contained = memberReadGuard?.containerRead?.(astNode, resolveOperand);
    if (contained && (contained.chosen || contained.values.length)) {
      return mergeResolvedValues(...contained.values);
    }
    const objectValue = resolveStaticValue(
      astNode.object,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    // A read the caller judges unsound in its file stays unresolved (issue
    // 5015): the guard answers for identifier-rooted reads, and everything
    // else passes through.
    if (memberReadGuard && !memberReadGuard(astNode)) {
      return undefined;
    }
    // A list read by a literal index (`NAMES[0]`) resolves when the list
    // does and the index stays inside it (issue 5015). An index the code
    // fixes through a binding resolves the same way (`pick(0)` returning
    // `NAMES[i]` with i bound to the call's constant argument, #5015), and
    // a merged set of alternatives resolves to the merged set of elements.
    if (Array.isArray(objectValue)) {
      let indexValue = getStaticNumberValue(astNode.property);
      if (typeof indexValue !== "number") {
        indexValue = resolveStaticValue(
          astNode.property,
          staticValueByName,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        );
      }
      const indexes = toResolvedValueArray(indexValue).filter(
        (candidate) =>
          typeof candidate === "number" &&
          Number.isInteger(candidate) &&
          candidate >= 0 &&
          candidate < objectValue.length,
      );
      if (indexes.length) {
        const picked = indexes.map((index) => objectValue[index]);
        return picked.length === 1 ? picked[0] : picked;
      }
    }
    let propertyName = getMemberExpressionPropertyName(astNode.property);
    // In `TABLE[key]` the identifier is the variable that holds the property
    // name, not the name itself.
    if (astNode.computed && astNode.property.type === "Identifier") {
      const key = resolveOperand(astNode.property);
      propertyName = ["string", "number"].includes(typeof key)
        ? String(key)
        : undefined;
    }
    if (!propertyName) {
      return undefined;
    }
    return getStaticObjectProperty(objectValue, propertyName);
  }
  // A template whose expressions all resolve builds its string, so
  // `P-${256}` and `P-${SIZE}` with a constant SIZE name an algorithm the
  // way the written form does (issue 5015). An expression that resolves to
  // nothing keeps the whole name unresolved.
  if (astNode.type === "TemplateLiteral") {
    const quasis = astNode.quasis || [];
    let resolved = "";
    for (let index = 0; index < quasis.length; index++) {
      resolved +=
        quasis[index]?.value?.cooked ?? quasis[index]?.value?.raw ?? "";
      if (index < quasis.length - 1) {
        const expressionValue = resolveStaticValue(
          astNode.expressions?.[index],
          staticValueByName,
          getLiteralStringValue,
          getMemberExpressionPropertyName,
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        );
        if (
          typeof expressionValue !== "string" &&
          typeof expressionValue !== "number"
        ) {
          return undefined;
        }
        resolved += String(expressionValue);
        if (resolved.length > MAX_TRANSFORMED_STRING_LENGTH) {
          return undefined;
        }
      }
    }
    return resolved;
  }
  // A name written as a concatenation ("ml-dsa-" + "65") resolves when both
  // sides resolve and the result stays a short string.
  if (
    astNode.type === "BinaryExpression" &&
    astNode.operator === "+" &&
    depth <= 6
  ) {
    const leftValue = resolveStaticValue(
      astNode.left,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    const rightValue = resolveStaticValue(
      astNode.right,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    if (
      typeof leftValue === "string" &&
      typeof rightValue === "string" &&
      leftValue.length + rightValue.length <= MAX_TRANSFORMED_STRING_LENGTH
    ) {
      return leftValue + rightValue;
    }
  }
  if (astNode.type === "CallExpression") {
    const callee = astNode.callee;
    // A call to a same-module helper whose arguments the code fixes resolves
    // to the object the helper returns, so an algorithm table entry reaches
    // the value the call site reads.
    if (
      staticHelperReturns &&
      callee?.type === "Identifier" &&
      staticHelperReturns.has(callee.name)
    ) {
      const helperValue = resolveHelperCallValue(
        astNode,
        staticHelperReturns.get(callee.name),
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        ...resolverTail(
          depth + 1,
          memberReadGuard,
          bindingNameFollowable,
          staticHelperReturns,
        ),
      );
      if (helperValue !== undefined) {
        return helperValue;
      }
    }
    if (
      callee?.type !== "MemberExpression" &&
      callee?.type !== "OptionalMemberExpression"
    ) {
      return undefined;
    }
    const methodName = getMemberExpressionPropertyName(callee.property);
    if (!methodName) {
      return undefined;
    }
    const targetValue = resolveStaticValue(
      callee.object,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      depth + 1,
      memberReadGuard,
      bindingNameFollowable,
      staticHelperReturns,
    );
    if (["toLowerCase", "toUpperCase", "trim"].includes(methodName)) {
      if ((astNode.arguments || []).length) {
        return undefined;
      }
      const transform =
        methodName === "toLowerCase"
          ? (value) => value.toLowerCase()
          : methodName === "toUpperCase"
            ? (value) => value.toUpperCase()
            : (value) => value.trim();
      return applyStringTransformToResolvedValue(targetValue, transform);
    }
    if (["replace", "replaceAll"].includes(methodName)) {
      const searchValue = resolveStaticValue(
        astNode.arguments?.[0],
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        depth + 1,
        memberReadGuard,
        bindingNameFollowable,
        staticHelperReturns,
      );
      const replacementValue = resolveStaticValue(
        astNode.arguments?.[1],
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        depth + 1,
        memberReadGuard,
        bindingNameFollowable,
        staticHelperReturns,
      );
      // A long replacement, or one with $ patterns that are expanded again for
      // every match ($` and $' copy the rest of the string each time), is
      // expensive to apply even once.
      if (
        typeof searchValue !== "string" ||
        typeof replacementValue !== "string" ||
        replacementValue.length > MAX_TRANSFORMED_STRING_LENGTH ||
        replacementValue.includes("$")
      ) {
        return undefined;
      }
      return applyStringTransformToResolvedValue(targetValue, (value) =>
        methodName === "replaceAll"
          ? value.replaceAll(searchValue, replacementValue)
          : value.replace(searchValue, replacementValue),
      );
    }
  }
  return undefined;
};

const statementDefinitelyAbrupt = (astNode) => {
  if (!astNode) {
    return false;
  }
  if (
    [
      "BreakStatement",
      "ContinueStatement",
      "ReturnStatement",
      "ThrowStatement",
    ].includes(astNode.type)
  ) {
    return true;
  }
  if (astNode.type === "BlockStatement") {
    return statementListFallsThrough(astNode.body || []) === false;
  }
  if (astNode.type === "IfStatement") {
    return (
      statementDefinitelyAbrupt(astNode.consequent) &&
      statementDefinitelyAbrupt(astNode.alternate)
    );
  }
  return false;
};

const statementListFallsThrough = (statements) => {
  const safeStatements = Array.isArray(statements) ? statements : [];
  if (!safeStatements.length) {
    return true;
  }
  return !statementDefinitelyAbrupt(safeStatements[safeStatements.length - 1]);
};

const getSwitchDiscriminantIdentifier = (astNode) => {
  if (!astNode) {
    return undefined;
  }
  if (
    [
      "ParenthesizedExpression",
      "TSAsExpression",
      "TSNonNullExpression",
      "TSSatisfiesExpression",
      "TypeCastExpression",
    ].includes(astNode.type)
  ) {
    return getSwitchDiscriminantIdentifier(astNode.expression);
  }
  return astNode.type === "Identifier" ? astNode.name : undefined;
};

const isStaticPrimitiveResolvedValue = (value) => {
  return (
    ["boolean", "number", "string"].includes(typeof value) || value === null
  );
};

const hasOnlyStaticPrimitiveResolvedValues = (value) => {
  return hasOnlyResolvedValues(value, isStaticPrimitiveResolvedValue);
};

/**
 * Derive narrowed identifier-to-value bindings from a switch-case node by
 * inspecting the switch discriminant and fall-through case chain.
 *
 * @param {object} switchCaseNode The `SwitchCase` AST node currently in scope.
 * @param {object} switchStatementNode The enclosing `SwitchStatement` AST node.
 * @param {Map<string, *>} staticValueByName Map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @returns {Map<string, *>|undefined} Map of discriminant identifier name to narrowed value, or undefined.
 */
export const deriveStaticNarrowingsFromSwitchCase = (
  switchCaseNode,
  switchStatementNode,
  staticValueByName,
  getLiteralStringValue,
  getMemberExpressionPropertyName,
  memberReadGuard = undefined,
) => {
  if (!switchCaseNode || !switchStatementNode) {
    return undefined;
  }
  const identifierName = getSwitchDiscriminantIdentifier(
    switchStatementNode.discriminant,
  );
  if (!identifierName) {
    return undefined;
  }
  const switchCases = switchStatementNode.cases || [];
  const currentCaseIndex = switchCases.indexOf(switchCaseNode);
  if (currentCaseIndex === -1) {
    return undefined;
  }
  if (switchCaseNode.test === null) {
    const knownDiscriminantValue = staticValueByName.get(identifierName);
    if (!hasOnlyStaticPrimitiveResolvedValues(knownDiscriminantValue)) {
      return undefined;
    }
    const explicitCaseValues = [];
    for (const caseNode of switchCases) {
      if (caseNode.test === null) {
        continue;
      }
      const caseValue = resolveStaticValue(
        caseNode.test,
        staticValueByName,
        getLiteralStringValue,
        getMemberExpressionPropertyName,
        0,
        memberReadGuard,
      );
      if (!hasOnlyStaticPrimitiveResolvedValues(caseValue)) {
        return undefined;
      }
      explicitCaseValues.push(...toResolvedValueArray(caseValue));
    }
    const explicitCaseKeys = new Set(
      explicitCaseValues.map((value) => resolvedValueKey(value)),
    );
    const remainingValues = toResolvedValueArray(knownDiscriminantValue).filter(
      (value) => !explicitCaseKeys.has(resolvedValueKey(value)),
    );
    const narrowedValue = mergeResolvedValues(...remainingValues);
    return createStaticNarrowingMap(identifierName, narrowedValue);
  }
  let chainStartIndex = currentCaseIndex;
  for (
    let caseIndex = currentCaseIndex - 1;
    caseIndex >= 0 &&
    statementListFallsThrough(switchCases[caseIndex].consequent);
    caseIndex -= 1
  ) {
    chainStartIndex = caseIndex;
  }
  const caseValues = [];
  for (
    let caseIndex = chainStartIndex;
    caseIndex <= currentCaseIndex;
    caseIndex += 1
  ) {
    const caseNode = switchCases[caseIndex];
    if (caseNode.test === null) {
      return undefined;
    }
    const caseValue = resolveStaticValue(
      caseNode.test,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      0,
      memberReadGuard,
    );
    if (!hasOnlyStaticPrimitiveResolvedValues(caseValue)) {
      return undefined;
    }
    caseValues.push(caseValue);
  }
  const narrowedValue = mergeResolvedValues(...caseValues);
  return createStaticNarrowingMap(identifierName, narrowedValue);
};

// The narrowings of an if-condition depend on the condition alone, so they are
// derived once per test node and branch, not again for every node visited
// inside that branch. The cached maps are shared and must not be modified.
const conditionNarrowingsCache = new WeakMap();

const getConditionNarrowings = (
  testNode,
  branchTaken,
  getLiteralStringValue,
) => {
  if (!testNode) {
    return undefined;
  }
  let narrowingsByTestNode = conditionNarrowingsCache.get(
    getLiteralStringValue,
  );
  if (!narrowingsByTestNode) {
    narrowingsByTestNode = new WeakMap();
    conditionNarrowingsCache.set(getLiteralStringValue, narrowingsByTestNode);
  }
  let narrowingsByBranch = narrowingsByTestNode.get(testNode);
  if (!narrowingsByBranch) {
    narrowingsByBranch = new Map();
    narrowingsByTestNode.set(testNode, narrowingsByBranch);
  }
  if (!narrowingsByBranch.has(branchTaken)) {
    narrowingsByBranch.set(
      branchTaken,
      deriveStaticNarrowingsFromCondition(
        testNode,
        branchTaken,
        getLiteralStringValue,
      ),
    );
  }
  return narrowingsByBranch.get(branchTaken);
};

/**
 * Map of identifier name to known static value that also remembers the scope
 * each value was bound in. A value bound in one function is not the value of
 * a parameter or local of the same name in another function, so a lookup
 * made through getScopedStaticValueByName sees a scoped value only where the
 * name resolves to the scope that bound it. Values set with plain `set`
 * carry no scope and stay visible everywhere.
 */
export class ScopedBindingValues extends Map {
  /**
   * @param {(name: string, path: object) => object} scopeOfNameAt Returns the scope node a name refers to as seen from a Babel path.
   */
  constructor(scopeOfNameAt) {
    super();
    this.ownerByName = new Map();
    this.scopeOfNameAt = scopeOfNameAt;
  }

  /**
   * @param {string} name Identifier name.
   * @param {*} value Static value.
   * @param {object} owner Scope node that declares the binding.
   * @returns {ScopedBindingValues} This map.
   */
  setScoped(name, value, owner) {
    super.set(name, value);
    if (owner) {
      this.ownerByName.set(name, owner);
    } else {
      this.ownerByName.delete(name);
    }
    return this;
  }

  set(name, value) {
    this.ownerByName?.delete(name);
    return super.set(name, value);
  }

  delete(name) {
    this.ownerByName?.delete(name);
    return super.delete(name);
  }

  /**
   * @param {string} name Identifier name.
   * @param {object} [path] Babel path of the read.
   * @returns {boolean} False when the name at the path refers to another binding than the one the value was recorded for.
   */
  isVisibleAt(name, path) {
    const owner = this.ownerByName.get(name);
    if (!owner || !path || typeof this.scopeOfNameAt !== "function") {
      return true;
    }
    return this.scopeOfNameAt(name, path) === owner;
  }
}

/**
 * Name-to-value lookup that layers the narrowings of one Babel path over the
 * shared map of known static values. Reads fall through to the shared map, so
 * creating a scope costs only its own narrowings rather than a copy of every
 * known value. Offers the `has`/`get`/`set` subset of `Map` that static
 * resolution uses.
 */
class ScopedStaticValues {
  /**
   * @param {Map<string, *>} staticValueByName Shared map of identifier name to known static value. Never modified.
   * @param {object} [path] Babel path the lookup is made from. A shared value recorded with an owning scope is visible only where the name still refers to that scope's binding.
   */
  constructor(staticValueByName, path = undefined) {
    this.staticValueByName = staticValueByName;
    this.narrowedValueByName = new Map();
    this.path = path;
  }

  sharedVisible(identifierName) {
    return (
      this.staticValueByName.has(identifierName) &&
      (typeof this.staticValueByName.isVisibleAt !== "function" ||
        this.staticValueByName.isVisibleAt(identifierName, this.path))
    );
  }

  /**
   * @param {string} identifierName Identifier name to look up.
   * @returns {boolean} True when a narrowed or shared value is known.
   */
  has(identifierName) {
    return (
      this.narrowedValueByName.has(identifierName) ||
      this.sharedVisible(identifierName)
    );
  }

  /**
   * @param {string} identifierName Identifier name to look up.
   * @returns {*} The narrowed value when one exists, otherwise the shared value.
   */
  get(identifierName) {
    if (this.narrowedValueByName.has(identifierName)) {
      return this.narrowedValueByName.get(identifierName);
    }
    return this.sharedVisible(identifierName)
      ? this.staticValueByName.get(identifierName)
      : undefined;
  }

  /**
   * @param {string} identifierName Identifier name to narrow.
   * @param {*} value Narrowed value, visible to this scope only.
   * @returns {ScopedStaticValues} This lookup.
   */
  set(identifierName, value) {
    this.narrowedValueByName.set(identifierName, value);
    return this;
  }
}

/**
 * Build a name-to-value lookup for a Babel path by starting from the provided
 * static values and applying narrowing derived from ancestor if-statements
 * and switch-cases.
 *
 * @param {object} path Babel traversal path whose ancestors are inspected.
 * @param {Map<string, *>} staticValueByName Initial map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @returns {ScopedStaticValues} Scoped name-to-value lookup including ancestor narrowings.
 */
export const getScopedStaticValueByName = (
  path,
  staticValueByName,
  getLiteralStringValue,
  getMemberExpressionPropertyName,
  memberReadGuard = undefined,
) => {
  const scopedStaticValueByName = new ScopedStaticValues(
    staticValueByName,
    path,
  );
  const ancestorNarrowingContexts = [];
  let currentPath = path;
  while (currentPath?.parentPath) {
    const parentPath = currentPath.parentPath;
    if (parentPath.node?.type === "IfStatement") {
      const branchTaken =
        currentPath.key === "consequent"
          ? true
          : currentPath.key === "alternate"
            ? false
            : undefined;
      if (branchTaken !== undefined) {
        ancestorNarrowingContexts.push({
          branchTaken,
          test: parentPath.node.test,
          type: "if",
        });
      }
    }
    if (
      parentPath.node?.type === "SwitchCase" &&
      parentPath.parentPath?.node?.type === "SwitchStatement"
    ) {
      ancestorNarrowingContexts.push({
        switchCaseNode: parentPath.node,
        switchStatementNode: parentPath.parentPath.node,
        type: "switch-case",
      });
    }
    currentPath = parentPath;
  }
  ancestorNarrowingContexts.reverse().forEach((context) => {
    const narrowedValues =
      context.type === "if"
        ? getConditionNarrowings(
            context.test,
            context.branchTaken,
            getLiteralStringValue,
          )
        : deriveStaticNarrowingsFromSwitchCase(
            context.switchCaseNode,
            context.switchStatementNode,
            scopedStaticValueByName,
            getLiteralStringValue,
            getMemberExpressionPropertyName,
            memberReadGuard,
          );
    if (!narrowedValues?.size) {
      return;
    }
    narrowedValues.forEach((value, identifierName) => {
      scopedStaticValueByName.set(identifierName, value);
    });
  });
  return scopedStaticValueByName;
};
