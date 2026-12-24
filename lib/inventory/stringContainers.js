// Containers of string literals a JavaScript or TypeScript file declares, and
// what a computed read of one can yield (issue 5053): `CURVES[i]` over
// `const CURVES = ["secp256k1", "prime256v1"]` is one of the two names. A
// container is read only when the file shows that nothing can change it, so
// every reference to it has to be one of the few forms listed here.

// More strings than this in one container, or a deeper nesting, refuses the
// whole container: a cut set would state less than the code can choose.
const MAX_CONTAINER_STRINGS = 64;
const MAX_CONTAINER_DEPTH = 3;
export const MAX_COMPUTED_MEMBER_VALUES = 32;

const WRAPPER_TYPES = new Set([
  "ParenthesizedExpression",
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
  "TSTypeAssertion",
  "TSInstantiationExpression",
  "TypeCastExpression",
]);

// Methods that read a list of strings, or ask an object about its keys,
// without handing the container to anyone.
const READ_ONLY_METHODS = new Set([
  "includes",
  "indexOf",
  "lastIndexOf",
  "join",
  "hasOwnProperty",
  "propertyIsEnumerable",
]);

const OBJECT_READERS = new Set(["keys", "values", "entries", "hasOwn"]);

const isMemberNode = (node) =>
  node?.type === "MemberExpression" ||
  node?.type === "OptionalMemberExpression";

export const unwrapTypeWrappers = (node) => {
  let current = node;
  while (current && WRAPPER_TYPES.has(current.type)) {
    current = current.expression;
  }
  return current;
};

const literalStringOf = (node) => {
  if (node?.type === "StringLiteral") {
    return node.value;
  }
  if (node?.type === "TemplateLiteral" && !node.expressions.length) {
    return node.quasis[0]?.value?.cooked ?? undefined;
  }
  return undefined;
};

const literalKeyOf = (node) => {
  if (node?.type === "NumericLiteral") {
    return String(node.value);
  }
  return literalStringOf(node);
};

const keyNameOf = (node) =>
  node?.type === "Identifier" ? node.name : literalKeyOf(node);

const buildNode = (initNode, canFreeze, depth, budget) => {
  let node = unwrapTypeWrappers(initNode);
  let frozen = false;
  if (
    node?.type === "CallExpression" &&
    node.arguments.length === 1 &&
    node.callee?.type === "MemberExpression" &&
    !node.callee.computed &&
    node.callee.object?.name === "Object" &&
    node.callee.property?.name === "freeze" &&
    canFreeze()
  ) {
    frozen = true;
    node = unwrapTypeWrappers(node.arguments[0]);
  }
  const value = literalStringOf(node);
  if (value !== undefined) {
    budget.strings++;
    return budget.strings > MAX_CONTAINER_STRINGS ? undefined : { value };
  }
  if (depth >= MAX_CONTAINER_DEPTH) {
    return undefined;
  }
  const entries = new Map();
  if (node?.type === "ArrayExpression") {
    for (let index = 0; index < node.elements.length; index++) {
      const element = node.elements[index];
      // A hole or a spread leaves an element the file does not state.
      const child =
        element && element.type !== "SpreadElement"
          ? buildNode(element, canFreeze, depth + 1, budget)
          : undefined;
      if (!child) {
        return undefined;
      }
      entries.set(String(index), child);
    }
  } else if (node?.type === "ObjectExpression") {
    for (const property of node.properties) {
      if (property.type !== "ObjectProperty" || property.computed) {
        return undefined;
      }
      // `__proto__` sets the prototype instead of an entry.
      const key = keyNameOf(property.key);
      if (key === undefined || key === "__proto__") {
        return undefined;
      }
      const child = buildNode(property.value, canFreeze, depth + 1, budget);
      if (!child) {
        return undefined;
      }
      // The last of two equal keys wins, as at run time.
      entries.set(key, child);
    }
  } else {
    return undefined;
  }
  return entries.size
    ? { entries, isArray: node.type === "ArrayExpression", frozen }
    : undefined;
};

const isFrozenTree = (tree) =>
  tree.entries === undefined ||
  (tree.frozen && [...tree.entries.values()].every(isFrozenTree));

/**
 * The container of string literals a `const` initializer states: an array or
 * object, possibly nested, frozen or typed, whose every element is a string
 * literal.
 *
 * @param {object} initNode The declarator's initializer
 * @param {function(): boolean} canFreeze False when the file declares its own `Object`
 * @returns {object|undefined} `{tree, frozen}`, or undefined for anything else
 */
export const stringContainerOfInit = (initNode, canFreeze) => {
  const tree = buildNode(initNode, canFreeze, 0, { strings: 0 });
  return tree?.entries
    ? { tree, frozen: isFrozenTree(tree), isEnum: false }
    : undefined;
};

/**
 * The container a TypeScript enum states when every member has a string
 * literal initializer. The compiler rejects writes to enum members.
 *
 * @param {object} enumNode The TSEnumDeclaration
 * @returns {object|undefined} `{tree, frozen, isEnum}`
 */
export const stringContainerOfEnum = (enumNode) => {
  if (enumNode.declare) {
    return undefined;
  }
  const members = enumNode.members ?? enumNode.body?.members ?? [];
  const entries = new Map();
  for (const member of members) {
    const key = keyNameOf(member.id);
    const value = literalStringOf(member.initializer);
    if (key === undefined || value === undefined) {
      return undefined;
    }
    entries.set(key, { value });
  }
  return entries.size && entries.size <= MAX_CONTAINER_STRINGS
    ? { tree: { entries, isArray: false }, frozen: false, isEnum: true }
    : undefined;
};

const childrenOf = (nodes, key) =>
  nodes.flatMap((node) => {
    if (key === undefined) {
      return [...node.entries.values()];
    }
    const child = node.entries.get(key);
    return child ? [child] : [];
  });

/**
 * Whether one reference to a container leaves it unchanged and unshared: a
 * read that ends at a string, a read-only method, or a use that only copies
 * the strings out. A write, an alias, a call that receives the object and an
 * export all answer false.
 *
 * @param {object} referencePath Babel path of the identifier
 * @param {object} container The container the identifier refers to
 * @param {function(object): boolean} isWriteTarget Whether the end of a member chain is written
 * @returns {boolean} True when the reference cannot change the container
 */
export const isReadOnlyContainerReference = (
  referencePath,
  container,
  isWriteTarget,
) => {
  const parentType = referencePath.parent?.type;
  // A type position (`keyof typeof NAMES`) reads nothing at run time.
  if (
    parentType?.startsWith("TS") &&
    parentType !== "TSExportAssignment" &&
    !WRAPPER_TYPES.has(parentType)
  ) {
    return true;
  }
  // Frozen at every level: no reference can change it.
  if (container.frozen) {
    return true;
  }
  let path = referencePath;
  let nodes = [container.tree];
  // Set while the last step looked something up on a container.
  let propertyOfContainer;
  while (path.parentPath) {
    const parent = path.parentPath.node;
    if (WRAPPER_TYPES.has(parent.type) && parent.expression === path.node) {
      path = path.parentPath;
      continue;
    }
    if (!isMemberNode(parent) || parent.object !== path.node) {
      break;
    }
    propertyOfContainer = undefined;
    // Where some of the entries reached are containers, a further step is
    // judged against those.
    const containers = nodes.filter((node) => node.entries);
    if (containers.length) {
      const key = parent.computed
        ? literalKeyOf(parent.property)
        : parent.property?.name;
      propertyOfContainer = { key };
      nodes = childrenOf(containers, key);
    } else {
      nodes = [];
    }
    path = path.parentPath;
  }
  if (isWriteTarget(path)) {
    return false;
  }
  const parent = path.parentPath?.node;
  const isCallee =
    (parent?.type === "CallExpression" ||
      parent?.type === "OptionalCallExpression" ||
      parent?.type === "NewExpression") &&
    parent.callee === path.node;
  if (isCallee && propertyOfContainer) {
    // `NAMES.push(x)`, and `NAMES[method](x)`, which may be any method.
    return READ_ONLY_METHODS.has(propertyOfContainer.key);
  }
  if (nodes.every((node) => !node.entries)) {
    return true;
  }
  // The container itself is used as a value. Only a use that copies strings
  // out of a flat container is harmless.
  const isFlat = nodes.every(
    (node) =>
      !node.entries ||
      [...node.entries.values()].every((child) => !child.entries),
  );
  if (!isFlat || !parent) {
    return false;
  }
  switch (parent.type) {
    case "UnaryExpression":
      return parent.operator === "typeof";
    case "BinaryExpression":
      return parent.operator === "in" && parent.right === path.node;
    case "SpreadElement":
      return true;
    case "ForOfStatement":
    case "ForInStatement":
      return parent.right === path.node;
    case "VariableDeclarator":
      return (
        parent.init === path.node &&
        (parent.id.type === "ObjectPattern" ||
          parent.id.type === "ArrayPattern")
      );
    case "CallExpression":
      return (
        parent.arguments[0] === path.node &&
        parent.callee?.object?.name === "Object" &&
        OBJECT_READERS.has(parent.callee.property?.name)
      );
    case "ExportSpecifier":
    case "ExportDefaultDeclaration":
      return container.isEnum;
    default:
      return false;
  }
};

/**
 * What a member read of a container by index yields. A step whose index resolves picks
 * that entry; any other computed step can pick every entry.
 *
 * @param {object} memberNode The member expression
 * @param {function(object): object|undefined} containerOf The container a root identifier refers to
 * @param {function(object): *} resolveIndex The fixed value of an index, or undefined
 * @returns {{values: string[], chosen: boolean}|undefined} The strings, with
 *   `chosen` set when the code picks among them at run time; undefined when
 *   this is no indexed read of a string in a container
 */
export const readStringContainer = (memberNode, containerOf, resolveIndex) => {
  const steps = [];
  let current = memberNode;
  while (isMemberNode(current) && steps.length < MAX_CONTAINER_DEPTH) {
    steps.unshift(current);
    current = unwrapTypeWrappers(current.object);
  }
  const container =
    current?.type === "Identifier" ? containerOf(current) : undefined;
  // A written-out path (`NAMES.fast`) is the member guard's to judge; an enum
  // is only known here.
  const isIndexed = steps.some((step) => step.computed);
  if (!container || (!isIndexed && !container.isEnum)) {
    return undefined;
  }
  let nodes = [container.tree];
  let chosen = false;
  for (const step of steps) {
    if (!nodes.every((node) => node.entries)) {
      return undefined;
    }
    let keys;
    if (!step.computed) {
      keys = [step.property?.name];
    } else if (literalKeyOf(step.property) !== undefined) {
      keys = [literalKeyOf(step.property)];
    } else {
      const index = resolveIndex(step.property);
      const candidates = Array.isArray(index) ? index : [index];
      if (
        candidates.every((key) => ["string", "number"].includes(typeof key))
      ) {
        keys = candidates.map(String);
        chosen ||= keys.length > 1;
      } else {
        chosen = true;
      }
    }
    nodes = keys
      ? keys.flatMap((key) => childrenOf(nodes, key))
      : childrenOf(nodes, undefined);
  }
  if (nodes.some((node) => node.entries)) {
    return undefined;
  }
  const values = [...new Set(nodes.map((node) => node.value))];
  return {
    values: values.length > MAX_COMPUTED_MEMBER_VALUES ? [] : values,
    chosen,
  };
};
