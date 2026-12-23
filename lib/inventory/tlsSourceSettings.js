/**
 * TLS settings written in JavaScript and TypeScript code (#4962): the options
 * the Node.js tls, https and http2 APIs, https.Agent and the undici dispatchers
 * take, and the tls.DEFAULT_* assignments.
 *
 * Only a value the source fixes is reported. A name is followed through its
 * declaration, spreads, Object.assign, object literals, class fields, a
 * function that returns one object and a module of the scanned tree, and the
 * writes to an options object are applied in the order they run in. Anything
 * the walk cannot decide is left out.
 */

import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";

import { parse } from "@babel/parser";
import traverse from "@babel/traverse";

import { cipherListEntries, normalizeGroupName } from "./tlsGroupConfig.js";

const babelTraverse = traverse.default || traverse;

const UNKNOWN = Symbol("unknown");
const MAX_DEPTH = 24;
const MAX_STEPS = 20_000;
const MAX_WRITES = 200;
const MAX_MODULE_BYTES = 1024 * 1024;

// The modules whose members the walk recognizes, by every specifier.
const KNOWN_MODULES = new Map([
  ["tls", "tls"],
  ["node:tls", "tls"],
  ["https", "https"],
  ["node:https", "https"],
  ["http2", "http2"],
  ["node:http2", "http2"],
  ["http", "http"],
  ["node:http", "http"],
  ["undici", "undici"],
  ["axios", "axios"],
]);

// A file that imports none of these modules has no TLS setting to read.
const TLS_SOURCE_HINTS = ["tls", "https", "http2", "undici"].flatMap((name) =>
  ['"', "'", "`"].flatMap((quote) => [
    `${quote}${name}${quote}`,
    `${quote}node:${name}${quote}`,
  ]),
);

const TLS_OPTION_NAMES = [
  "ecdhCurve",
  "minVersion",
  "maxVersion",
  "ciphers",
  "secureProtocol",
  "sigalgs",
];

// The protocol version strings Node.js accepts; any other value makes the
// call throw ERR_TLS_INVALID_PROTOCOL_VERSION.
const NODE_TLS_VERSIONS = new Map([
  ["TLSv1", "1.0"],
  ["TLSv1.1", "1.1"],
  ["TLSv1.2", "1.2"],
  ["TLSv1.3", "1.3"],
]);

// The OpenSSL method names Node.js accepts as secureProtocol, with the
// versions each one fixes. TLS_method leaves the range to the library.
// SSLv23_method caps the range at TLS 1.2 (tls.createSecureContext(...)
// .context.getMaxProto() reports 0x0303). The SSLv2 and SSLv3 methods throw.
const SECURE_PROTOCOL_METHODS = new Map(
  [
    ["TLSv1", { minVersion: "1.0", maxVersion: "1.0" }],
    ["TLSv1_1", { minVersion: "1.1", maxVersion: "1.1" }],
    ["TLSv1_2", { minVersion: "1.2", maxVersion: "1.2" }],
    ["TLS", {}],
    ["SSLv23", { maxVersion: "1.2" }],
  ].flatMap(([prefix, versions]) =>
    ["", "_client", "_server"].map((role) => [
      `${prefix}${role}_method`,
      versions,
    ]),
  ),
);

// Array methods that change the array they are called on.
const ARRAY_MUTATORS = new Set([
  "push",
  "pop",
  "shift",
  "unshift",
  "splice",
  "sort",
  "reverse",
  "fill",
]);

const CONDITIONAL_NODE_TYPES = new Set([
  "IfStatement",
  "SwitchStatement",
  "ForStatement",
  "ForInStatement",
  "ForOfStatement",
  "WhileStatement",
  "DoWhileStatement",
  "TryStatement",
  "CatchClause",
  "ConditionalExpression",
  "LogicalExpression",
]);

const LOOP_NODE_TYPES = new Set([
  "ForStatement",
  "ForInStatement",
  "ForOfStatement",
  "WhileStatement",
  "DoWhileStatement",
]);

const WRAPPER_NODE_TYPES = new Set([
  "ParenthesizedExpression",
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
  "TSTypeAssertion",
  "TypeCastExpression",
  "AwaitExpression",
]);

// Values. A string, number, boolean, null or undefined stands for itself.
const objectValue = (props = new Map(), open = false) => ({
  kind: "object",
  props,
  open,
});
const arrayValue = (items) => ({ kind: "array", items });
const moduleValue = (name, members = []) => ({
  kind: "module",
  name,
  members,
});
// A value an environment variable may replace.
const envValue = (value) => ({ kind: "env", value });

const isEnv = (value) => value?.kind === "env";
const unwrapEnv = (value) => (isEnv(value) ? value.value : value);

const cloneValue = (value) => {
  if (value?.kind === "object") {
    return objectValue(
      new Map([...value.props].map(([key, entry]) => [key, cloneValue(entry)])),
      value.open,
    );
  }
  if (value?.kind === "array") {
    return arrayValue(value.items.map(cloneValue));
  }
  return value;
};

// Merges the own properties of `source` into `target`, the way a spread and
// Object.assign do. A source the walk cannot read may replace any property
// set before it.
const mergeInto = (target, source) => {
  const value = unwrapEnv(source);
  if (value === undefined || value === null) {
    return;
  }
  if (value?.kind !== "object") {
    for (const key of target.props.keys()) {
      target.props.set(key, UNKNOWN);
    }
    target.open = true;
    return;
  }
  if (value.open) {
    for (const key of target.props.keys()) {
      if (!value.props.has(key)) {
        target.props.set(key, UNKNOWN);
      }
    }
    target.open = true;
  }
  for (const [key, entry] of value.props) {
    target.props.set(key, entry);
  }
};

const getProperty = (value, key) => {
  const target = unwrapEnv(value);
  if (target?.kind === "module") {
    return moduleValue(target.name, [...target.members, key]);
  }
  if (target?.kind === "object") {
    if (target.props.has(key)) {
      return target.props.get(key);
    }
    return target.open ? UNKNOWN : undefined;
  }
  if (target?.kind === "array" && /^\d+$/.test(key)) {
    return target.items[Number(key)];
  }
  return UNKNOWN;
};

const unwrapNode = (node) => {
  let current = node;
  while (current && WRAPPER_NODE_TYPES.has(current.type)) {
    current = current.argument ?? current.expression;
  }
  return current;
};

const isMemberNode = (node) =>
  node?.type === "MemberExpression" ||
  node?.type === "OptionalMemberExpression";

const isCallNode = (node) =>
  node?.type === "CallExpression" || node?.type === "OptionalCallExpression";

// The key a member expression or an object property names, when fixed.
const staticKeyOf = (node, property) => {
  if (!node.computed) {
    if (property.type === "Identifier") {
      return property.name;
    }
    if (property.type === "PrivateName") {
      return `#${property.id.name}`;
    }
  }
  if (property.type === "StringLiteral" || property.type === "NumericLiteral") {
    return String(property.value);
  }
  return undefined;
};

const ENVIRONMENT_HOLDERS = ["process.env", "Bun.env", "import.meta.env"];

const memberText = (node, depth = 0) => {
  if (depth > 8) {
    return "*";
  }
  if (node?.type === "Identifier") {
    return node.name;
  }
  if (node?.type === "MetaProperty") {
    return "import.meta";
  }
  if (isMemberNode(node)) {
    const key = staticKeyOf(node, node.property);
    return `${memberText(node.object, depth + 1)}.${key ?? "*"}`;
  }
  return "";
};

// Whether an expression takes its value from the environment.
const readsEnvironment = (node, scope, depth = 0) => {
  const current = unwrapNode(node);
  if (!current || depth > 6) {
    return false;
  }
  if (isMemberNode(current)) {
    const text = memberText(current);
    return (
      ENVIRONMENT_HOLDERS.some(
        (holder) => text === holder || text.startsWith(`${holder}.`),
      ) || readsEnvironment(current.object, scope, depth + 1)
    );
  }
  if (current.type === "Identifier") {
    const binding = scope?.getBinding(current.name);
    return binding?.path.node?.type === "VariableDeclarator"
      ? readsEnvironment(binding.path.node.init, binding.path.scope, depth + 1)
      : false;
  }
  if (current.type === "LogicalExpression") {
    return (
      readsEnvironment(current.left, scope, depth + 1) ||
      readsEnvironment(current.right, scope, depth + 1)
    );
  }
  if (isCallNode(current)) {
    return current.arguments.some((argument) =>
      readsEnvironment(argument, scope, depth + 1),
    );
  }
  return false;
};

const ancestorsOf = (path) => {
  const ancestors = new Set();
  for (let current = path; current; current = current.parentPath) {
    ancestors.add(current.node);
  }
  return ancestors;
};

// How a write relates to the place a value is read: "apply", "ignore" or
// "unknown". Without a read place (a value another module exports) only the
// unconditional writes of the module scope are certain.
const writeRelation = (writePath, usePath) => {
  const writeFunction = writePath.getFunctionParent()?.node;
  const useAncestors = usePath ? ancestorsOf(usePath) : new Set();
  let conditional = false;
  let sharedLoop = false;
  let child = writePath;
  for (
    let current = writePath.parentPath;
    current && current.node !== writeFunction;
    current = current.parentPath
  ) {
    const node = current.node;
    // A condition is shared only by a read in the same branch of it.
    if (
      CONDITIONAL_NODE_TYPES.has(node.type) &&
      !useAncestors.has(child.node)
    ) {
      conditional = true;
    }
    child = current;
    if (LOOP_NODE_TYPES.has(node.type) && useAncestors.has(node)) {
      sharedLoop = true;
    }
  }
  const useFunction = usePath?.getFunctionParent()?.node;
  if (writeFunction && !useAncestors.has(writeFunction)) {
    return "unknown";
  }
  if (usePath && writeFunction === useFunction) {
    if (writePath.node.start > usePath.node.end) {
      return sharedLoop ? "unknown" : "ignore";
    }
  }
  return conditional ? "unknown" : "apply";
};

// Applies one write at a property path of an object value.
const applyWrite = (root, keys, value) => {
  let target = root;
  for (let index = 0; index < keys.length - 1; index++) {
    if (keys[index] === undefined) {
      mergeInto(target, UNKNOWN);
      return;
    }
    const next = unwrapEnv(target.props.get(keys[index]));
    if (next?.kind !== "object") {
      return;
    }
    target = next;
  }
  const last = keys[keys.length - 1];
  if (last === undefined) {
    mergeInto(target, UNKNOWN);
  } else {
    target.props.set(last, value);
  }
};

// The object a path of keys names inside an object value.
const objectAt = (root, keys) => {
  let target = root;
  for (const key of keys) {
    target = unwrapEnv(key === undefined ? UNKNOWN : target.props.get(key));
    if (target?.kind !== "object") {
      return undefined;
    }
  }
  return target;
};

/**
 * Creates the evaluator of one analyzed file and of the modules it imports.
 *
 * @param {Object} context contextDir, rootDir and the Babel parser options
 * @returns {{evaluate: Function}}
 */
const createEvaluator = ({ contextDir, rootDir, parserOptions }) => {
  const modules = new Map();
  const active = new Set();
  const writesOfBinding = new Map();
  // Values that refer to each other many times over are given up on.
  let steps = 0;

  const insideRoot = (file) => {
    const fromRoot = relative(realpathSync(rootDir), file);
    return !fromRoot.startsWith("..") && !isAbsolute(fromRoot);
  };

  const moduleFileOf = (spec, fromDir) => {
    const requested = resolve(fromDir, spec);
    const candidates = [
      ...["", ".js", ".cjs", ".mjs", ".ts", ".json"].map(
        (ext) => requested + ext,
      ),
      ...["index.js", "index.ts", "index.json"].map((name) =>
        join(requested, name),
      ),
    ];
    // `./config.js` in TypeScript names `./config.ts`.
    if (requested.endsWith(".js")) {
      candidates.push(`${requested.slice(0, -3)}.ts`);
    }
    return candidates.find((file) =>
      statSync(file, { throwIfNoEntry: false })?.isFile(),
    );
  };

  // The value a module of the scanned tree exports.
  const exportsOf = (spec, fromDir, depth) => {
    if (!fromDir || !rootDir) {
      return UNKNOWN;
    }
    let file;
    try {
      file = moduleFileOf(spec, fromDir);
      if (
        !file ||
        !insideRoot(realpathSync(file)) ||
        statSync(file).size > MAX_MODULE_BYTES
      ) {
        return UNKNOWN;
      }
    } catch {
      return UNKNOWN;
    }
    if (modules.has(file)) {
      return modules.get(file);
    }
    modules.set(file, UNKNOWN);
    let exported = UNKNOWN;
    try {
      const text = readFileSync(file, "utf-8");
      exported = file.endsWith(".json")
        ? fromJson(JSON.parse(text))
        : moduleExports(text, resolve(file, ".."), depth);
    } catch {
      exported = UNKNOWN;
    }
    modules.set(file, exported);
    return exported;
  };

  const fromJson = (value) => {
    if (Array.isArray(value)) {
      return arrayValue(value.map(fromJson));
    }
    if (value && typeof value === "object") {
      return objectValue(
        new Map(
          Object.entries(value).map(([key, entry]) => [key, fromJson(entry)]),
        ),
      );
    }
    return value;
  };

  const moduleExports = (text, moduleDir, depth) => {
    const ast = parse(text, parserOptions);
    let programPath;
    babelTraverse(ast, {
      Program: (path) => {
        programPath = path;
        path.stop();
      },
    });
    if (!programPath) {
      return UNKNOWN;
    }
    let exported = objectValue();
    const at = (path) =>
      evaluate(path.node, path.scope, undefined, moduleDir, depth + 1);
    const declare = (path) => {
      const declaration = path.node;
      if (declaration.type === "VariableDeclaration") {
        for (const declarator of path.get("declarations")) {
          if (declarator.node.id.type === "Identifier") {
            exported.props.set(
              declarator.node.id.name,
              evaluate(
                declarator.node.id,
                declarator.scope,
                undefined,
                moduleDir,
                depth + 1,
              ),
            );
          }
        }
      }
    };
    for (const statement of programPath.get("body")) {
      const node = statement.node;
      if (node.type === "ExportNamedDeclaration") {
        if (node.declaration) {
          declare(statement.get("declaration"));
        }
        for (const specifier of statement.get("specifiers")) {
          const local = specifier.node.local;
          const name = specifier.node.exported;
          if (local && name && !node.source) {
            exported.props.set(
              name.name ?? name.value,
              evaluate(local, statement.scope, undefined, moduleDir, depth + 1),
            );
          }
        }
        continue;
      }
      if (node.type === "ExportDefaultDeclaration") {
        exported.props.set("default", at(statement.get("declaration")));
        continue;
      }
      if (
        node.type === "ExpressionStatement" &&
        node.expression.type === "AssignmentExpression" &&
        node.expression.operator === "="
      ) {
        const left = memberText(node.expression.left);
        const right = () => at(statement.get("expression").get("right"));
        if (left === "module.exports") {
          exported = right();
          if (exported?.kind !== "object") {
            return exported;
          }
          exported = cloneValue(exported);
        } else if (
          left.startsWith("module.exports.") ||
          left.startsWith("exports.")
        ) {
          const name = left.slice(left.indexOf("exports.") + 8);
          if (!name.includes(".")) {
            exported.props.set(name, right());
          }
        }
        continue;
      }
      // An export written under a condition may or may not happen.
      if (
        CONDITIONAL_NODE_TYPES.has(node.type) &&
        text.slice(node.start, node.end).includes("exports")
      ) {
        mergeInto(exported, UNKNOWN);
      }
    }
    return exported;
  };

  const requireValue = (spec, fromDir, depth) => {
    if (typeof spec !== "string") {
      return UNKNOWN;
    }
    const known = KNOWN_MODULES.get(spec);
    if (known) {
      return moduleValue(known);
    }
    return spec.startsWith(".") ? exportsOf(spec, fromDir, depth) : UNKNOWN;
  };

  const evaluateObject = (node, scope, usePath, fromDir, depth) => {
    const result = objectValue();
    for (const property of node.properties) {
      if (property.type === "SpreadElement") {
        mergeInto(
          result,
          evaluate(property.argument, scope, usePath, fromDir, depth + 1),
        );
        continue;
      }
      let key = staticKeyOf(property, property.key);
      if (key === undefined && property.computed) {
        const computed = unwrapEnv(
          evaluate(property.key, scope, usePath, fromDir, depth + 1),
        );
        if (typeof computed === "string") {
          key = computed;
        } else {
          mergeInto(result, UNKNOWN);
          continue;
        }
      }
      result.props.set(
        key,
        property.type === "ObjectProperty"
          ? evaluate(property.value, scope, usePath, fromDir, depth + 1)
          : UNKNOWN,
      );
    }
    return result;
  };

  // The fields the instances (or the class itself) carry: a class field, or a
  // single `this.name =` assignment in the constructor. A field assigned
  // anywhere else is unknown.
  const classObjects = new Map();
  const classObject = (classPath, isStatic, fromDir, depth) => {
    const cached = classObjects.get(classPath.node) || [];
    classObjects.set(classPath.node, cached);
    const slot = Number(isStatic);
    if (cached[slot] === undefined) {
      // A field that reads itself through the class is unknown.
      cached[slot] = UNKNOWN;
      cached[slot] = classFields(classPath, isStatic, fromDir, depth);
    }
    return cloneValue(cached[slot]);
  };

  const classFields = (classPath, isStatic, fromDir, depth) => {
    const fields = objectValue();
    const writes = [];
    const assigned = new Map();
    for (const member of classPath.get("body").get("body")) {
      const node = member.node;
      const isField =
        node.type === "ClassProperty" ||
        node.type === "ClassPrivateProperty" ||
        node.type === "PropertyDefinition";
      if (isField && Boolean(node.static) === isStatic && node.value) {
        const key = staticKeyOf(node, node.key);
        if (key !== undefined) {
          assigned.set(key, [...(assigned.get(key) || []), "field"]);
          fields.props.set(
            key,
            evaluate(node.value, member.scope, undefined, fromDir, depth + 1),
          );
        }
      }
    }
    classPath.traverse({
      AssignmentExpression: (path) => {
        const keys = [];
        let current = path.node.left;
        while (isMemberNode(current)) {
          keys.unshift(staticKeyOf(current, current.property));
          current = current.object;
        }
        if (current.type !== "ThisExpression" || !keys.length) {
          return;
        }
        const method = path.findParent(
          (parent) =>
            parent.isClassMethod() ||
            parent.isClassPrivateMethod() ||
            parent.isClassProperty(),
        );
        if (Boolean(method?.node.static) !== isStatic) {
          return;
        }
        const inConstructor =
          method?.node.kind === "constructor" &&
          path.parentPath.isExpressionStatement() &&
          path.parentPath.parentPath.parentPath === method;
        writes.push({ keys, path, inConstructor });
      },
    });
    for (const { keys, path, inConstructor } of writes) {
      const value = () =>
        path.node.operator === "=" && inConstructor
          ? evaluate(path.node.right, path.scope, path, fromDir, depth + 1)
          : UNKNOWN;
      if (keys.length === 1) {
        const key = keys[0];
        if (key === undefined) {
          mergeInto(fields, UNKNOWN);
          continue;
        }
        assigned.set(key, [...(assigned.get(key) || []), "write"]);
        fields.props.set(key, assigned.get(key).length > 1 ? UNKNOWN : value());
      } else {
        applyWrite(fields, keys, value());
      }
    }
    return fields;
  };

  // The writes a binding's object receives, through the binding itself and
  // through the names that alias it.
  const collectWrites = (binding, fromDir, seen) => {
    const writes = [];
    if (seen.has(binding)) {
      return writes;
    }
    seen.add(binding);
    for (const reference of binding.referencePaths) {
      let current = reference;
      const keys = [];
      while (
        current.parentPath &&
        isMemberNode(current.parentPath.node) &&
        current.parentPath.node.object === current.node
      ) {
        current = current.parentPath;
        keys.push(staticKeyOf(current.node, current.node.property));
      }
      const parent = current.parentPath;
      const node = parent?.node;
      if (!node) {
        continue;
      }
      if (node.type === "AssignmentExpression" && node.left === current.node) {
        if (keys.length) {
          writes.push({
            path: parent,
            keys,
            value: () =>
              node.operator === "="
                ? evaluate(node.right, parent.scope, parent, fromDir, 0)
                : UNKNOWN,
          });
        }
      } else if (
        keys.length &&
        ((node.type === "UnaryExpression" && node.operator === "delete") ||
          node.type === "UpdateExpression")
      ) {
        writes.push({
          path: parent,
          keys,
          value: () => (node.type === "UpdateExpression" ? UNKNOWN : undefined),
        });
      } else if (
        keys.length &&
        isCallNode(node) &&
        node.callee === current.node
      ) {
        if (ARRAY_MUTATORS.has(keys[keys.length - 1])) {
          writes.push({
            path: parent,
            keys: keys.slice(0, -1),
            value: () => UNKNOWN,
          });
        }
      } else if (isCallNode(node)) {
        const index = node.arguments.indexOf(current.node);
        if (index < 0) {
          continue;
        }
        if (memberText(node.callee) === "Object.assign") {
          if (index === 0) {
            writes.push({
              path: parent,
              keys,
              sources: () =>
                node.arguments
                  .slice(1)
                  .map((argument) =>
                    evaluate(argument, parent.scope, parent, fromDir, 0),
                  ),
            });
          }
        } else if (
          !keys.length &&
          writesItsParameter(node.callee, parent.scope, index)
        ) {
          writes.push({ path: parent, keys: [], sources: () => [UNKNOWN] });
        }
      } else if (
        !keys.length &&
        node.type === "VariableDeclarator" &&
        node.init === current.node &&
        node.id.type === "Identifier"
      ) {
        const alias = parent.scope.getBinding(node.id.name);
        if (alias) {
          writes.push(...collectWrites(alias, fromDir, seen));
        }
      }
    }
    return writes;
  };

  // Whether a function declared in the file writes the parameter it receives
  // the object in.
  const writesItsParameter = (callee, scope, index) => {
    if (callee.type !== "Identifier") {
      return false;
    }
    const binding = scope.getBinding(callee.name);
    const declared = binding?.path;
    const functionPath = declared?.isFunctionDeclaration()
      ? declared
      : declared?.isVariableDeclarator()
        ? declared.get("init")
        : undefined;
    const parameter = functionPath?.isFunction()
      ? functionPath.node.params[index]
      : undefined;
    if (parameter?.type !== "Identifier") {
      return false;
    }
    const parameterBinding = functionPath.scope.getBinding(parameter.name);
    return Boolean(
      parameterBinding?.referencePaths.some((reference) => {
        let current = reference;
        while (
          isMemberNode(current.parentPath?.node) &&
          current.parentPath.node.object === current.node
        ) {
          current = current.parentPath;
        }
        return (
          current !== reference &&
          current.parentPath?.isAssignmentExpression() &&
          current.parentPath.node.left === current.node
        );
      }),
    );
  };

  const applyWrites = (value, binding, usePath, fromDir) => {
    const target = unwrapEnv(value);
    if (target?.kind !== "object" && target?.kind !== "array") {
      return value;
    }
    let writes = writesOfBinding.get(binding);
    if (!writes) {
      writes = collectWrites(binding, fromDir, new Set());
      writes.sort(
        (left, right) => left.path.node.start - right.path.node.start,
      );
      writesOfBinding.set(binding, writes);
    }
    if (!writes.length) {
      return value;
    }
    // Following more writes than any hand-written object has would make the
    // scan of generated code quadratic.
    if (writes.length > MAX_WRITES) {
      return UNKNOWN;
    }
    const result = cloneValue(target);
    for (const write of writes) {
      const relation = writeRelation(write.path, usePath);
      if (relation === "ignore") {
        continue;
      }
      if (result.kind === "array") {
        return UNKNOWN;
      }
      if (write.sources) {
        const into = objectAt(result, write.keys);
        if (into) {
          if (relation === "unknown") {
            const merged = objectValue();
            for (const source of write.sources()) {
              mergeInto(merged, source);
            }
            for (const key of merged.props.keys()) {
              into.props.set(key, UNKNOWN);
            }
            if (merged.open) {
              mergeInto(into, UNKNOWN);
            }
          } else {
            for (const source of write.sources()) {
              mergeInto(into, source);
            }
          }
        }
        continue;
      }
      applyWrite(
        result,
        write.keys,
        relation === "apply" ? write.value() : UNKNOWN,
      );
    }
    return result;
  };

  // The value a pattern binds a name to.
  const patternValue = (pattern, name, source) => {
    if (pattern.type === "Identifier") {
      return pattern.name === name ? { value: source } : undefined;
    }
    if (pattern.type === "AssignmentPattern") {
      const found = patternValue(pattern.left, name, source);
      return found?.value === undefined ? found && { value: UNKNOWN } : found;
    }
    if (pattern.type === "ObjectPattern") {
      for (const property of pattern.properties) {
        const found =
          property.type === "RestElement"
            ? patternValue(property.argument, name, UNKNOWN)
            : patternValue(
                property.value,
                name,
                getProperty(source, staticKeyOf(property, property.key)),
              );
        if (found) {
          return found;
        }
      }
    }
    if (pattern.type === "ArrayPattern") {
      for (const [index, element] of pattern.elements.entries()) {
        const found =
          element &&
          patternValue(element, name, getProperty(source, `${index}`));
        if (found) {
          return found;
        }
      }
    }
    return undefined;
  };

  const declaredValue = (binding, name, usePath, fromDir, depth) => {
    const path = binding.path;
    const node = path.node;
    if (binding.kind === "module") {
      const declaration = path.parentPath.node;
      if (path.isTSImportEqualsDeclaration?.()) {
        return requireValue(
          node.moduleReference?.expression?.value,
          fromDir,
          depth,
        );
      }
      const imported = requireValue(declaration.source?.value, fromDir, depth);
      if (node.type === "ImportSpecifier") {
        const key = node.imported.name ?? node.imported.value;
        return key === "default" && imported?.kind === "module"
          ? imported
          : getProperty(imported, key);
      }
      if (
        node.type === "ImportDefaultSpecifier" &&
        imported?.kind === "object" &&
        imported.props.has("default")
      ) {
        return imported.props.get("default");
      }
      return imported;
    }
    if (node.type === "TSImportEqualsDeclaration") {
      return requireValue(
        node.moduleReference?.expression?.value,
        fromDir,
        depth,
      );
    }
    if (binding.constantViolations.length) {
      return UNKNOWN;
    }
    if (path.isVariableDeclarator()) {
      if (!node.init) {
        return UNKNOWN;
      }
      const source = evaluate(
        node.init,
        path.scope,
        usePath,
        fromDir,
        depth + 1,
      );
      return patternValue(node.id, name, source)?.value ?? undefined;
    }
    if (path.isClassDeclaration()) {
      return classObject(path, true, fromDir, depth);
    }
    return UNKNOWN;
  };

  // The one expression a function with no parameters returns.
  const returnedValue = (functionPath, fromDir, depth) => {
    const node = functionPath.node;
    if (node.params.length || node.generator) {
      return UNKNOWN;
    }
    let body = functionPath.get("body");
    if (body.isBlockStatement()) {
      const statements = body.get("body");
      const last = statements[statements.length - 1];
      let returns = 0;
      functionPath.traverse({
        ReturnStatement: (path) => {
          if (path.getFunctionParent() === functionPath) {
            returns++;
          }
        },
      });
      if (returns !== 1 || !last?.isReturnStatement() || !last.node.argument) {
        return UNKNOWN;
      }
      body = last.get("argument");
    }
    return evaluate(body.node, body.scope, body, fromDir, depth + 1);
  };

  const evaluateCall = (node, scope, usePath, fromDir, depth) => {
    const callee = unwrapNode(node.callee);
    const args = node.arguments;
    const value = (argument) =>
      evaluate(argument, scope, usePath, fromDir, depth + 1);
    if (
      (callee.type === "Identifier" &&
        callee.name === "require" &&
        !scope.getBinding("require")) ||
      callee.type === "Import"
    ) {
      return requireValue(args[0]?.value, fromDir, depth);
    }
    const text = memberText(callee);
    if (text === "Object.assign" && args.length) {
      const result = objectValue();
      for (const argument of args) {
        mergeInto(result, value(argument));
      }
      return result;
    }
    if (text === "Object.freeze" && args.length) {
      return value(args[0]);
    }
    if (isMemberNode(callee)) {
      const method = staticKeyOf(callee, callee.property);
      if (method === "join" || method === "concat") {
        const holder = value(callee.object);
        const target = unwrapEnv(holder);
        if (method === "join" && target?.kind === "array") {
          const separator = args.length ? value(args[0]) : ",";
          const items = target.items.map(unwrapEnv);
          if (
            typeof separator === "string" &&
            items.every((item) => typeof item === "string")
          ) {
            const joined = items.join(separator);
            return isEnv(holder) || target.items.some(isEnv)
              ? envValue(joined)
              : joined;
          }
        }
        return UNKNOWN;
      }
      return UNKNOWN;
    }
    if (callee.type === "Identifier" && !args.length) {
      const binding = scope.getBinding(callee.name);
      const declared = binding?.path;
      if (declared && !binding.constantViolations.length) {
        if (declared.isFunctionDeclaration()) {
          return returnedValue(declared, fromDir, depth);
        }
        if (
          declared.isVariableDeclarator() &&
          declared.get("init").isFunction()
        ) {
          return returnedValue(declared.get("init"), fromDir, depth);
        }
      }
    }
    return UNKNOWN;
  };

  const concatenate = (left, right) => {
    const parts = [unwrapEnv(left), unwrapEnv(right)];
    if (
      !parts.every(
        (part) => typeof part === "string" || typeof part === "number",
      ) ||
      !parts.some((part) => typeof part === "string")
    ) {
      return UNKNOWN;
    }
    const joined = `${parts[0]}${parts[1]}`;
    return isEnv(left) || isEnv(right) ? envValue(joined) : joined;
  };

  /**
   * The value an expression holds where it is read.
   *
   * @param {Object} node Expression node
   * @param {Object} scope Babel scope the node is read in
   * @param {Object|undefined} usePath The place the value is used, which
   *   decides the writes that happened before it
   * @param {string} fromDir Directory relative specifiers resolve against
   * @param {number} [depth] Recursion depth
   * @returns {*} A value, or UNKNOWN
   */
  const evaluate = (rawNode, scope, usePath, fromDir, depth = 0) => {
    const node = unwrapNode(rawNode);
    if (!node || depth > MAX_DEPTH || ++steps > MAX_STEPS) {
      return UNKNOWN;
    }
    const value = (child) =>
      evaluate(child, scope, usePath, fromDir, depth + 1);
    switch (node.type) {
      case "StringLiteral":
      case "NumericLiteral":
      case "BooleanLiteral":
        return node.value;
      case "NullLiteral":
        return null;
      case "TemplateLiteral": {
        let text = node.quasis[0]?.value.cooked ?? "";
        for (const [index, expression] of node.expressions.entries()) {
          text = concatenate(
            concatenate(text, value(expression)),
            node.quasis[index + 1]?.value.cooked ?? "",
          );
        }
        return text;
      }
      case "BinaryExpression":
        return node.operator === "+"
          ? concatenate(value(node.left), value(node.right))
          : UNKNOWN;
      case "LogicalExpression": {
        if (node.operator === "&&") {
          return UNKNOWN;
        }
        const left = value(node.left);
        if (readsEnvironment(node.left, scope)) {
          const fallback = unwrapEnv(value(node.right));
          return fallback === UNKNOWN ? UNKNOWN : envValue(fallback);
        }
        if (left === undefined || left === null) {
          return value(node.right);
        }
        if (left === UNKNOWN) {
          return UNKNOWN;
        }
        return node.operator === "??" || unwrapEnv(left)
          ? left
          : value(node.right);
      }
      case "ImportExpression":
        return requireValue(node.source.value, fromDir, depth);
      case "ObjectExpression":
        return evaluateObject(node, scope, usePath, fromDir, depth);
      case "ArrayExpression": {
        const items = [];
        for (const element of node.elements) {
          if (element?.type === "SpreadElement") {
            const spread = unwrapEnv(value(element.argument));
            if (spread?.kind !== "array") {
              return UNKNOWN;
            }
            items.push(...spread.items);
          } else {
            items.push(element ? value(element) : undefined);
          }
        }
        return arrayValue(items);
      }
      case "Identifier": {
        const binding = scope.getBinding(node.name);
        if (!binding) {
          return node.name === "undefined" ? undefined : UNKNOWN;
        }
        if (active.has(binding)) {
          return UNKNOWN;
        }
        active.add(binding);
        try {
          return applyWrites(
            declaredValue(binding, node.name, usePath, fromDir, depth),
            binding,
            usePath,
            fromDir,
          );
        } finally {
          active.delete(binding);
        }
      }
      case "MemberExpression":
      case "OptionalMemberExpression": {
        let key = staticKeyOf(node, node.property);
        if (key === undefined) {
          const computed = unwrapEnv(value(node.property));
          if (typeof computed !== "string" && typeof computed !== "number") {
            return UNKNOWN;
          }
          key = String(computed);
        }
        if (node.object.type === "ThisExpression") {
          const classPath = usePath?.findParent((parent) => parent.isClass());
          const method = usePath?.findParent(
            (parent) => parent.isClassMethod() || parent.isClassProperty(),
          );
          return classPath
            ? getProperty(
                classObject(
                  classPath,
                  Boolean(method?.node.static),
                  fromDir,
                  depth,
                ),
                key,
              )
            : UNKNOWN;
        }
        return getProperty(value(node.object), key);
      }
      case "NewExpression": {
        if (node.callee.type !== "Identifier") {
          return UNKNOWN;
        }
        const declared = scope.getBinding(node.callee.name)?.path;
        return declared?.isClassDeclaration()
          ? classObject(declared, false, fromDir, depth)
          : UNKNOWN;
      }
      case "CallExpression":
      case "OptionalCallExpression":
        return evaluateCall(node, scope, usePath, fromDir, depth);
      default:
        return UNKNOWN;
    }
  };

  // The module an expression names, or the member of one. Only imports,
  // requires and names bound to their members are followed, so every call of
  // a file can be asked about.
  const moduleRefs = new Map();
  const moduleRefOf = (rawNode, scope, depth = 0) => {
    const node = unwrapNode(rawNode);
    if (!node || depth > 8) {
      return undefined;
    }
    if (isMemberNode(node)) {
      const holder = moduleRefOf(node.object, scope, depth + 1);
      const key = staticKeyOf(node, node.property);
      return holder && key !== undefined && holder.members.length < 3
        ? moduleValue(holder.name, [...holder.members, key])
        : undefined;
    }
    if (node.type === "ImportExpression") {
      return moduleNamed(node.source.value);
    }
    if (isCallNode(node)) {
      const { callee } = node;
      return callee.type === "Import" ||
        (callee.name === "require" && !scope.getBinding("require"))
        ? moduleNamed(node.arguments[0]?.value)
        : undefined;
    }
    const binding =
      node.type === "Identifier" ? scope.getBinding(node.name) : undefined;
    if (!binding || binding.constantViolations.length) {
      return undefined;
    }
    if (moduleRefs.has(binding)) {
      return moduleRefs.get(binding);
    }
    moduleRefs.set(binding, undefined);
    const { path } = binding;
    let found;
    if (path.isTSImportEqualsDeclaration()) {
      found = moduleNamed(path.node.moduleReference?.expression?.value);
    } else if (binding.kind === "module") {
      const imported = moduleNamed(path.parentPath.node.source?.value);
      const key = path.isImportSpecifier()
        ? (path.node.imported.name ?? path.node.imported.value)
        : "default";
      found =
        imported && key !== "default"
          ? moduleValue(imported.name, [key])
          : imported;
    } else if (path.isVariableDeclarator() && path.node.init) {
      const source = moduleRefOf(path.node.init, path.scope, depth + 1);
      const bound = source && patternValue(path.node.id, node.name, source);
      found = bound?.value?.kind === "module" ? bound.value : undefined;
    }
    moduleRefs.set(binding, found);
    return found;
  };
  const moduleNamed = (spec) => {
    const known = KNOWN_MODULES.get(spec);
    return known ? moduleValue(known) : undefined;
  };

  return {
    evaluate: (node, path) => {
      steps = 0;
      return evaluate(node, path.scope, path, contextDir);
    },
    moduleRefOf: (node, path) => moduleRefOf(node, path.scope),
  };
};

// The OpenSSL group list of an ecdhCurve value; `auto` is the default.
export const groupList = (value) =>
  value.toLowerCase() === "auto"
    ? []
    : value
        .split(":")
        .map((token) => normalizeGroupName(token))
        .filter(Boolean);

// The entries of a cipher string that select suites, without the suites the
// string removes again by name. Exclusions, ordering and security level
// directives select nothing.
export const selectedCiphers = (value) => {
  if (!value) {
    return [];
  }
  const removed = new Set(
    value
      .split(/[:,\s]+/)
      .filter((entry) => entry.startsWith("!") || entry.startsWith("-"))
      .map((entry) => entry.slice(1)),
  );
  return cipherListEntries(value).filter((entry) => !removed.has(entry));
};

const SIGNATURE_ALGORITHM = /^[A-Za-z0-9_+?]+$/;

/**
 * The settings one TLS options object states.
 *
 * @param {Object} options Object value
 * @param {string} source The call, the prefix of each setting source
 * @returns {Object|undefined} The setting, or undefined when nothing is stated
 */
const settingFromOptions = (options, source) => {
  const stated = {};
  let runtimeConfigurable = false;
  for (const name of TLS_OPTION_NAMES) {
    const value = options.props.get(name);
    const plain = unwrapEnv(value);
    if (typeof plain === "string" && plain) {
      stated[name] = plain;
      runtimeConfigurable ||= isEnv(value);
    }
  }
  const setting = { groups: [] };
  const names = [];
  const groups = stated.ecdhCurve ? groupList(stated.ecdhCurve) : [];
  if (groups.length) {
    setting.groups = groups;
    names.push("ecdhCurve");
  }
  const method = SECURE_PROTOCOL_METHODS.get(stated.secureProtocol);
  const conflict =
    stated.secureProtocol !== undefined &&
    (NODE_TLS_VERSIONS.has(stated.minVersion) ||
      NODE_TLS_VERSIONS.has(stated.maxVersion));
  if (!conflict) {
    for (const name of ["minVersion", "maxVersion"]) {
      const version = NODE_TLS_VERSIONS.get(stated[name]);
      if (version) {
        setting[name] = version;
        names.push(name);
      }
    }
    if (method) {
      Object.assign(setting, method);
      setting.secureProtocol = stated.secureProtocol;
      names.push("secureProtocol");
    }
  }
  const ciphers = selectedCiphers(stated.ciphers);
  if (ciphers.length) {
    setting.ciphers = ciphers;
    names.push("ciphers");
  }
  const sigalgs = (stated.sigalgs || "")
    .split(":")
    .filter((token) => SIGNATURE_ALGORITHM.test(token));
  if (sigalgs.length) {
    setting.sigalgs = sigalgs;
    names.push("sigalgs");
  }
  if (!names.length) {
    return undefined;
  }
  setting.source = names.map((name) => `${source}.${name}`).join(",");
  if (runtimeConfigurable) {
    setting.runtimeConfigurable = true;
  }
  return setting;
};

const asOptions = (value) => {
  const plain = unwrapEnv(value);
  return plain?.kind === "object" ? plain : undefined;
};

/**
 * The options argument of one recognized call, with the setting source.
 *
 * @param {string} api Module and member, such as `https.request`
 * @param {Function} argument Evaluates the argument at an index
 * @returns {{source: string, options: Object}|undefined}
 */
const optionsOfCall = (api, argument) => {
  const first = (source, index) => {
    const options = asOptions(argument(index));
    return options && { source, options };
  };
  switch (api) {
    case "tls.createServer":
    case "tls.createSecureContext":
    case "https.createServer":
    case "https.Agent":
    case "http2.createSecureServer":
      return first(api, 0);
    case "tls.connect":
      // (options[, cb]), (path[, options][, cb]), (port[, host][, options])
      return first(api, 0) || first(api, 1) || first(api, 2);
    case "https.request":
    case "https.get":
      // (url[, options][, cb]) or (options[, cb])
      return first(api, 0) || first(api, 1);
    case "http2.connect": {
      const authority = unwrapEnv(argument(0));
      return typeof authority === "string" && authority.startsWith("http:")
        ? undefined
        : first(api, 1);
    }
    case "undici.Agent":
    case "undici.Client":
    case "undici.Pool": {
      const dispatcher = asOptions(argument(api === "undici.Agent" ? 0 : 1));
      const connect = dispatcher && asOptions(dispatcher.props.get("connect"));
      return connect && { source: `${api}.connect`, options: connect };
    }
    default:
      return undefined;
  }
};

const DEFAULT_ASSIGNMENTS = new Map([
  ["DEFAULT_MIN_VERSION", "minVersion"],
  ["DEFAULT_MAX_VERSION", "maxVersion"],
  ["DEFAULT_CIPHERS", "ciphers"],
  ["DEFAULT_ECDH_CURVE", "ecdhCurve"],
]);

/**
 * Reads the TLS settings a parsed JavaScript or TypeScript file states.
 *
 * @param {Object} ast Babel AST of the file
 * @param {string} source The file's text
 * @param {Object} context contextDir (the file's directory), rootDir (the
 *   scanned tree the module reads stay inside) and parserOptions
 * @returns {Object[]} One setting per call or assignment, in source order:
 *   source, line, column, groups, and when stated minVersion, maxVersion,
 *   secureProtocol, ciphers (the selecting entries of the string), sigalgs and
 *   runtimeConfigurable
 */
export function analyzeTlsSourceSettings(ast, source, context) {
  if (!TLS_SOURCE_HINTS.some((hint) => source.includes(hint))) {
    return [];
  }
  const { evaluate, moduleRefOf } = createEvaluator(context);
  const settings = [];
  const record = (setting, node) => {
    if (setting) {
      settings.push({
        ...setting,
        line: node.loc?.start.line,
        column: node.loc?.start.column,
      });
    }
  };
  const visitCall = (path) => {
    const node = path.node;
    const callee = moduleRefOf(node.callee, path);
    if (!callee?.members.length) {
      return;
    }
    const api = `${callee.name}.${callee.members.join(".")}`;
    const found = optionsOfCall(api, (index) =>
      node.arguments[index] && node.arguments[index].type !== "SpreadElement"
        ? evaluate(node.arguments[index], path)
        : undefined,
    );
    record(found && settingFromOptions(found.options, found.source), node);
  };
  try {
    babelTraverse(ast, {
      "CallExpression|OptionalCallExpression|NewExpression": visitCall,
      AssignmentExpression: (path) => {
        const { left, right, operator } = path.node;
        if (operator !== "=" || !isMemberNode(left)) {
          return;
        }
        const defaultName = staticKeyOf(left, left.property);
        const name = DEFAULT_ASSIGNMENTS.get(defaultName);
        if (!name) {
          return;
        }
        const holder = moduleRefOf(left.object, path);
        if (holder?.name !== "tls" || holder.members.length) {
          return;
        }
        const setting = settingFromOptions(
          objectValue(new Map([[name, evaluate(right, path)]])),
          "tls",
        );
        if (setting) {
          record({ ...setting, source: `tls.${defaultName}` }, right);
        }
      },
    });
  } catch {
    // Babel rejects some TypeScript redeclarations while it builds scopes.
    return settings;
  }
  return settings;
}
