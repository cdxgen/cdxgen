/**
 * TLS settings written in JavaScript and TypeScript code (#4962): the options
 * the Node.js tls, https and http2 APIs, https.Agent and the undici dispatchers
 * take, and the tls.DEFAULT_* assignments.
 *
 * Only a value the source fixes is reported. A name is followed through its
 * declaration, spreads, Object.assign, object literals, class fields, a
 * function that returns one object and a module of the scanned tree, and the
 * writes to an options object are applied in the order they run in. Options a
 * function receives as a parameter are read from the calls of the function in
 * the file. Anything the walk cannot decide is left out.
 */

import { readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { parse } from "@babel/parser";
import traverse from "@babel/traverse";

import { cipherListEntries, normalizeGroupName } from "./tlsGroupConfig.js";
import { specifierNames } from "./tlsProjectImports.js";

const babelTraverse = traverse.default || traverse;

const UNKNOWN = Symbol("unknown");
const MAX_DEPTH = 24;
const MAX_STEPS = 20_000;
const MAX_WRITES = 200;
const MAX_CALLER_RUNS = 64;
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
  ["crypto", "crypto"],
  ["node:crypto", "crypto"],
  ["constants", "constants"],
  ["node:constants", "constants"],
  ["module", "module"],
  ["node:module", "module"],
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
  "secureOptions",
  "honorCipherOrder",
];

// The version switches of SSL_OP_*, with the values Node.js has in
// crypto.constants. SSL_OP_NO_SSLv2 is 0 and switches nothing off.
const SSL_OP_VERSION_FLAGS = new Map([
  ["SSL_OP_NO_SSLv2", 0],
  ["SSL_OP_NO_SSLv3", 0x02000000],
  ["SSL_OP_NO_TLSv1", 0x04000000],
  ["SSL_OP_NO_TLSv1_1", 0x10000000],
  ["SSL_OP_NO_TLSv1_2", 0x08000000],
  ["SSL_OP_NO_TLSv1_3", 0x20000000],
]);

const DISABLED_VERSION_FLAGS = [
  ["ssl3", 0x02000000],
  ["1.0", 0x04000000],
  ["1.1", 0x10000000],
  ["1.2", 0x08000000],
  ["1.3", 0x20000000],
];

const TLS_VERSION_ORDER = ["1.0", "1.1", "1.2", "1.3"];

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

// A member of a recognized module. `default` is the module itself, and the
// SSL_OP_* constants are numbers.
const moduleMember = (holder, key) => {
  if (key === "default" && !holder.members.length) {
    return holder;
  }
  const isConstant =
    holder.name === "constants"
      ? !holder.members.length
      : holder.name === "crypto" && holder.members.join() === "constants";
  if (isConstant && key.startsWith("SSL_OP_")) {
    return SSL_OP_VERSION_FLAGS.get(key) ?? 0;
  }
  return moduleValue(holder.name, [...holder.members, key]);
};

const getProperty = (value, key) => {
  const target = unwrapEnv(value);
  if (target?.kind === "module") {
    return moduleMember(target, key);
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
const createEvaluator = ({
  contextDir,
  rootDir,
  parserOptions,
  filePath,
  projectImports,
}) => {
  const modules = new Map();
  const active = new Set();
  const writesOfBinding = new Map();
  // The call each function parameter is read from in the current run, the
  // function whose call still has to be chosen, and whether an object had
  // more writes than are followed.
  let frame = new Map();
  let pending;
  let overflowed = false;
  // Why the calls of a function whose parameter was read are not all known,
  // and whether a call that is known passes it a TLS option.
  let escaped;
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
    let starred;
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
      if (node.type === "ExportAllDeclaration") {
        const all = requireValue(node.source.value, moduleDir, depth + 1);
        if (all?.kind === "module") {
          starred = all;
        } else if (all?.kind === "object") {
          mergeInto(exported, all);
        }
        continue;
      }
      if (node.type === "ExportNamedDeclaration" && node.source) {
        const from = requireValue(node.source.value, moduleDir, depth + 1);
        for (const specifier of node.specifiers) {
          const name = specifier.exported.name ?? specifier.exported.value;
          exported.props.set(
            name,
            specifier.local
              ? getProperty(from, specifier.local.name ?? specifier.local.value)
              : from,
          );
        }
        continue;
      }
      if (node.type === "ExportNamedDeclaration") {
        if (node.declaration) {
          declare(statement.get("declaration"));
        }
        for (const specifier of statement.get("specifiers")) {
          const local = specifier.node.local;
          const name = specifier.node.exported;
          if (local && name) {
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
    return starred && exported.kind === "object" && !exported.props.size
      ? starred
      : exported;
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
      overflowed = true;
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
  const patternValue = (pattern, name, source, fallback) => {
    if (pattern.type === "Identifier") {
      return pattern.name === name ? { value: source } : undefined;
    }
    if (pattern.type === "AssignmentPattern") {
      // The written default stands in for a value that is not there.
      const given =
        source === undefined ? (fallback?.(pattern.right) ?? UNKNOWN) : source;
      return patternValue(pattern.left, name, given, fallback);
    }
    if (pattern.type === "ObjectPattern") {
      for (const property of pattern.properties) {
        const found =
          property.type === "RestElement"
            ? patternValue(property.argument, name, UNKNOWN, fallback)
            : patternValue(
                property.value,
                name,
                getProperty(source, staticKeyOf(property, property.key)),
                fallback,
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
          patternValue(
            element,
            name,
            getProperty(source, `${index}`),
            fallback,
          );
        if (found) {
          return found;
        }
      }
    }
    return undefined;
  };

  // The calls of a function or method, and why there may be others: it is
  // exported, or it is used as a value.
  const callersOf = (functionPath) =>
    functionPath.isClassMethod() || functionPath.isClassPrivateMethod()
      ? methodCallers(functionPath)
      : functionCallers(functionPath);

  const PASSED = "passed";
  const EXPORTED = "exported";

  // The names a module exports the value of a reference under.
  const exportedAs = (reference) => {
    const { parentPath } = reference;
    if (reference.isExportDefaultDeclaration()) {
      return ["default"];
    }
    if (reference.isExportNamedDeclaration()) {
      const { declaration } = reference.node;
      return declaration?.id
        ? [declaration.id.name]
        : (declaration?.declarations || []).map((entry) => entry.id.name);
    }
    if (parentPath.isExportSpecifier()) {
      return [parentPath.node.exported.name ?? parentPath.node.exported.value];
    }
    if (parentPath.isExportDefaultDeclaration()) {
      return ["default"];
    }
    let holder = reference;
    let key;
    if (
      parentPath.isObjectProperty() &&
      parentPath.node.value === reference.node
    ) {
      key = staticKeyOf(parentPath.node, parentPath.node.key);
      holder = parentPath.parentPath;
    }
    const assignment = holder.parentPath;
    if (
      !assignment?.isAssignmentExpression() ||
      assignment.node.right !== holder.node
    ) {
      return undefined;
    }
    const left = memberText(assignment.node.left);
    if (left === "module.exports") {
      return [key ?? "module.exports"];
    }
    const named = /^(?:module\.)?exports\.([^.]+)$/.exec(left);
    return named && !key ? [named[1]] : undefined;
  };

  const functionCallers = (functionPath) => {
    const { parentPath, node } = functionPath;
    const id = functionPath.isFunctionDeclaration()
      ? node.id
      : parentPath.isVariableDeclarator()
        ? parentPath.node.id
        : undefined;
    const binding =
      id?.type === "Identifier"
        ? parentPath.scope.getBinding(id.name)
        : undefined;
    if (!binding) {
      // A function written where it is used is handed to something, unless
      // what takes it is an export.
      const exported = exportedAs(functionPath);
      return exported
        ? withImportedCalls(
            [],
            new Set(exported),
            usedThroughExports(functionPath, exported) ? PASSED : undefined,
          )
        : { calls: [], other: PASSED };
    }
    if (binding.constantViolations.length) {
      return { calls: [], other: PASSED };
    }
    const calls = [];
    const names = new Set();
    let other;
    const declaration = functionPath.isFunctionDeclaration()
      ? parentPath
      : parentPath.parentPath.parentPath;
    if (declaration.isExportDefaultDeclaration()) {
      names.add("default");
    } else if (declaration.isExportNamedDeclaration()) {
      names.add(id.name);
    }
    for (const reference of binding.referencePaths) {
      const parent = reference.parentPath;
      if (
        parent &&
        (isCallNode(parent.node) || parent.node.type === "NewExpression") &&
        parent.node.callee === reference.node
      ) {
        calls.push(localCall(parent));
        continue;
      }
      const exported = exportedAs(reference);
      if (exported) {
        for (const name of exported) {
          names.add(name);
        }
      } else {
        other = PASSED;
      }
    }
    return withImportedCalls(calls, names, other);
  };

  // Adds the calls other files make of an exported function.
  const withImportedCalls = (calls, names, other) => {
    if (!names.size || other) {
      return { calls, other };
    }
    const outside = importedCalls(names);
    // With no call to see at all, whatever loads the module may make one.
    return outside && (outside.length || calls.length)
      ? { calls: calls.concat(outside) }
      : { calls, other: EXPORTED };
  };

  // Whether the file also reaches an export through `exports` itself.
  const usedThroughExports = (path, names) => {
    const members = names.flatMap((name) => [
      `exports.${name}`,
      `module.exports.${name}`,
    ]);
    let used = false;
    path.scope.getProgramParent().path.traverse({
      MemberExpression: (member) => {
        const { parentPath, node } = member;
        used ||=
          members.includes(memberText(node)) &&
          !(
            parentPath.isAssignmentExpression() && parentPath.node.left === node
          );
      },
    });
    return used;
  };

  // The calls of a constructor or method of a class the file does not export:
  // every instance has to stay where its uses can be seen.
  const methodCallers = (methodPath) => {
    const classPath = methodPath.parentPath.parentPath;
    const { node } = methodPath;
    const id = classPath.isClassDeclaration()
      ? classPath.node.id
      : classPath.parentPath.isVariableDeclarator()
        ? classPath.parentPath.node.id
        : undefined;
    const binding =
      id?.type === "Identifier"
        ? (classPath.isClassDeclaration()
            ? classPath.parentPath.scope
            : classPath.scope
          ).getBinding(id.name)
        : undefined;
    const isConstructor = node.kind === "constructor";
    const isPrivate = node.type === "ClassPrivateMethod";
    const name = staticKeyOf(node, node.key);
    if (
      !binding ||
      name === undefined ||
      !["method", "constructor"].includes(node.kind) ||
      (classPath.node.superClass && !isConstructor)
    ) {
      return { calls: [], other: PASSED };
    }
    if (
      classPath.parentPath.isExportDeclaration() ||
      binding.referencePaths.some((reference) => exportedAs(reference))
    ) {
      return { calls: [], other: EXPORTED };
    }
    const calls = [];
    let other;
    // One access of the method: a call of it, or another way to reach it.
    const access = (member) => {
      const key = staticKeyOf(member.node, member.node.property);
      if (key === undefined) {
        other = PASSED;
      } else if (key === name) {
        const parent = member.parentPath;
        if (isCallNode(parent.node) && parent.node.callee === member.node) {
          calls.push(localCall(parent));
        } else {
          other = PASSED;
        }
      }
    };
    const holds = (path) => {
      const parent = path.parentPath;
      if (isMemberNode(parent.node) && parent.node.object === path.node) {
        access(parent);
      } else if (!parent.isExpressionStatement()) {
        other = PASSED;
      }
    };
    for (const reference of binding.referencePaths) {
      const parent = reference.parentPath;
      if (
        parent.node.type === "NewExpression" &&
        parent.node.callee === reference.node
      ) {
        if (isConstructor) {
          calls.push(localCall(parent));
          continue;
        }
        const declarator = parent.parentPath;
        const instance =
          declarator.isVariableDeclarator() &&
          declarator.node.id.type === "Identifier"
            ? declarator.scope.getBinding(declarator.node.id.name)
            : undefined;
        if (!instance) {
          if (!node.static) {
            holds(parent);
          }
        } else if (instance.constantViolations.length) {
          other = PASSED;
        } else if (!node.static) {
          instance.referencePaths.forEach(holds);
        }
      } else if (
        isMemberNode(parent.node) &&
        parent.node.object === reference.node
      ) {
        if (node.static) {
          access(parent);
        }
      } else {
        other = PASSED;
      }
    }
    if (!isConstructor) {
      classPath.traverse({
        ThisExpression: (path) => {
          const method = path.findParent(
            (up) => up.isClassMethod() || up.isClassPrivateMethod(),
          );
          if (Boolean(method?.node.static) === node.static) {
            holds(path);
          }
        },
      });
    } else if (classPath.node.body.body.some((entry) => entry.static)) {
      other = PASSED;
    }
    // A private method cannot be reached from outside the class.
    return {
      calls,
      other: isPrivate && other === EXPORTED ? undefined : other,
    };
  };

  // A call written in this file.
  const localCall = (path) => ({
    node: path.node,
    argument: (node, fromDir, depth) =>
      evaluate(node, path.scope, path, fromDir, depth),
  });

  // The calls other files of the project make of what this file exports under
  // the names, or undefined when they cannot all be known.
  const imported = new Map();
  const importedCalls = (names) => {
    if (!projectImports || !filePath) {
      return undefined;
    }
    const key = [...names].sort().join();
    if (!imported.has(key)) {
      const importers = projectImports.importersOf(filePath, parserOptions);
      let calls = importers ? [] : undefined;
      for (const importer of importers || []) {
        const found = callsIn(importer, names);
        calls = found && calls ? calls.concat(found) : undefined;
      }
      imported.set(key, calls);
    }
    return imported.get(key);
  };

  // The calls one importing file makes of the names, or undefined when it
  // does anything else with them.
  const callsIn = ({ file, ast }, names) => {
    const other = createEvaluator({
      contextDir: dirname(file),
      rootDir,
      parserOptions,
    });
    const calls = [];
    let known = true;
    const isTarget = (spec) =>
      typeof spec === "string" && specifierNames(spec, file, filePath);
    const call = (path) => calls.push(other.callOf(path));
    // A value that is one of the exported functions.
    const useFunction = (path) => {
      const parent = path.parentPath;
      if (isCallNode(parent.node) && parent.node.callee === path.node) {
        call(parent);
      } else {
        known = false;
      }
    };
    // A value that is the module, with the functions as its members.
    const useModule = (path) => {
      const parent = path.parentPath;
      if (names.has("module.exports")) {
        useFunction(path);
      } else if (
        isMemberNode(parent.node) &&
        parent.node.object === path.node
      ) {
        const key = staticKeyOf(parent.node, parent.node.property);
        if (key === undefined) {
          known = false;
        } else if (names.has(key)) {
          useFunction(parent);
        }
      } else if (!parent.isExpressionStatement()) {
        known = false;
      }
    };
    const useBinding = (scope, name, use) => {
      const binding = scope.getBinding(name);
      if (!binding || binding.constantViolations.length) {
        known = false;
        return;
      }
      binding.referencePaths.forEach(use);
    };
    const bind = (target) => {
      const declarator = target.parentPath;
      if (!declarator.isVariableDeclarator()) {
        useModule(target);
        return;
      }
      const { id } = declarator.node;
      if (id.type === "Identifier") {
        useBinding(declarator.scope, id.name, useModule);
        return;
      }
      for (const property of id.properties || []) {
        const key =
          property.type === "ObjectProperty"
            ? staticKeyOf(property, property.key)
            : undefined;
        if (key === undefined || property.value.type !== "Identifier") {
          known = false;
        } else if (names.has(key)) {
          useBinding(declarator.scope, property.value.name, useFunction);
        }
      }
      known &&= id.type === "ObjectPattern";
    };
    const load = (path, spec) => {
      if (!isTarget(spec)) {
        return;
      }
      bind(path.parentPath.isAwaitExpression() ? path.parentPath : path);
    };
    try {
      babelTraverse(ast, {
        ImportDeclaration: (path) => {
          if (!isTarget(path.node.source.value)) {
            return;
          }
          for (const specifier of path.node.specifiers) {
            const local = specifier.local.name;
            if (specifier.type === "ImportNamespaceSpecifier") {
              useBinding(path.scope, local, useModule);
              continue;
            }
            const name =
              specifier.type === "ImportDefaultSpecifier"
                ? "default"
                : (specifier.imported.name ?? specifier.imported.value);
            if (names.has(name)) {
              useBinding(path.scope, local, useFunction);
            } else if (name === "default") {
              useBinding(path.scope, local, useModule);
            }
          }
        },
        "ExportNamedDeclaration|ExportAllDeclaration": (path) => {
          if (isTarget(path.node.source?.value)) {
            known = false;
          }
        },
        ImportExpression: (path) => load(path, path.node.source.value),
        CallExpression: (path) => {
          const { callee, arguments: args } = path.node;
          if (
            callee.type === "Import" ||
            (callee.name === "require" && !path.scope.getBinding("require"))
          ) {
            load(path, args[0]?.value);
          }
        },
      });
    } catch {
      return undefined;
    }
    return known ? calls : undefined;
  };

  // Whether an argument or a default hands over a TLS option.
  const statesTlsOption = (value) => {
    const plain = unwrapEnv(value);
    return (
      plain?.kind === "object" &&
      TLS_OPTION_NAMES.some((name) => plain.props.has(name))
    );
  };

  // The value of a function parameter: the argument of the call chosen for
  // this run, or the written default when there is no call.
  const parameterValue = (binding, name, fromDir, depth) => {
    const functionPath = binding.scope.path;
    if (!frame || !functionPath.isFunction()) {
      return UNKNOWN;
    }
    const index = functionPath.node.params.findIndex((param) =>
      patternValue(param, name, UNKNOWN),
    );
    const param = functionPath.node.params[index];
    if (!param) {
      return UNKNOWN;
    }
    const { calls, other } = callersOf(functionPath);
    const bound = (argument) =>
      patternValue(param, name, argument, (node) =>
        evaluate(node, functionPath.scope, undefined, fromDir, depth + 1),
      )?.value;
    if (other) {
      const passed = calls.map(
        (call) =>
          call.node.arguments[index] &&
          call.argument(call.node.arguments[index], fromDir, depth + 1),
      );
      if (param.type === "AssignmentPattern") {
        passed.push(
          evaluate(
            param.right,
            functionPath.scope,
            undefined,
            fromDir,
            depth + 1,
          ),
        );
      }
      escaped = {
        reason: other,
        statesOption: escaped?.statesOption || passed.some(statesTlsOption),
      };
      return UNKNOWN;
    }
    let argument;
    if (calls.length) {
      const call = frame.get(functionPath.node);
      if (!call) {
        pending ??= { node: functionPath.node, calls };
        return UNKNOWN;
      }
      const args = call.node.arguments;
      if (
        args.slice(0, index + 1).some((arg) => arg.type === "SpreadElement")
      ) {
        return UNKNOWN;
      }
      argument = args[index]
        ? call.argument(args[index], fromDir, depth + 1)
        : undefined;
    } else if (param.type !== "AssignmentPattern") {
      return UNKNOWN;
    }
    return bound(argument);
  };

  // The module `import(name).then((module) => ...)` hands its callback.
  const thenModuleSpecifier = (binding) => {
    const functionPath = binding.scope.path;
    const call = functionPath.parentPath;
    const callee = call?.node.callee;
    if (
      binding.kind !== "param" ||
      !functionPath.isFunction() ||
      !isCallNode(call.node) ||
      call.node.arguments[0] !== functionPath.node ||
      !isMemberNode(callee) ||
      staticKeyOf(callee, callee.property) !== "then"
    ) {
      return undefined;
    }
    const loaded = unwrapNode(callee.object);
    const spec =
      loaded.type === "ImportExpression"
        ? loaded.source
        : isCallNode(loaded) && loaded.callee.type === "Import"
          ? loaded.arguments[0]
          : undefined;
    return spec?.value;
  };

  // The module a `let` or `var` declared without a value is assigned, when
  // every assignment names the same one.
  const assignedModules = new Set();
  const assignedModule = (binding, depth) => {
    const { node } = binding.path;
    if (
      node.type !== "VariableDeclarator" ||
      node.id.type !== "Identifier" ||
      (node.init && node.init.type !== "NullLiteral") ||
      assignedModules.has(binding)
    ) {
      return undefined;
    }
    assignedModules.add(binding);
    let found;
    for (const violation of binding.constantViolations) {
      const assignment = violation.node;
      if (
        assignment.type !== "AssignmentExpression" ||
        assignment.operator !== "="
      ) {
        found = undefined;
        break;
      }
      const right = unwrapNode(assignment.right);
      if (
        right.type === "NullLiteral" ||
        (right.type === "Identifier" && right.name === "undefined")
      ) {
        continue;
      }
      const ref = moduleRefOf(right, violation.scope, depth + 1);
      if (
        ref?.kind !== "module" ||
        (found &&
          `${found.name}.${found.members}` !== `${ref.name}.${ref.members}`)
      ) {
        found = undefined;
        break;
      }
      found = ref;
    }
    assignedModules.delete(binding);
    return found;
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
      return assignedModule(binding, depth) ?? UNKNOWN;
    }
    const loaded = thenModuleSpecifier(binding);
    if (loaded !== undefined) {
      return patternValue(
        binding.scope.path.node.params[0],
        name,
        requireValue(loaded, fromDir, depth),
      )?.value;
    }
    if (binding.kind === "param") {
      return parameterValue(binding, name, fromDir, depth);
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
      return (
        patternValue(node.id, name, source, (given) =>
          evaluate(given, path.scope, usePath, fromDir, depth + 1),
        )?.value ?? undefined
      );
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
    if (isRequire(callee, scope) || callee.type === "Import") {
      return requireValue(args[0]?.value, fromDir, depth);
    }
    const api = moduleRefOf(callee, scope);
    if (api?.name === "tls" && api.members.join() === "createSecureContext") {
      return { kind: "context", node };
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
      case "BinaryExpression": {
        if (node.operator === "+") {
          return concatenate(value(node.left), value(node.right));
        }
        if (node.operator !== "|") {
          return UNKNOWN;
        }
        const operands = [value(node.left), value(node.right)].map(unwrapEnv);
        return operands.every((operand) => typeof operand === "number")
          ? operands[0] | operands[1]
          : UNKNOWN;
      }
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

  // Whether a callee is `require`, or a function createRequire returned.
  const isRequire = (callee, scope) => {
    if (callee.type === "Identifier") {
      const binding = scope.getBinding(callee.name);
      if (!binding) {
        return callee.name === "require";
      }
      const init = binding.path.node.init;
      return Boolean(
        init && isCallNode(init) && isCreateRequire(init, binding.path.scope),
      );
    }
    return isCallNode(callee) && isCreateRequire(callee, scope);
  };
  const isCreateRequire = (node, scope) => {
    const ref = moduleRefOf(node.callee, scope);
    return ref?.name === "module" && ref.members.join() === "createRequire";
  };

  // Whether a module of the tree names a TLS module itself. Only such a
  // module can hand a TLS API on, and reading the text costs far less than
  // parsing every module a file imports.
  const tlsModules = new Map();
  const namesTlsModule = (spec) => {
    if (!tlsModules.has(spec)) {
      let found = false;
      try {
        const file = contextDir && moduleFileOf(spec, contextDir);
        if (file && statSync(file).size <= MAX_MODULE_BYTES) {
          const text = readFileSync(file, "utf-8");
          found = TLS_SOURCE_HINTS.some((hint) => text.includes(hint));
        }
      } catch {
        found = false;
      }
      tlsModules.set(spec, found);
    }
    return tlsModules.get(spec);
  };

  // The module an expression names, or the member of one, or the exports of a
  // module of the scanned tree it can be read from. Only imports, requires
  // and names bound to their members are followed, so every call of a file
  // can be asked about. A module of the tree is read only for `local`.
  const moduleRefs = [new Map(), new Map()];
  const memberRef = (holder, key) => {
    if (holder?.kind === "module") {
      const member =
        holder.members.length < 3 ? moduleMember(holder, key) : undefined;
      return member?.kind === "module" ? member : undefined;
    }
    const member = holder?.kind === "object" && holder.props.get(key);
    return member?.kind === "module" || member?.kind === "object"
      ? member
      : undefined;
  };
  const moduleRefOf = (rawNode, scope, depth = 0, local = false) => {
    const node = unwrapNode(rawNode);
    if (!node || depth > 8) {
      return undefined;
    }
    if (isMemberNode(node)) {
      const holder = moduleRefOf(node.object, scope, depth + 1, local);
      const key = staticKeyOf(node, node.property);
      return key === undefined ? undefined : memberRef(holder, key);
    }
    if (node.type === "ImportExpression") {
      return moduleNamed(node.source.value, local);
    }
    if (isCallNode(node)) {
      const { callee } = node;
      return callee.type === "Import" || isRequire(callee, scope)
        ? moduleNamed(node.arguments[0]?.value, local)
        : undefined;
    }
    const binding =
      node.type === "Identifier" ? scope.getBinding(node.name) : undefined;
    if (!binding) {
      return undefined;
    }
    if (binding.constantViolations.length) {
      return assignedModule(binding, depth);
    }
    const cache = moduleRefs[Number(local)];
    if (cache.has(binding)) {
      return cache.get(binding);
    }
    cache.set(binding, undefined);
    const { path } = binding;
    let found;
    const loaded = thenModuleSpecifier(binding);
    if (loaded !== undefined) {
      const source = moduleNamed(loaded, local);
      const bound =
        source &&
        patternValue(binding.scope.path.node.params[0], node.name, source);
      found =
        bound?.value?.kind === "module" || bound?.value?.kind === "object"
          ? bound.value
          : undefined;
    } else if (path.isTSImportEqualsDeclaration()) {
      found = moduleNamed(path.node.moduleReference?.expression?.value, local);
    } else if (binding.kind === "module") {
      const imported = moduleNamed(path.parentPath.node.source?.value, local);
      const key = path.isImportSpecifier()
        ? (path.node.imported.name ?? path.node.imported.value)
        : "default";
      if (path.isImportNamespaceSpecifier()) {
        found = imported;
      } else if (imported?.kind === "object") {
        found = imported.props.has(key)
          ? memberRef(imported, key)
          : key === "default"
            ? imported
            : undefined;
      } else {
        found = imported && memberRef(imported, key);
      }
    } else if (path.isVariableDeclarator() && path.node.init) {
      const source = moduleRefOf(path.node.init, path.scope, depth + 1, local);
      const bound = source && patternValue(path.node.id, node.name, source);
      found =
        bound?.value?.kind === "module" || bound?.value?.kind === "object"
          ? bound.value
          : undefined;
    }
    cache.set(binding, found);
    return found;
  };
  const moduleNamed = (spec, local) => {
    const known = KNOWN_MODULES.get(spec);
    if (known) {
      return moduleValue(known);
    }
    if (
      !local ||
      typeof spec !== "string" ||
      !spec.startsWith(".") ||
      !namesTlsModule(spec)
    ) {
      return undefined;
    }
    const exported = exportsOf(spec, contextDir, 0);
    return exported?.kind === "module" || exported?.kind === "object"
      ? exported
      : undefined;
  };

  // Runs `compute` once, or once for every call of the functions whose
  // parameters it reads.
  const perCaller = (compute) => {
    const queue = [new Map()];
    const results = [];
    let runs = 0;
    overflowed = false;
    escaped = undefined;
    while (queue.length) {
      // Too many calls to follow: the parameters are left unread.
      frame = ++runs > MAX_CALLER_RUNS ? undefined : queue.shift();
      pending = undefined;
      const value = compute();
      if (!frame) {
        return { results: [value], parameterised: false, overflowed, escaped };
      }
      if (pending) {
        for (const call of pending.calls) {
          queue.push(new Map(frame).set(pending.node, call));
        }
      } else {
        results.push(value);
      }
    }
    const parameterised = runs > 1;
    frame = new Map();
    return { results, parameterised, overflowed, escaped };
  };

  return {
    evaluate: (node, path) => {
      steps = 0;
      return evaluate(node, path.scope, path, contextDir);
    },
    // The recognized module member an expression names.
    moduleRefOf: (node, path, local = false) => {
      const found = moduleRefOf(node, path.scope, 0, local);
      return found?.kind === "module" ? found : undefined;
    },
    perCaller,
    // A call of this file, for the file that declares the function.
    callOf: (path) => ({
      node: path.node,
      argument: (node) => {
        steps = 0;
        return evaluate(node, path.scope, path, contextDir);
      },
    }),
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

const SIGNATURE_ALGORITHM = /^[A-Za-z0-9_+?]+$/;

/**
 * The versions of a range that SSL_OP_NO_* options leave switched on. A server
 * accepts every one of them, a hole included, while a client offers the lowest
 * unbroken run, which is what OpenSSL sends in its ClientHello.
 *
 * @param {string} lowest Lowest version of the range
 * @param {string} highest Highest version of the range
 * @param {string[]} disabled Versions the options switch off
 * @param {boolean} isClient Whether the options configure a client
 * @returns {string[]} Versions, weakest first
 */
export function remainingTlsVersions(lowest, highest, disabled, isClient) {
  const versions = TLS_VERSION_ORDER.slice(
    TLS_VERSION_ORDER.indexOf(lowest),
    TLS_VERSION_ORDER.indexOf(highest) + 1,
  ).filter((version) => !disabled.includes(version));
  if (!isClient) {
    return versions;
  }
  const start = TLS_VERSION_ORDER.indexOf(versions[0]);
  return versions.filter(
    (version, index) => TLS_VERSION_ORDER[start + index] === version,
  );
}

/**
 * Removes the versions secureOptions switches off from the range of a setting.
 * The range is the one the options state, completed with the Node.js defaults
 * (1.2 to 1.3).
 *
 * @param {Object} setting Setting with disabledVersions, updated in place
 * @param {Object} options Object value the setting was read from
 * @param {boolean} isClient Whether the options configure a client
 */
const narrowVersions = (setting, options, isClient) => {
  // Without a switched-off TLS version the range is what the options state,
  // and a bound the source does not fix leaves the range unknown.
  const unread = ["minVersion", "maxVersion"].some(
    (name) => options.props.get(name) !== undefined && !setting[name],
  );
  if (unread || setting.disabledVersions.join() === "ssl3") {
    return;
  }
  const lowest = setting.minVersion ?? (setting.secureProtocol ? "1.0" : "1.2");
  const versions = remainingTlsVersions(
    lowest,
    setting.maxVersion ?? "1.3",
    setting.disabledVersions,
    isClient,
  );
  delete setting.minVersion;
  delete setting.maxVersion;
  if (versions.length) {
    setting.minVersion = versions[0];
    setting.maxVersion = versions[versions.length - 1];
    setting.versions = versions;
  }
};

/**
 * The settings one TLS options object states.
 *
 * @param {Object} options Object value
 * @param {string} source The call, the prefix of each setting source
 * @param {boolean} isClient Whether the options configure a client
 * @returns {Object|undefined} The setting, or undefined when nothing is stated
 */
const settingFromOptions = (options, source, isClient = false) => {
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
  const ciphers = stated.ciphers ? cipherListEntries(stated.ciphers) : [];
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
  const honorCipherOrder = unwrapEnv(options.props.get("honorCipherOrder"));
  if (typeof honorCipherOrder === "boolean") {
    setting.honorCipherOrder = honorCipherOrder;
    runtimeConfigurable ||= isEnv(options.props.get("honorCipherOrder"));
    names.push("honorCipherOrder");
  }
  const secureOptions = unwrapEnv(options.props.get("secureOptions"));
  const disabled = DISABLED_VERSION_FLAGS.filter(
    ([, flag]) => typeof secureOptions === "number" && secureOptions & flag,
  ).map(([version]) => version);
  if (disabled.length) {
    setting.disabledVersions = disabled;
    runtimeConfigurable ||= isEnv(options.props.get("secureOptions"));
    names.push("secureOptions");
    if (!conflict) {
      narrowVersions(setting, options, isClient);
    }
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
    case "tls.Server":
    case "https.createServer":
    case "https.Server":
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

const CLIENT_APIS = new Set([
  "tls.connect",
  "https.request",
  "https.get",
  "https.Agent",
  "http2.connect",
  "undici.Agent",
  "undici.Client",
  "undici.Pool",
]);

const GLOBAL_AGENT_OPTIONS = "https.globalAgent.options";

const apiName = (ref) => ref && [ref.name, ...ref.members].join(".");

// The TLS options the calls of a parameterised site cannot all state are left
// out of every one of them.
const commonOptions = (found) => {
  const unread = TLS_OPTION_NAMES.filter((name) =>
    found.some(({ options }) =>
      options.props.has(name)
        ? options.props.get(name) === UNKNOWN
        : options.open,
    ),
  );
  return found.map(({ source, options }) => {
    const props = new Map(options.props);
    for (const name of unread) {
      props.delete(name);
    }
    return { source, options: objectValue(props, options.open) };
  });
};

// Whether a createSecureContext() call is used other than as a secureContext
// option of an options object.
const contextUsedElsewhere = (path) => {
  const isOption = (at) =>
    at.parentPath.isObjectProperty() &&
    at.parentPath.node.value === at.node &&
    staticKeyOf(at.parentPath.node, at.parentPath.node.key) === "secureContext";
  if (isOption(path)) {
    return false;
  }
  const { parentPath } = path;
  const binding =
    parentPath.isVariableDeclarator() &&
    parentPath.node.id.type === "Identifier"
      ? parentPath.scope.getBinding(parentPath.node.id.name)
      : undefined;
  return !binding?.referencePaths.every(isOption);
};

// A file that reaches a TLS API through a module of its own tree names none
// of the TLS modules.
const RELATIVE_SPECIFIER = /["'`]\.{1,2}\//;
const RE_EXPORTED_USE =
  /\b(?:createServer|createSecureServer|createSecureContext|connect)\s*\(|\b(?:minVersion|maxVersion|ecdhCurve|secureProtocol|secureOptions|sigalgs|ciphers|honorCipherOrder)\b/;

const hasTlsSource = (source, rootDir) =>
  TLS_SOURCE_HINTS.some((hint) => source.includes(hint)) ||
  Boolean(
    rootDir && RELATIVE_SPECIFIER.test(source) && RE_EXPORTED_USE.test(source),
  );

/**
 * Reads the TLS settings a parsed JavaScript or TypeScript file states.
 *
 * @param {Object} ast Babel AST of the file
 * @param {string} source The file's text
 * @param {Object} context contextDir (the file's directory), rootDir (the
 *   scanned tree the module reads stay inside), parserOptions, and, for the
 *   callers of exported functions, filePath and projectImports
 * @returns {Object[]} One setting per call or assignment, in source order:
 *   source, line, column, groups, and when stated minVersion, maxVersion,
 *   secureProtocol, versions, disabledVersions, honorCipherOrder, ciphers
 *   (the selecting entries of the string), sigalgs, runtimeConfigurable,
 *   unknownReason and variant
 */
export function analyzeTlsSourceSettings(ast, source, context) {
  if (!hasTlsSource(source, context.rootDir)) {
    return [];
  }
  const { evaluate, moduleRefOf, perCaller } = createEvaluator(context);
  const sites = [];
  // The roles of the calls each createSecureContext() result is passed to.
  const contextRoles = new Map();

  // Reads one options site; `read` returns {source, options} or undefined.
  const addSite = (read, api, node, extra = {}) => {
    const { results, parameterised, overflowed, escaped } = perCaller(read);
    let found = results.filter(Boolean);
    if (parameterised && found.length !== results.length) {
      found = [];
    }
    if (parameterised) {
      found = commonOptions(found);
    }
    const isClient = CLIENT_APIS.has(api) || api === GLOBAL_AGENT_OPTIONS;
    found = found.filter(({ options }) => {
      const passed = options.props.get("secureContext");
      if (passed === undefined || passed === null) {
        return true;
      }
      if (passed.kind === "context") {
        const roles = contextRoles.get(passed.node) || new Set();
        contextRoles.set(passed.node, roles.add(isClient));
      }
      // A client takes everything from the context it is given. A server
      // ignores the option and keeps its own.
      return !isClient;
    });
    // Whether what was read leaves a TLS option open.
    const open = results.every(
      (result) =>
        !result ||
        result.options.open ||
        TLS_OPTION_NAMES.some(
          (name) => result.options.props.get(name) === UNKNOWN,
        ),
    );
    const named = results.some((result) =>
      TLS_OPTION_NAMES.some((name) => result?.options.props.has(name)),
    );
    let unknownReason;
    if (open && overflowed) {
      unknownReason = `more than ${MAX_WRITES} writes to an object the options are read from`;
    } else if (open && escaped && (named || escaped.statesOption)) {
      unknownReason = `the function that receives the options is ${escaped.reason === "passed" ? "passed as a value" : "exported and not every caller is known"}`;
    }
    if (found.length || unknownReason) {
      sites.push({ found, unknownReason, api, node, isClient, ...extra });
    }
  };

  const argumentReader = (path, args) => (index) =>
    args[index] && args[index].type !== "SpreadElement"
      ? evaluate(args[index], path)
      : undefined;

  const visitCall = (path) => {
    const node = path.node;
    if (
      memberText(node.callee) === "Object.assign" &&
      node.arguments.length > 1 &&
      apiName(moduleRefOf(node.arguments[0], path)) === GLOBAL_AGENT_OPTIONS
    ) {
      addSite(
        () => {
          const options = objectValue();
          for (const argument of node.arguments.slice(1)) {
            mergeInto(options, evaluate(argument, path));
          }
          return { source: GLOBAL_AGENT_OPTIONS, options };
        },
        GLOBAL_AGENT_OPTIONS,
        node,
      );
      return;
    }
    const callee = moduleRefOf(node.callee, path, true);
    if (!callee?.members.length) {
      return;
    }
    const api = apiName(callee);
    // An unrecognized API returns before any argument is read.
    const argument = argumentReader(path, node.arguments);
    addSite(
      () => optionsOfCall(api, argument),
      api,
      node,
      api === "tls.createSecureContext"
        ? { usedElsewhere: contextUsedElsewhere(path) }
        : {},
    );
  };

  const visitAssignment = (path) => {
    const { left, right, operator } = path.node;
    if (operator !== "=" || !isMemberNode(left)) {
      return;
    }
    const key = staticKeyOf(left, left.property);
    const holder = apiName(moduleRefOf(left.object, path));
    const isDefault = holder === "tls" && DEFAULT_ASSIGNMENTS.has(key);
    const isAgentOption =
      holder === GLOBAL_AGENT_OPTIONS && TLS_OPTION_NAMES.includes(key);
    const isAgentOptions = holder === "https.globalAgent" && key === "options";
    if (!isDefault && !isAgentOption && !isAgentOptions) {
      return;
    }
    const prefix = isDefault ? "tls" : GLOBAL_AGENT_OPTIONS;
    addSite(
      () => {
        const value = evaluate(right, path);
        const options = isAgentOptions
          ? asOptions(value)
          : objectValue(
              new Map([
                [isDefault ? DEFAULT_ASSIGNMENTS.get(key) : key, value],
              ]),
            );
        return options && { source: prefix, options };
      },
      prefix,
      right,
      isDefault ? { sourceName: `tls.${key}` } : {},
    );
  };

  try {
    babelTraverse(ast, {
      "CallExpression|OptionalCallExpression|NewExpression": visitCall,
      AssignmentExpression: visitAssignment,
    });
  } catch {
    // Babel rejects some TypeScript redeclarations while it builds scopes.
  }
  return sites.flatMap((site) => settingsOfSite(site, contextRoles));
}

// The settings of one site, one for every distinct options object the calls
// that reach it state.
const settingsOfSite = (site, contextRoles) => {
  const { found, unknownReason, api, node, sourceName, usedElsewhere } = site;
  const roles = contextRoles.get(node);
  // Only a server received the context, and a server ignores it.
  if (roles && !roles.has(true) && usedElsewhere === false) {
    return [];
  }
  const isClient = site.isClient || Boolean(roles?.has(true) && !usedElsewhere);
  const position = {
    line: node.loc?.start.line,
    column: node.loc?.start.column,
  };
  const distinct = new Map();
  for (const { source, options } of found) {
    const setting = settingFromOptions(options, source, isClient);
    if (setting) {
      if (sourceName) {
        setting.source = sourceName;
      }
      distinct.set(JSON.stringify(setting), { ...setting, ...position });
    }
  }
  const settings = [...distinct.values()];
  if (unknownReason) {
    if (settings.length) {
      settings[0].unknownReason = unknownReason;
    } else {
      settings.push({
        groups: [],
        source: sourceName || api,
        unknownReason,
        ...position,
      });
    }
  }
  return settings.map((setting, index) =>
    index ? { ...setting, variant: index + 1 } : setting,
  );
};
