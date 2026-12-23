import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parse } from "@babel/parser";
import traverse from "@babel/traverse";
import { globSync } from "glob";
import { assert, describe, it } from "poku";

/*
 * Every place in the shipped code that can send something to another host is
 * listed in test/data/egress-sites.json, with the kind of identifier it sends and
 * what keeps an internal package name away from a public host. A new, moved or
 * repeated site fails this test until somebody has classified it.
 *
 * A site is any use of a networking function, of a function that wraps one, or
 * of a function that starts a program: a call, or the function passed on as a
 * value. Entries are keyed by file, enclosing function, callee and count, so
 * editing other lines does not break them.
 */

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));

/** The functions of each networking module; `*` means all of them. */
const MODULE_SINKS = {
  axios: "*",
  child_process: [
    "exec",
    "execFile",
    "execFileSync",
    "execSync",
    "fork",
    "spawn",
    "spawnSync",
  ],
  dgram: ["createSocket", "Socket"],
  dns: ["*resolve", "lookup", "lookupService", "reverse", "Resolver"],
  got: "*",
  http: ["Agent", "ClientRequest", "get", "globalAgent", "request"],
  http2: ["connect"],
  https: ["Agent", "get", "globalAgent", "request"],
  net: ["connect", "createConnection", "Socket"],
  "node-fetch": "*",
  tls: ["connect", "TLSSocket"],
  undici: [
    "Agent",
    "BalancedPool",
    "Client",
    "connect",
    "EnvHttpProxyAgent",
    "EventSource",
    "fetch",
    "pipeline",
    "Pool",
    "ProxyAgent",
    "request",
    "stream",
    "upgrade",
    "WebSocket",
  ],
  ws: "*",
  "@cdxgen/safer-exec": "*",
};

/** Functions of cdxgen that send requests or start programs. */
const PROJECT_SINKS = {
  "lib/core/activity.js": ["cdxgenAgent"],
  "lib/core/fs.js": ["denoClearEnvSpawnSync", "safeSpawn", "safeSpawnSync"],
  "lib/core/httpClient.js": ["createHttpClient"],
  "lib/inventory/cdxrs.js": ["runCdxrs"],
  "lib/inventory/envcontext.js": ["execGitCommand", "runSwiftCommand"],
  "lib/inventory/fetchBatch.js": ["gatedGet", "prefetchJson"],
  "lib/inventory/source.js": [
    "findGitRefForPurlVersion",
    "findGitRefForPurlVersionAsync",
    "gitClone",
    "gitCloneAsync",
    "hardenedGitCommand",
    "hardenedGitCommandAsync",
  ],
};

/** Wrappers that are not exported, so only their own module can call them. */
const LOCAL_SINKS = {
  "lib/ecosystems/ecosystems.js": ["pooledDocument"],
  "lib/ecosystems/parsers-elm.js": ["fetchJson"],
  "lib/ecosystems/terraformRegistry.js": ["fetchJson"],
  "lib/managers/oci.js": ["fetchJson"],
};

const GLOBAL_SINKS = ["EventSource", "fetch", "WebSocket", "XMLHttpRequest"];

const moduleName = (source) =>
  source.replace(/^node:/u, "").replace(/\/promises$/u, "");

function isSinkExport(module, name) {
  const sinks = MODULE_SINKS[module];
  return (
    sinks === "*" ||
    Boolean(
      sinks?.some((each) =>
        each.startsWith("*") ? name.startsWith(each.slice(1)) : each === name,
      ),
    )
  );
}

const parseSource = (code) =>
  parse(code, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
    plugins: ["typescript"],
  });

/** The repository path a relative import specifier points to. */
const resolveLocal = (file, source) =>
  source.startsWith(".")
    ? path.posix.join(path.posix.dirname(file), source)
    : undefined;

/**
 * Which names each module passes on, so that importing a sink from a module
 * that re-exports it is the same as importing it from where it is defined.
 *
 * @param {Map<string, Object>} programs Parsed files by repository path
 * @returns {(source: string, file: string, name: string) => string|undefined}
 *   The callee name of the sink an import of `name` from `source` gives
 */
function sinkResolver(programs) {
  const passedOn = new Map();
  for (const [file, ast] of programs) {
    const imports = new Map();
    for (const node of ast.program.body) {
      if (node.type !== "ImportDeclaration") {
        continue;
      }
      for (const specifier of node.specifiers) {
        imports.set(specifier.local.name, {
          source: node.source.value,
          name: specifier.imported?.name ?? "*",
        });
      }
    }
    const names = new Map();
    const stars = [];
    for (const node of ast.program.body) {
      if (node.type === "ExportAllDeclaration") {
        stars.push(node.source.value);
        continue;
      }
      if (node.type !== "ExportNamedDeclaration") {
        continue;
      }
      for (const specifier of node.specifiers) {
        const exported = specifier.exported.name ?? specifier.exported.value;
        const local = specifier.local?.name;
        if (node.source) {
          names.set(exported, {
            source: node.source.value,
            name: local ?? "*",
          });
        } else if (imports.has(local)) {
          names.set(exported, imports.get(local));
        }
      }
    }
    passedOn.set(file, { names, stars });
  }

  const resolve = (source, file, name, seen = new Set()) => {
    const local = resolveLocal(file, source);
    if (!local) {
      const module = moduleName(source);
      if (name === "*" || name === "default") {
        return MODULE_SINKS[module] ? `${module}.*` : undefined;
      }
      return isSinkExport(module, name) ? `${module}.${name}` : undefined;
    }
    if (PROJECT_SINKS[local]?.includes(name)) {
      return name;
    }
    if (name === "*" && PROJECT_SINKS[local]) {
      return `${local}.*`;
    }
    if (seen.has(`${local} ${name}`)) {
      return undefined;
    }
    seen.add(`${local} ${name}`);
    const module = passedOn.get(local);
    const direct = module?.names.get(name);
    if (direct) {
      return resolve(direct.source, local, direct.name, seen);
    }
    for (const star of module?.stars ?? []) {
      const found = resolve(star, local, name, seen);
      if (found) {
        return found;
      }
    }
    return undefined;
  };
  return resolve;
}

/** The sink that member `property` of the namespace `<module>.*` gives. */
function memberSink(namespace, property) {
  if (property === "default") {
    return namespace;
  }
  const module = namespace.slice(0, -2);
  if (PROJECT_SINKS[module]) {
    return PROJECT_SINKS[module].includes(property) ? property : undefined;
  }
  return isSinkExport(module, property) ? `${module}.${property}` : undefined;
}

function functionName(path) {
  for (let each = path; each; each = each.parentPath) {
    const { node, parent } = each;
    if (node.type === "ClassMethod" || node.type === "ClassPrivateMethod") {
      const owner = each.parentPath.parentPath.node.id?.name ?? "<class>";
      return `${owner}.${node.key.name ?? node.key.id?.name}`;
    }
    if (node.type === "ObjectMethod") {
      return node.key.name ?? node.key.value;
    }
    if (!each.isFunction()) {
      continue;
    }
    if (node.id) {
      return node.id.name;
    }
    if (parent.type === "VariableDeclarator" && parent.id.name) {
      return parent.id.name;
    }
    if (parent.type === "ObjectProperty") {
      return parent.key.name ?? parent.key.value;
    }
  }
  return "<module>";
}

const isCallee = (path) =>
  (path.parentPath.isCallExpression() ||
    path.parentPath.isNewExpression() ||
    path.parentPath.isOptionalCallExpression()) &&
  path.key === "callee";

/** Whether an identifier stands for its value, not for a name in a binding. */
function isUse(path) {
  const { parent, key } = path;
  if (/^(?:Import|Export)\w*Specifier$/u.test(parent.type)) {
    return false;
  }
  if (
    (parent.type === "MemberExpression" ||
      parent.type === "OptionalMemberExpression") &&
    key === "property" &&
    !parent.computed
  ) {
    return false;
  }
  if (parent.type === "ObjectProperty" && key === "key" && !parent.computed) {
    return false;
  }
  return path.isReferencedIdentifier();
}

/**
 * The network and process sites of a set of source files.
 *
 * @param {Object<string, string>} sources Source text by repository path
 * @returns {Array<{file: string, function: string, callee: string, count: number}>}
 */
function findEgressSites(sources) {
  const programs = new Map(
    Object.entries(sources).map(([file, code]) => [file, parseSource(code)]),
  );
  const resolve = sinkResolver(programs);
  const sites = new Map();
  for (const [file, ast] of programs) {
    const add = (path, callee) => {
      const site = { file, function: functionName(path), callee };
      const key = JSON.stringify(site);
      const known = sites.get(key) || { ...site, count: 0 };
      known.count++;
      sites.set(key, known);
    };

    /** Follow a value that is a sink, or a namespace holding sinks. */
    const use = (path, sink) => {
      const { parentPath } = path;
      const parent = parentPath.node;
      if (parentPath.isAwaitExpression()) {
        return use(parentPath, sink);
      }
      if (
        (parentPath.isMemberExpression() ||
          parentPath.isOptionalMemberExpression()) &&
        path.key === "object"
      ) {
        const property = parent.computed
          ? parent.property.value
          : parent.property.name;
        if (sink.endsWith(".*")) {
          if (property === undefined) {
            return add(path, `${sink} (computed)`);
          }
          const member = memberSink(sink, property);
          return member && use(parentPath, member);
        }
        // `cdxgenAgent.get` and `cdxgenAgent.get.call` are the same site.
        if (isCallee(parentPath)) {
          return add(path, `${sink}.${property}`);
        }
        return use(parentPath, `${sink}.${property}`);
      }
      if (parentPath.isVariableDeclarator() && path.key === "init") {
        const { id } = parent;
        if (id.type === "Identifier") {
          if (!sink.endsWith(".*")) {
            add(path, `${sink} (value)`);
          }
          return follow(parentPath.scope.getBinding(id.name), sink);
        }
        if (id.type === "ObjectPattern" && sink.endsWith(".*")) {
          return destructure(parentPath.scope, id, sink);
        }
      }
      if (isCallee(path)) {
        return add(path, sink);
      }
      return add(path, `${sink} (value)`);
    };
    const follow = (binding, sink) => {
      for (const reference of binding?.referencePaths ?? []) {
        if (isUse(reference)) {
          use(reference, sink);
        }
      }
    };
    const destructure = (scope, pattern, namespace) => {
      for (const property of pattern.properties) {
        const value = property.value ?? property.argument;
        const sink =
          property.type === "RestElement"
            ? namespace
            : memberSink(namespace, property.key.name ?? property.key.value);
        if (sink) {
          follow(scope.getBinding(value.left?.name ?? value.name), sink);
        }
      }
    };

    /** A namespace obtained with `import()` or `require()`. */
    const loaded = (path, source) => {
      const sink = resolve(source, file, "*");
      const member = path.parentPath;
      // import("x").then(({ name }) => ...)
      if (member.isMemberExpression() && member.node.property.name === "then") {
        const callback = member.parentPath.get("arguments.0");
        const parameter = callback?.node && callback.get("params.0");
        const namespace = sink ?? localNamespace(source);
        if (namespace && parameter?.node?.type === "ObjectPattern") {
          destructure(callback.scope, parameter.node, namespace);
        } else if (namespace && parameter?.node?.name) {
          follow(callback.scope.getBinding(parameter.node.name), namespace);
        }
        return;
      }
      const namespace = sink ?? localNamespace(source);
      if (namespace) {
        use(path, namespace);
      }
    };
    /** A module that only re-exports sinks still gives them as members. */
    const localNamespace = (source) => {
      const local = resolveLocal(file, source);
      if (!local) {
        return undefined;
      }
      const passed = Object.values(PROJECT_SINKS)
        .flat()
        .find((name) => resolve(source, file, name));
      return passed ? `${local}.*` : undefined;
    };

    traverse(ast, {
      ImportDeclaration(path) {
        const source = path.node.source.value;
        for (const specifier of path.node.specifiers) {
          const imported =
            specifier.type === "ImportNamespaceSpecifier"
              ? "*"
              : specifier.type === "ImportDefaultSpecifier"
                ? "default"
                : (specifier.imported.name ?? specifier.imported.value);
          const sink =
            resolve(source, file, imported) ??
            (imported === "*" ? localNamespace(source) : undefined);
          if (sink) {
            follow(path.scope.getBinding(specifier.local.name), sink);
          }
        }
      },
      "ExportNamedDeclaration|ExportAllDeclaration"(path) {
        const { node } = path;
        const source = node.source?.value;
        if (node.type === "ExportAllDeclaration") {
          const sink = resolve(source, file, "*") ?? localNamespace(source);
          if (sink) {
            add(path, `${sink} (re-export)`);
          }
          return;
        }
        for (const specifier of node.specifiers) {
          let sink;
          if (source) {
            sink = resolve(source, file, specifier.local?.name ?? "*");
          } else {
            const binding = path.scope.getBinding(specifier.local.name);
            if (binding?.path.parentPath?.isImportDeclaration()) {
              sink = resolve(
                binding.path.parent.source.value,
                file,
                binding.path.node.imported?.name ?? "*",
              );
            }
          }
          if (sink) {
            add(path, `${sink} (re-export)`);
          }
        }
      },
      ImportExpression(path) {
        const { value } = path.node.source;
        if (value === undefined) {
          add(path, "import(<expression>)");
        } else {
          loaded(path, value);
        }
      },
      CallExpression(path) {
        const { callee, arguments: args } = path.node;
        const made =
          callee.type === "Identifier" &&
          path.scope.getBinding(callee.name)?.path.node.init?.callee?.name ===
            "createRequire";
        const loads =
          callee.type === "Import" ||
          callee.name === "require" ||
          callee.property?.name === "getBuiltinModule" ||
          made;
        if (!loads) {
          return;
        }
        if (typeof args[0]?.value === "string") {
          loaded(path, args[0].value);
        } else {
          add(path, "import(<expression>)");
        }
      },
      Identifier(path) {
        const { name } = path.node;
        if (!isUse(path)) {
          return;
        }
        const binding = path.scope.getBinding(name);
        if (LOCAL_SINKS[file]?.includes(name) && binding) {
          use(path, name);
        } else if (PROJECT_SINKS[file]?.includes(name) && binding) {
          use(path, name);
        } else if (!binding && GLOBAL_SINKS.includes(name)) {
          use(path, name);
        } else if (!binding && name === "globalThis") {
          const property = path.parent.property?.name;
          if (GLOBAL_SINKS.includes(property)) {
            use(path.parentPath, property);
          }
        }
      },
    });
  }
  return [...sites.values()].sort((a, b) =>
    siteKey(a) < siteKey(b) ? -1 : siteKey(a) > siteKey(b) ? 1 : 0,
  );
}

const siteKey = (site) => `${site.file}\t${site.function}\t${site.callee}`;

const DATA_FILE = "test/data/egress-sites.json";
const SENDS = ["hash", "name", "none", "purl", "repository"];

function shippedSources() {
  const files = globSync(
    ["lib/**/*.{js,cjs,mjs}", "bin/**/*.{js,cjs,mjs}", "index.cjs"],
    { cwd: REPO_ROOT, ignore: ["**/*.poku.js", "**/*.d.ts"], nodir: true },
  );
  return Object.fromEntries(
    files.map((file) => [
      file.split(path.sep).join("/"),
      readFileSync(path.join(REPO_ROOT, file), "utf-8"),
    ]),
  );
}

const counted = (sites) =>
  new Map(sites.map((site) => [siteKey(site), site.count]));

/** The differences between the sites found and the sites listed. */
function compareSites(found, listed) {
  const inCode = counted(found);
  const inFile = counted(listed);
  const problems = [];
  for (const [key, count] of inCode) {
    if (!inFile.has(key)) {
      problems.push(`not listed: ${key} (${count})`);
    } else if (inFile.get(key) !== count) {
      problems.push(
        `count changed: ${key} is ${count}, listed ${inFile.get(key)}`,
      );
    }
  }
  for (const key of inFile.keys()) {
    if (!inCode.has(key)) {
      problems.push(`no longer exists: ${key}`);
    }
  }
  return problems;
}

/** The callees found in one module, as `<function> <callee> <count>`. */
const calleesOf = (code, extra = {}) =>
  findEgressSites({ "lib/a/b.js": code, ...extra })
    .filter((site) => site.file === "lib/a/b.js")
    .map((site) => `${site.function} ${site.callee} ${site.count}`);

describe("outbound call sites", () => {
  const { sites } = JSON.parse(
    readFileSync(path.join(REPO_ROOT, DATA_FILE), "utf-8"),
  );

  it(`are all listed in ${DATA_FILE}`, () => {
    assert.deepStrictEqual(
      compareSites(findEgressSites(shippedSources()), sites),
      [],
      `Classify the change in ${DATA_FILE}: what the site sends and what keeps an internal name from a public host.`,
    );
  });

  it("are each listed once, with what they send and why it is safe", () => {
    assert.strictEqual(counted(sites).size, sites.length);
    for (const site of sites) {
      const key = siteKey(site);
      assert.ok(SENDS.includes(site.sends), `${key}: sends ${site.sends}`);
      assert.ok(site.protection?.length > 20, `${key}: no protection`);
    }
  });

  it("reports an added, removed or repeated site", () => {
    const listed = [{ file: "a", function: "f", callee: "fetch", count: 1 }];
    assert.strictEqual(compareSites(listed, listed).length, 0);
    assert.strictEqual(compareSites(listed, []).length, 1);
    assert.strictEqual(compareSites([], listed).length, 1);
    assert.strictEqual(
      compareSites([{ ...listed[0], count: 2 }], listed).length,
      1,
    );
  });
});

describe("findEgressSites()", () => {
  const found = (code, expected, extra) =>
    assert.deepStrictEqual(calleesOf(code, extra), expected, code);

  it("finds direct, aliased and global calls", () => {
    found('import { request } from "undici"; function f() { request(u); }', [
      "f undici.request 1",
    ]);
    found('import { get as g } from "node:https"; const f = () => g(u);', [
      "f https.get 1",
    ]);
    found("async function f() { await fetch(u); await fetch(v); }", [
      "f fetch 2",
    ]);
    found("globalThis.fetch(u); new WebSocket(u);", [
      "<module> WebSocket 1",
      "<module> fetch 1",
    ]);
  });

  it("finds namespace and default imports", () => {
    found('import * as net from "node:net"; net.connect(1);', [
      "<module> net.connect 1",
    ]);
    found('import http from "http"; http.request(u);', [
      "<module> http.request 1",
    ]);
    found('import * as dns from "node:dns/promises"; dns.resolve4(h);', [
      "<module> dns.resolve4 1",
    ]);
  });

  it("finds dynamic imports and require", () => {
    found(
      'async function f() { const { connect } = await import("node:tls"); connect(1); }',
      ["f tls.connect 1"],
    );
    found('async function f() { (await import("undici")).request(u); }', [
      "f undici.request 1",
    ]);
    found('import("got").then(({ default: got }) => got(u));', [
      "<module> got.* 1",
    ]);
    found('const { spawn } = require("child_process"); spawn("curl");', [
      "<module> child_process.spawn 1",
    ]);
    found(
      'const req = createRequire(import.meta.url); req("node:dgram").createSocket("udp4");',
      ["<module> dgram.createSocket 1"],
    );
    found('process.getBuiltinModule("node:http2").connect(u);', [
      "<module> http2.connect 1",
    ]);
    found("function f(name) { return import(name); }", [
      "f import(<expression>) 1",
    ]);
  });

  it("finds the wrappers of cdxgen, through aliases and re-exports", () => {
    found(
      'import { cdxgenAgent as agent } from "../core/activity.js"; function f() { agent.get(u); }',
      ["f cdxgenAgent.get 1"],
    );
    found(
      'import * as batch from "../inventory/fetchBatch.js"; batch.gatedGet(u);',
      ["<module> gatedGet 1"],
    );
    found(
      'import { safeSpawnSync } from "./utils.js"; safeSpawnSync("wget");',
      ["<module> safeSpawnSync 1"],
      { "lib/a/utils.js": 'export * from "../core/fs.js";' },
    );
    found('export { prefetchJson } from "../inventory/fetchBatch.js";', [
      "<module> prefetchJson (re-export) 1",
    ]);
  });

  it("finds a sink that is passed on as a value", () => {
    found(
      'import { gatedGet } from "../inventory/fetchBatch.js"; function f() { return run(gatedGet); }',
      ["f gatedGet (value) 1"],
    );
    found("const send = fetch; send(u);", [
      "<module> fetch 1",
      "<module> fetch (value) 1",
    ]);
  });

  it("ignores comments, strings, other modules and local names", () => {
    found(
      '// fetch(u)\nconst s = "node:http fetch(u)"; const o = { fetch: 1 }; o.fetch;',
      [],
    );
    found("function fetch() {} fetch();", []);
    found('import { request } from "./local.js"; request(u);', []);
    found('import { isIP } from "node:net"; isIP(a);', []);
  });
});
