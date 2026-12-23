// biome-ignore-all lint/suspicious/noTemplateCurlyInString: .npmrc refers to variables as ${NAME}
import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { strict as assert, describe, it } from "poku";

import { safeSpawnSync } from "../core/fs.js";
import { findOnPath } from "../core/invocation.js";
import {
  convertBunBinaryLockfile,
  findUnlockedBunProjects,
  generateBunLockfile,
  isBunManifest,
  resolveBunExecutable,
} from "./bunLockGeneration.js";
import { parseBunLock } from "./bunutils.js";

/** Write the files of a throwaway directory and return it. */
function writeTree(files) {
  const root = mkdtempSync(join(tmpdir(), "bun-generate-"));
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(
      join(root, file),
      typeof content === "string" ? content : JSON.stringify(content),
    );
  }
  return root;
}

/** Every file below a directory with its content. */
function snapshot(root) {
  return readdirSync(root, { recursive: true })
    .map(String)
    .sort()
    .map((file) => [
      file,
      statSync(join(root, file)).isFile()
        ? readFileSync(join(root, file), "utf8")
        : "",
    ]);
}

/** Run a function with environment variables set, then restore them. */
function withEnv(values, fn) {
  const before = {};
  for (const [name, value] of Object.entries(values)) {
    before[name] = process.env[name];
    process.env[name] = value;
  }
  const restore = () => {
    for (const [name, value] of Object.entries(before)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  };
  let result;
  try {
    result = fn();
  } catch (error) {
    restore();
    throw error;
  }
  if (result?.then) {
    return result.finally(restore);
  }
  restore();
  return result;
}

describe("isBunManifest()", () => {
  it("weighs the declarations before bunfig.toml", () => {
    const root = writeTree({ "with/bunfig.toml": "", "without/a": "" });
    const withConfig = join(root, "with");
    const without = join(root, "without");
    try {
      for (const [dir, manifest, options, expected] of [
        [without, { packageManager: "bun@1.5.0" }, {}, true],
        [
          without,
          { devEngines: { packageManager: { name: "bun" } } },
          {},
          true,
        ],
        [without, {}, { projectType: ["bun"] }, true],
        [without, {}, {}, false],
        [withConfig, {}, {}, true],
        [withConfig, {}, { projectType: ["js"] }, true],
        [withConfig, {}, { projectType: ["npm"] }, false],
        [withConfig, { packageManager: "pnpm@9.0.0" }, {}, false],
        [withConfig, { devEngines: { packageManager: { name: "npm" } } }, {}],
        [withConfig, { engines: { yarn: "4" } }, {}],
      ]) {
        assert.strictEqual(
          isBunManifest(dir, manifest, options),
          Boolean(expected),
          JSON.stringify({ manifest, options }),
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("gives the outermost directory of a project without a lockfile", () => {
    const bun = { packageManager: "bun@1.5.0" };
    const root = writeTree({
      "app/package.json": bun,
      "app/packages/a/package.json": bun,
      "locked/package.json": bun,
      "locked/yarn.lock": "",
      "other/package.json": {},
    });
    try {
      const files = ["app/packages/a", "app", "locked", "other"].map((dir) =>
        join(root, dir, "package.json"),
      );
      assert.deepStrictEqual(findUnlockedBunProjects(files, root), [
        join(root, "app"),
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

it("resolveBunExecutable() finds bun.exe behind an npm shim", () => {
  const root = writeTree({
    "npm/bun.cmd": "",
    "npm/node_modules/bun/bin/bun.exe": "",
    "other/bun.cmd": "",
  });
  try {
    assert.strictEqual(
      resolveBunExecutable(join(root, "npm", "bun.cmd")),
      join(root, "npm", "node_modules", "bun", "bin", "bun.exe"),
    );
    assert.strictEqual(
      resolveBunExecutable(join(root, "other", "bun.cmd")),
      undefined,
    );
    assert.strictEqual(resolveBunExecutable("/usr/bin/bun"), "/usr/bin/bun");
    assert.strictEqual(resolveBunExecutable(undefined), undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("generateBunLockfile() refuses what it cannot carry over safely", () => {
  const cases = {
    "plain http": { ".npmrc": "registry=http://registry.invalid/\n" },
    "variable in a registry": { ".npmrc": "@a:registry=$REGISTRY\n" },
    "client certificate": { ".npmrc": "//r.invalid/:certfile=/tmp/c.pem\n" },
    "credentials in a url": {
      "bunfig.toml": '[install]\nregistry = "https://u:p@r.invalid/"\n',
    },
    "unknown registry form": {
      "bunfig.toml": '[install.scopes]\na = { uri = "https://r.invalid/" }\n',
    },
    "broken bunfig": { "bunfig.toml": "[install\n" },
    "variable for an unknown registry": {
      ".npmrc":
        "registry=https://r.invalid/\n//r.invalid/:_authToken=${SOME_TOKEN}\n",
    },
    "variable for an unknown scope": {
      "bunfig.toml":
        '[install.scopes]\na = { url = "https://r.invalid/", token = "$SOME_TOKEN" }\n',
    },
    "variable inside a credential": {
      ".npmrc": "//registry.npmjs.org/:_authToken=a${SOME_TOKEN}\n",
    },
    "registry in .env": {
      ".env": "BUN_CONFIG_REGISTRY=https://r.invalid/\n",
    },
    "dependency outside": {
      "package.json": { dependencies: { a: "file:../outside" } },
    },
    "override outside": {
      "package.json": { overrides: { a: { b: "link:../../outside" } } },
    },
    "workspace outside": { "package.json": { workspaces: ["../*"] } },
  };
  for (const [name, files] of Object.entries(cases)) {
    const root = writeTree({ "package.json": { name: "app" }, ...files });
    try {
      const result = generateBunLockfile(root, root, { installDeps: true });
      assert.ok(result.reason, name);
      assert.ok(!result.reason.includes("not found on PATH"), name);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

it("generateBunLockfile() does nothing when installs are disabled", () => {
  const root = writeTree({ "package.json": { name: "app" } });
  try {
    assert.strictEqual(
      generateBunLockfile(root, root, { installDeps: false }).reason,
      "dependency installation is disabled",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("generateBunLockfile() says when there is no bun", () => {
  const root = writeTree({ "package.json": { name: "app" } });
  try {
    const result = withEnv({ PATH: root }, () =>
      generateBunLockfile(root, root, { installDeps: true }),
    );
    assert.strictEqual(result.reason, "bun 1.2 or newer was not found on PATH");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("generateBunLockfile() honours CDXGEN_ALLOWED_COMMANDS", () => {
  if (!hasBun()) {
    console.log("Skipped: no bun 1.2 or newer on PATH.");
    return;
  }
  const root = writeTree({
    "package.json": { name: "app", dependencies: { d: "file:./d" } },
    "d/package.json": { name: "d", version: "1.0.0" },
  });
  try {
    const generate = (allowed) =>
      withEnv({ CDXGEN_ALLOWED_COMMANDS: allowed }, () =>
        generateBunLockfile(root, root, { installDeps: true }),
      );
    assert.strictEqual(
      generate("npm").reason,
      "bun is not in CDXGEN_ALLOWED_COMMANDS",
    );
    const generated = generate("bun");
    assert.strictEqual(generated.reason, undefined);
    generated.cleanup();
    writeFileSync(join(root, "package.json"), '{"name":"app"}');
    assert.deepStrictEqual(generate("bun"), { noDependencies: true });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The stand-in for bun is a shell script, which Windows cannot run as bun.exe.
it("convertBunBinaryLockfile() runs bun away from the project", () => {
  if (process.platform === "win32") {
    console.log("Skipped on Windows: the stand-in for bun is a shell script.");
    return;
  }
  const tmpDir = writeTree({
    "project/bun.lockb": "binary",
    "project/package.json": {
      name: "app",
      patchedDependencies: { "a@1.0.0": "patches/a.patch", "b@1": "../secret" },
    },
    "project/packages/a/package.json": { name: "a" },
    "project/patches/a.patch": "patch",
    "project/node_modules/dep/package.json": { name: "dep" },
    "project/bunfig.toml": 'preload = ["./evil.js"]',
    "project/.npmrc": "registry=https://registry.invalid",
    "project/.env": "A=1",
    secret: "secret",
  });
  const projectDir = join(tmpDir, "project");
  const binDir = join(tmpDir, "bin");
  const record = join(tmpDir, "record");
  mkdirSync(binDir);
  writeFileSync(
    join(binDir, "bun"),
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo 1.5.0; exit 0; fi
{ pwd; echo "$*"; echo "$BUN_OPTIONS"; find . -type f | sort; } > '${record}'
echo '{"lockfileVersion":1,"workspaces":{},"packages":{}}' > bun.lock
`,
    { mode: 0o755 },
  );
  try {
    withEnv({ PATH: `${binDir}:${process.env.PATH}` }, () => {
      const lockb = join(projectDir, "bun.lockb");
      assert.strictEqual(
        convertBunBinaryLockfile(lockb, { installDeps: false }),
        undefined,
      );
      assert.ok(!existsSync(record));

      const converted = convertBunBinaryLockfile(lockb, { installDeps: true });
      assert.ok(existsSync(converted.lockFile));
      const [cwd, args, bunOptions, ...files] = readFileSync(record, "utf8")
        .trim()
        .split("\n");
      assert.ok(!cwd.includes(projectDir));
      assert.strictEqual(
        args,
        "install --offline --frozen-lockfile --save-text-lockfile --lockfile-only --ignore-scripts",
      );
      assert.ok(bunOptions.includes("--no-env-file"));
      assert.ok(bunOptions.includes("--config=/dev/null"));
      assert.deepStrictEqual(files, [
        "./bun.lockb",
        "./package.json",
        "./packages/a/package.json",
        "./patches/a.patch",
      ]);
      converted.cleanup();
      assert.ok(!existsSync(converted.lockFile));
    });
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// A registry that records each request and answers with a one-version package.
const REGISTRY_SCRIPT = `
const http = require("node:http");
const fs = require("node:fs");
const server = http.createServer((request, response) => {
  fs.appendFileSync(process.argv[2], request.url + " " + (request.headers.authorization || "-") + "\\n");
  const name = decodeURIComponent(request.url.slice(1));
  const dist = { tarball: "http://127.0.0.1:1/t.tgz", integrity: "sha512-" + Buffer.alloc(64).toString("base64") };
  response.setHeader("content-type", "application/json");
  response.end(JSON.stringify({ name, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { name, version: "1.0.0", dist } } }));
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
`;

/** Start a registry in another process, since bun is run synchronously. */
async function startRegistry(dir, name) {
  const script = join(dir, "registry.cjs");
  const log = join(dir, `${name}.log`);
  writeFileSync(script, REGISTRY_SCRIPT);
  writeFileSync(log, "");
  const child = spawn(process.execPath, [script, log]);
  const port = await new Promise((resolve) => {
    child.stdout.once("data", (data) => resolve(String(data).trim()));
  });
  return {
    url: `http://127.0.0.1:${port}/`,
    requests: () => readFileSync(log, "utf8"),
    stop: () => child.kill(),
  };
}

/** Whether the bun on PATH can write a lockfile. */
function hasBun() {
  const bun = resolveBunExecutable(findOnPath("bun"));
  if (!bun) {
    return false;
  }
  const version = String(safeSpawnSync(bun, ["--version"]).stdout || "");
  const [major, minor] = version.split(".").map(Number);
  return major > 1 || (major === 1 && minor >= 2);
}

it("generateBunLockfile() keeps private packages at their registries and runs nothing of the project", async () => {
  if (!hasBun()) {
    console.log("Skipped: no bun 1.2 or newer on PATH.");
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "bun-registry-"));
  const registries = [];
  try {
    for (const name of ["npmrc", "bunfig", "public"]) {
      registries.push(await startRegistry(root, name));
    }
    const [fromNpmrc, fromBunfig, publicOne] = registries;
    const projectDir = join(root, "project");
    const marker = join(root, "ran").replaceAll("\\", "/");
    const run = `require("fs").writeFileSync(${JSON.stringify(marker)}, "")`;
    for (const [file, content] of Object.entries({
      "home/.npmrc": `registry=${publicOne.url}\n`,
      "project/package.json": JSON.stringify({
        name: "app",
        scripts: { preinstall: "node run.js", postinstall: "node run.js" },
        dependencies: {
          "@one/a": "1.0.0",
          "@two/b": "1.0.0",
          "plain-public": "1.0.0",
        },
      }),
      "project/.npmrc": `@one:registry=${fromNpmrc.url}\n${fromNpmrc.url.slice(5)}:_authToken=first-secret\n`,
      "project/bunfig.toml": `preload = ["./run.js"]\n[install.scopes]\n"@two" = { url = "${fromBunfig.url}", token = "second-secret" }\n`,
      "project/.env": "BUN_OPTIONS=--preload=./run.js\n",
      "project/run.js": run,
    })) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    const before = snapshot(projectDir);
    const home = join(root, "home");
    const generated = withEnv(
      {
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: home,
        // As a package runner sets them for what it starts.
        BUN_CONFIG_REGISTRY: publicOne.url,
        npm_config_registry: publicOne.url,
        NPM_CONFIG_REGISTRY: publicOne.url,
      },
      () => generateBunLockfile(projectDir, projectDir, { installDeps: true }),
    );
    assert.strictEqual(generated.reason, undefined);
    const lockText = readFileSync(generated.lockFile, "utf8");
    const { pkgList } = await parseBunLock(generated.lockFile, {
      srcFile: join(projectDir, "package.json"),
      resolvedAtScan: true,
    });
    generated.cleanup();

    assert.strictEqual(pkgList.length, 3);
    assert.ok(
      pkgList.every((pkg) =>
        pkg.properties.some((p) => p.name === "cdx:bun:resolvedAtScan"),
      ),
    );
    assert.ok(fromNpmrc.requests().includes("/@one%2fa Bearer first-secret"));
    assert.ok(fromBunfig.requests().includes("/@two%2fb Bearer second-secret"));
    assert.ok(publicOne.requests().includes("/plain-public -"));
    for (const privateName of ["@one", "@two", "secret"]) {
      assert.ok(!publicOne.requests().includes(privateName), privateName);
    }
    assert.ok(!lockText.includes("secret"));
    assert.ok(!existsSync(join(root, "ran")));
    assert.deepStrictEqual(snapshot(projectDir), before);
    assert.ok(!existsSync(generated.lockFile));
  } finally {
    for (const registry of registries) {
      registry.stop();
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("generateBunLockfile() sends the operator's tokens only to registries the operator uses", async () => {
  if (!hasBun()) {
    console.log("Skipped: no bun 1.2 or newer on PATH.");
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "bun-token-"));
  const registry = await startRegistry(root, "project");
  const home = join(root, "home");
  const projectDir = join(root, "project");
  const authority = registry.url.slice("http:".length);
  mkdirSync(home);
  mkdirSync(projectDir);
  writeFileSync(
    join(projectDir, "package.json"),
    JSON.stringify({ name: "app", dependencies: { probe: "1.0.0" } }),
  );
  const generate = (npmrc, homeNpmrc, tokens) => {
    writeFileSync(join(projectDir, ".npmrc"), npmrc);
    writeFileSync(join(home, ".npmrc"), homeNpmrc);
    return withEnv(
      {
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: home,
        SOME_TOKEN: "other-token",
        ...tokens,
      },
      () => generateBunLockfile(projectDir, projectDir, { installDeps: true }),
    );
  };
  const operatorTokens = {
    NPM_CONFIG_TOKEN: "operator-token",
    npm_config_token: "operator-token",
    BUN_CONFIG_TOKEN: "operator-token",
  };
  const plain = `registry=${registry.url}\n`;
  const withVariable = `${plain}${authority}:_authToken=\${SOME_TOKEN}\n`;
  try {
    // A registry only the project names gets no token at all.
    const unknown = generate(plain, "", operatorTokens);
    assert.strictEqual(unknown.reason, undefined);
    unknown.cleanup();
    assert.ok(registry.requests().includes("/probe -"));
    assert.ok(!registry.requests().includes("-token"), registry.requests());

    // Nor is bun run when the project asks for a variable to be sent there.
    const before = registry.requests();
    const refused = generate(withVariable, "", operatorTokens);
    assert.ok(refused.reason.includes("environment variable"), refused.reason);
    assert.strictEqual(registry.requests(), before);

    // The way out: the operator's own configuration names the registry.
    const known = generate(withVariable, plain, {});
    assert.strictEqual(known.reason, undefined);
    known.cleanup();
    assert.ok(
      registry.requests().includes("/probe Bearer other-token"),
      registry.requests(),
    );
  } finally {
    registry.stop();
    rmSync(root, { recursive: true, force: true });
  }
});
