import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  createPackagePolicy,
  withPackagePolicy,
} from "../../core/packagePolicy.js";
import { preflightCommand } from "../../core/packageTools.js";

import "./js.js";

const root = mkdtempSync(join(tmpdir(), "cdxgen-preflight-js-"));
process.on("exit", () => rmSync(root, { force: true, recursive: true }));

const T = "https://trusted.corp.invalid/npm/";
const P = "https://public.example.invalid/npm/";

const SCOPED = ["@cdxcanary/"];
const UNSCOPED = ["@cdxcanary/", "cdxcanary-"];

const manifest = (dependencies = { "@cdxcanary/a": "1.0.0" }) =>
  JSON.stringify({ name: "app", version: "1.0.0", dependencies });

let count = 0;

/**
 * Run the check of one command. Files under `home/` are the user's, all others
 * are the project's.
 */
function check({
  command,
  args = ["install"],
  files = {},
  env = {},
  patterns = SCOPED,
  cwd = "",
  options = {},
}) {
  const dir = join(root, `case-${count++}`);
  const home = join(dir, "home");
  const project = join(dir, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  for (const [name, content] of Object.entries({
    "package.json": manifest(),
    ...files,
  })) {
    const path = name.startsWith("home/")
      ? join(dir, name)
      : join(project, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  const policy = createPackagePolicy({
    options: {
      internalPackagePrefix: patterns,
      internalRegistry: ["trusted.corp.invalid"],
    },
    env: {},
  });
  const warn = console.warn;
  console.warn = () => undefined;
  let outcome;
  try {
    outcome = withPackagePolicy(policy, () =>
      preflightCommand(command, args, {
        cwd: join(project, cwd),
        env: { HOME: home, USERPROFILE: home, PATH: dir, ...env },
        ...options,
      }),
    );
  } finally {
    console.warn = warn;
  }
  const [tool] = policy.summary().tools;
  return { verdict: tool?.verdict, outcome };
}

function table(tool, rows) {
  return describe(`the ${tool} pre-flight`, () => {
    for (const [title, input, verdict, env] of rows) {
      it(`${verdict}: ${title}`, () => {
        const result = check({ command: tool, ...input });
        assert.strictEqual(result.verdict, verdict, title);
        for (const [name, value] of Object.entries(env || {})) {
          assert.strictEqual(result.outcome.env[name], value, name);
        }
      });
    }
  });
}

const scope = `@cdxcanary:registry=${T}\n`;
const trustedDefault = `registry=${T}\n`;
const publicDefault = `registry=${P}\n`;
const AUDIT_OFF = {
  npm_config_audit: "false",
  npm_config_fund: "false",
  npm_config_update_notifier: "false",
};

await table("npm", [
  ["nothing configured", {}, "unsafe"],
  [
    "a mapped scope with a public default turns the audit off",
    { files: { ".npmrc": scope } },
    "made-safe",
    AUDIT_OFF,
  ],
  ["a trusted default", { files: { ".npmrc": trustedDefault } }, "safe"],
  [
    "an unscoped pattern with only a scope route",
    { files: { ".npmrc": scope }, patterns: UNSCOPED },
    "unsafe",
  ],
  [
    "an unscoped pattern with a trusted default",
    { files: { "home/.npmrc": trustedDefault }, patterns: UNSCOPED },
    "safe",
  ],
  [
    "the project .npmrc beats the user's",
    { files: { "home/.npmrc": trustedDefault, ".npmrc": publicDefault } },
    "unsafe",
  ],
  [
    "an environment variable beats the project",
    {
      files: { ".npmrc": trustedDefault },
      env: { NPM_CONFIG_REGISTRY: P },
    },
    "unsafe",
  ],
  [
    "a scope variable beats the project",
    {
      files: { ".npmrc": scope + trustedDefault },
      env: { "npm_config_@cdxcanary:registry": P },
    },
    "unsafe",
  ],
  [
    "a flag beats the environment",
    {
      args: ["install", `--registry=${P}`],
      env: { npm_config_registry: T },
    },
    "unsafe",
  ],
  [
    "a trusted flag",
    { args: ["install", "--registry", T], patterns: UNSCOPED },
    "safe",
  ],
  [
    "a shortened flag",
    { args: ["install", `--reg=${P}`], files: { ".npmrc": trustedDefault } },
    "unsafe",
  ],
  [
    "an audit flag cannot be turned off",
    { args: ["install", "--audit"], files: { ".npmrc": scope } },
    "unsafe",
  ],
  [
    "an audit needs a trusted default",
    { args: ["audit"], files: { ".npmrc": scope } },
    "unsafe",
  ],
  [
    "an audit registry that is public",
    { files: { ".npmrc": `${trustedDefault}audit-registry=${P}\n` } },
    "made-safe",
    AUDIT_OFF,
  ],
  [
    "a variable in the project .npmrc that is not set",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the tool expands it
    { files: { ".npmrc": "registry=${NOPE}\n" } },
    "unsafe",
  ],
  [
    "a project proxy",
    { files: { ".npmrc": `${trustedDefault}https-proxy=${P}\n` } },
    "unsafe",
  ],
  [
    "a lockfile that downloads from a public host",
    {
      files: {
        ".npmrc": trustedDefault,
        "package-lock.json": JSON.stringify({
          packages: {
            "node_modules/@cdxcanary/a": { resolved: `${P}a.tgz` },
          },
        }),
      },
    },
    "unsafe",
  ],
  [
    "npm replaces the public npm registry of a lockfile",
    {
      files: {
        ".npmrc": trustedDefault,
        "package-lock.json": JSON.stringify({
          packages: {
            "node_modules/@cdxcanary/a": {
              resolved: "https://registry.npmjs.org/@cdxcanary/a/-/a.tgz",
            },
          },
        }),
      },
    },
    "safe",
  ],
  [
    "a public lockfile URL of a package that is not internal",
    {
      files: {
        ".npmrc": trustedDefault,
        "package-lock.json": JSON.stringify({
          packages: { "node_modules/left-pad": { resolved: `${P}l.tgz` } },
        }),
      },
    },
    "safe",
  ],
  [
    "an internal dependency from GitHub",
    {
      files: {
        ".npmrc": trustedDefault,
        "package.json": manifest({ "@cdxcanary/a": "github:o/a" }),
      },
    },
    "unsafe",
  ],
  [
    "a GitHub dependency that is not internal",
    {
      files: {
        ".npmrc": trustedDefault,
        "package.json": manifest({ other: "o/other" }),
      },
    },
    "safe",
  ],
  [
    "an internal tarball URL in a workspace member",
    {
      files: {
        ".npmrc": trustedDefault,
        "packages/b/package.json": manifest({ "@cdxcanary/a": `${P}a.tgz` }),
      },
    },
    "unsafe",
  ],
  [
    "a parent .npmrc that no workspace makes npm read",
    {
      files: {
        ".npmrc": trustedDefault,
        "sub/package.json": manifest(),
      },
      cwd: "sub",
    },
    "unsafe",
  ],
  [
    "the workspace root .npmrc",
    {
      files: {
        ".npmrc": trustedDefault,
        "package.json": JSON.stringify({ workspaces: ["pkg/*"] }),
        "pkg/b/package.json": manifest(),
      },
      cwd: "pkg/b",
    },
    "safe",
  ],
  [
    "a lockfile that cannot be parsed",
    { files: { ".npmrc": trustedDefault, "package-lock.json": "{" } },
    "unsafe",
  ],
  [
    "a script of the project",
    { args: ["run", "build"], files: { ".npmrc": trustedDefault } },
    "unsafe",
  ],
]);

await describe("npm through a shell", () => {
  it("is started without an interactive shell", () => {
    const { verdict, outcome } = check({
      command: "bash",
      args: ["-i", "-c", "npm install --ignore-scripts"],
      files: { ".npmrc": trustedDefault },
    });
    assert.strictEqual(verdict, "made-safe");
    assert.deepStrictEqual(outcome.args, [
      "-c",
      "npm install --ignore-scripts",
    ]);
  });

  it("is refused when the line sets configuration", () => {
    const { verdict } = check({
      command: "bash",
      args: ["-c", `npm_config_registry=${P} npm install`],
      files: { ".npmrc": trustedDefault },
    });
    assert.strictEqual(verdict, "unsafe");
  });
});

await table("npx", [
  ["a public default", { args: ["cdxcanary-tool"] }, "unsafe"],
  [
    "a trusted default",
    { args: ["cdxcanary-tool"], files: { ".npmrc": trustedDefault } },
    "safe",
  ],
]);

const pnpmPins = { npm_config_registry: T, pnpm_config_registry: T };

await table("pnpm", [
  ["nothing configured", {}, "unsafe"],
  ["a mapped scope", { files: { ".npmrc": scope } }, "safe"],
  [
    "a trusted .npmrc default",
    { files: { ".npmrc": trustedDefault }, patterns: UNSCOPED },
    "safe",
  ],
  [
    "a default only one release reads is set for both",
    { env: { pnpm_config_registry: T }, patterns: UNSCOPED },
    "made-safe",
    pnpmPins,
  ],
  [
    "npm_config_registry is set for pnpm too",
    { env: { npm_config_registry: T }, patterns: UNSCOPED },
    "made-safe",
    pnpmPins,
  ],
  [
    "a public pnpm variable over a trusted .npmrc",
    { files: { ".npmrc": trustedDefault }, env: { pnpm_config_registry: P } },
    "unsafe",
  ],
  [
    "a public registry of pnpm-workspace.yaml over .npmrc",
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-workspace.yaml": `registries:\n  default: ${P}\n`,
      },
      patterns: UNSCOPED,
    },
    "unsafe",
  ],
  [
    "a public scope of pnpm-workspace.yaml",
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-workspace.yaml": `registries:\n  "@cdxcanary": ${P}\n`,
      },
    },
    "unsafe",
  ],
  [
    "a scope set only by a variable, which pnpm may not read",
    { env: { "npm_config_@cdxcanary:registry": T } },
    "unsafe",
  ],
  [
    "a flag beats everything",
    {
      args: ["install", `--registry=${T}`],
      env: { pnpm_config_registry: P },
      patterns: UNSCOPED,
    },
    "safe",
  ],
  [
    "a pnpmfile",
    { files: { ".npmrc": trustedDefault, ".pnpmfile.cjs": "" } },
    "unsafe",
  ],
  [
    "an ignored pnpmfile",
    {
      args: ["install", "--ignore-pnpmfile"],
      files: { ".npmrc": trustedDefault, ".pnpmfile.cjs": "" },
    },
    "safe",
  ],
  [
    "a lockfile tarball on a public host",
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-lock.yaml": `packages:\n  '@cdxcanary/a@1.0.0':\n    resolution: {tarball: ${P}a.tgz}\n`,
      },
    },
    "unsafe",
  ],
  // The key, the entry and the lockfile version of each case
  ...[
    [
      "a v13 tarball",
      "13.0",
      "@cdxcanary/a@1.0.0",
      `"resolution": {"tarball": "${P}a.tgz"}`,
    ],
    [
      "a git repository",
      "13.0",
      "@cdxcanary/a@git+https://x/y#1",
      `"resolution": {"type": "git", "repo": "${P}a.git", "commit": "1"}`,
    ],
    [
      "a git repository in the short form",
      "9.0",
      "@cdxcanary/a@git@x:y#1",
      '"resolution": {"type": "git", "repo": "git@public.example:a.git", "commit": "1"}',
    ],
    [
      "a prebuilt binary",
      "13.0",
      "@cdxcanary/a@tool:1.0.0",
      `"resolution": {"type": "binary", "url": "${P}a.tgz"}`,
    ],
    [
      "a prebuilt binary for each platform",
      "13.0",
      "@cdxcanary/a@tool:1.0.0",
      `"resolution": {"type": "variations", "variants": [{"resolution": {"type": "binary", "url": "${P}a.tgz"}}]}`,
    ],
    [
      "a URL that only the key holds",
      "13.0",
      `@cdxcanary/a@${P}a.tgz`,
      '"integrity": "sha512-AA=="',
    ],
    [
      "a v5 key",
      "5.4",
      "/@cdxcanary/a/1.0.0",
      `"resolution": {"tarball": "${P}a.tgz"}`,
    ],
    [
      "a URL key and a recorded name",
      "6.0",
      "@public.example/a.tgz",
      `"name": "@cdxcanary/a", "version": "1.0.0", "resolution": {"tarball": "${P}a.tgz"}`,
    ],
    [
      "a scheme in capitals",
      "9.0",
      "@cdxcanary/a@1.0.0",
      `"resolution": {"tarball": "${P.replace("https", "HTTPS")}a.tgz"}`,
    ],
    ["a lockfile format of the future", "14.0", "a@1.0.0", ""],
  ].map(([title, version, key, entry]) => [
    `pnpm-lock.yaml with ${title}`,
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-lock.yaml": `{\n\t"lockfileVersion": "${version}",\n\t"packages": {\n\t\t"${key}": {${entry}},\n\t},\n}\n`,
      },
    },
    "unsafe",
  ]),
  [
    "a public host in the boot document of pnpm-lock.yaml",
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-lock.yaml": `---\nlockfileVersion: '9.0'\npackages:\n  '@cdxcanary/a@1.0.0':\n    resolution: {tarball: ${P}a.tgz}\n\n---\n{\n\t"lockfileVersion": "13.0",\n}\n`,
      },
    },
    "unsafe",
  ],
  [
    "a v13 lockfile that names trusted and public hosts for what each serves",
    {
      files: {
        ".npmrc": trustedDefault,
        "pnpm-lock.yaml": `{\n\t"lockfileVersion": "13.0",\n\t"packages": {\n\t\t"@cdxcanary/a@1.0.0": {"resolution": {"tarball": "${T}a.tgz"}},\n\t\t"b@1.0.0": {"resolution": {"tarball": "${P}b.tgz"}},\n\t},\n}\n`,
      },
    },
    "safe",
  ],
]);

const berry = `npmRegistryServer: "${T}"\n`;

const scopeRc = `"@cdxcanary:registry" "${T}"\n`;
const berryScope = `npmScopes:\n  cdxcanary:\n    npmRegistryServer: "${T}"\n`;
const fromBerry = { npm_config_registry: T };
const fromClassic = { YARN_NPM_REGISTRY_SERVER: T };

await table("yarn", [
  ["nothing configured", {}, "unsafe"],
  [
    "both generations configured",
    { files: { ".yarnrc.yml": berry, ".npmrc": trustedDefault } },
    "safe",
  ],
  [
    "a scope mapped for both generations",
    { files: { ".yarnrc.yml": berryScope, ".yarnrc": scopeRc } },
    "made-safe",
    fromClassic,
  ],
  [
    "a berry default given to Yarn 1",
    { files: { ".yarnrc.yml": berry } },
    "made-safe",
    fromBerry,
  ],
  [
    "a berry scope given to Yarn 1",
    { files: { ".yarnrc.yml": berryScope } },
    "made-safe",
    { "npm_config_@cdxcanary:registry": T },
  ],
  [
    "a berry scope that Yarn 1 cannot be given",
    {
      files: {
        ".yarnrc.yml": `npmScopes:\n  cdx_canary:\n    npmRegistryServer: "${T}"\n`,
      },
      patterns: ["@cdx_canary/"],
    },
    "unsafe",
  ],
  [
    "a classic default given to Yarn 2 and later",
    { files: { ".npmrc": trustedDefault } },
    "made-safe",
    fromClassic,
  ],
  [
    "a classic scope whose registry becomes the default of Yarn 2 and later",
    { files: { ".yarnrc": scopeRc } },
    "made-safe",
    fromClassic,
  ],
  [
    "a classic scope beside an unscoped internal name",
    { files: { ".yarnrc": scopeRc }, patterns: UNSCOPED },
    "unsafe",
  ],
  [
    "a public classic registry is not overridden",
    { files: { ".yarnrc.yml": berry, ".yarnrc": `registry "${P}"\n` } },
    "unsafe",
  ],
  [
    "a public berry registry is not overridden",
    {
      files: {
        ".yarnrc.yml": `npmRegistryServer: "${P}"\n`,
        ".npmrc": trustedDefault,
      },
    },
    "unsafe",
  ],
  [
    "classic with one public registry among its files",
    {
      files: {
        ".yarnrc": `registry "${P}"\n`,
        "home/.npmrc": trustedDefault,
      },
    },
    "unsafe",
  ],
  [
    "a berry variable beats the file",
    {
      files: { ".yarnrc.yml": berry, ".npmrc": trustedDefault },
      env: { YARN_NPM_REGISTRY_SERVER: P },
    },
    "unsafe",
  ],
  [
    "berry plugins of the project",
    { files: { ".yarnrc.yml": `${berry}plugins:\n  - path: x.cjs\n` } },
    "unsafe",
  ],
  [
    "a yarn of the project is not started",
    {
      files: {
        ".yarnrc.yml": `${berry}yarnPath: .yarn/releases/yarn.cjs\n`,
        ".npmrc": trustedDefault,
      },
    },
    "made-safe",
    { YARN_IGNORE_PATH: "1" },
  ],
  [
    "a classic lockfile on a public host",
    {
      files: {
        ".npmrc": trustedDefault,
        "yarn.lock": `"@cdxcanary/a@^1":\n  version "1.0.0"\n  resolved "${P}a.tgz#abc"\n`,
      },
    },
    "unsafe",
  ],
]);

await table("bun", [
  ["nothing configured", {}, "unsafe"],
  [
    "scopes of bunfig.toml",
    { files: { "bunfig.toml": `[install.scopes]\ncdxcanary = "${T}"\n` } },
    "safe",
  ],
  [
    "bunfig.toml beats .npmrc",
    {
      files: {
        "bunfig.toml": `[install]\nregistry = "${P}"\n`,
        ".npmrc": trustedDefault,
      },
    },
    "unsafe",
  ],
  [
    "a variable beats bunfig.toml",
    {
      files: { "bunfig.toml": `[install]\nregistry = "${T}"\n` },
      env: { npm_config_registry: P },
    },
    "unsafe",
  ],
  [
    "a flag beats a variable",
    {
      args: ["install", `--registry=${P}`],
      env: { BUN_CONFIG_REGISTRY: T },
    },
    "unsafe",
  ],
  [
    "an .env file of the project is overridden",
    {
      files: {
        ".npmrc": trustedDefault,
        ".env": `BUN_CONFIG_REGISTRY=${P}\n`,
      },
    },
    "made-safe",
    { BUN_CONFIG_REGISTRY: T },
  ],
  [
    "an .env file that is the only configuration and is public",
    { files: { ".env": `BUN_CONFIG_REGISTRY=${P}\n` } },
    "unsafe",
  ],
  [
    "a proxy in an .env file",
    {
      files: { ".npmrc": trustedDefault, ".env": `HTTPS_PROXY=${P}\n` },
    },
    "unsafe",
  ],
  [
    "a security scanner",
    {
      files: {
        "bunfig.toml": `[install]\nregistry = "${T}"\n[install.security]\nscanner = "x"\n`,
      },
    },
    "unsafe",
  ],
  [
    "a binary lockfile",
    { files: { ".npmrc": trustedDefault, "bun.lockb": "x" } },
    "unsafe",
  ],
  [
    "a lockfile URL on a public host",
    {
      files: {
        ".npmrc": trustedDefault,
        "bun.lock": `{ "packages": { "@cdxcanary/a": ["@cdxcanary/a@1.0.0", "${P}a.tgz", {}, ""], } }`,
      },
    },
    "unsafe",
  ],
]);

await table("bunx", [
  ["a public default", { args: ["cdxcanary-tool"] }, "unsafe"],
  [
    "a trusted default",
    { args: ["cdxcanary-tool"], files: { ".npmrc": trustedDefault } },
    "safe",
  ],
]);

const JSR_NOWHERE = { JSR_URL: "http://127.0.0.1:9/" };

await table("deno", [
  ["nothing configured", {}, "unsafe"],
  [
    "a mapped scope, with JSR kept on this machine",
    { files: { ".npmrc": scope } },
    "made-safe",
    JSR_NOWHERE,
  ],
  [
    "a trusted default and JSR",
    {
      files: { ".npmrc": trustedDefault },
      env: { JSR_URL: "https://trusted.corp.invalid/jsr/" },
    },
    "safe",
  ],
  [
    "NPM_CONFIG_REGISTRY beats .npmrc",
    { files: { ".npmrc": trustedDefault }, env: { NPM_CONFIG_REGISTRY: P } },
    "unsafe",
  ],
  [
    "Deno reads npm_config_registry only where the case of names is ignored",
    { env: { npm_config_registry: T } },
    process.platform === "win32" ? "made-safe" : "unsafe",
  ],
  [
    "an internal remote import",
    {
      files: {
        ".npmrc": trustedDefault,
        "deno.json": `{ // comment\n "imports": { "m": "https://public.example.invalid/@cdxcanary/m.ts", }, }`,
      },
    },
    "unsafe",
  ],
  [
    "an environment file flag",
    {
      args: ["install", "--env-file=.env"],
      files: { ".npmrc": trustedDefault },
    },
    "unsafe",
  ],
]);

const rush = {
  "rush.json": '{ "pnpmVersion": "9.0.0" }',
  "package.json": "{}",
};

await table("rush", [
  ["nothing configured", { files: rush }, "unsafe"],
  [
    "the registry of the rush configuration",
    {
      files: { ...rush, "common/config/rush/.npmrc": trustedDefault },
      patterns: UNSCOPED,
    },
    "made-safe",
    { ...pnpmPins, npm_config_audit: "false" },
  ],
  [
    "a .npmrc at the root, which rush does not use",
    { files: { ...rush, ".npmrc": trustedDefault } },
    "unsafe",
  ],
  [
    "a pnpmfile",
    {
      files: {
        ...rush,
        "common/config/rush/.npmrc": trustedDefault,
        "common/config/rush/.pnpmfile.cjs": "",
      },
    },
    "unsafe",
  ],
]);

const sectioned = `registry=${P}\n[x]\nregistry=${T}\n`;
const trusted = { ".npmrc": trustedDefault };
const nowhere = "https://public.example.invalid/x.tgz";
const unscoped = (files) => ({ files, patterns: UNSCOPED });
const app = (fields) => JSON.stringify({ name: "app", ...fields });

await table("npm", [
  [
    "a section of an .npmrc, whose keys npm ignores",
    { files: { ".npmrc": sectioned } },
    "unsafe",
  ],
  [
    "a local package outside the project with a direct reference",
    {
      files: {
        ...trusted,
        "package.json": manifest({ lib: "file:../lib" }),
        "../lib/package.json": manifest({ "cdxcanary-x": nowhere }),
      },
      patterns: UNSCOPED,
    },
    "unsafe",
  ],
  [
    "a trusted git location without a protocol",
    unscoped({
      ...trusted,
      "package.json": manifest({
        "cdxcanary-x": "deploy@trusted.corp.invalid:team/x.git",
      }),
    }),
    "safe",
  ],
]);

await table("pnpm", [
  [
    "a catalog that names a location",
    unscoped({
      ...trusted,
      "package.json": manifest({ "cdxcanary-x": "catalog:" }),
      "pnpm-workspace.yaml": `catalog:\n  cdxcanary-x: ${nowhere}\n`,
    }),
    "unsafe",
  ],
  [
    "an override of the workspace that names a location",
    unscoped({
      ...trusted,
      "pnpm-workspace.yaml": `overrides:\n  "a>cdxcanary-x": ${nowhere}\n`,
    }),
    "unsafe",
  ],
  [
    "an override of package.json that names a location",
    unscoped({
      ...trusted,
      "package.json": app({
        pnpm: { overrides: { "cdxcanary-x@1": nowhere } },
      }),
    }),
    "unsafe",
  ],
  [
    "a proxy of the workspace settings",
    {
      files: { ...trusted, "pnpm-workspace.yaml": `httpProxy: ${P}\n` },
    },
    "unsafe",
  ],
  [
    "an http-proxy of the project .npmrc",
    { files: { ".npmrc": `${trustedDefault}http-proxy=${P}\n` } },
    "unsafe",
  ],
  [
    "a default registry declared by its URL",
    unscoped({
      ...trusted,
      "pnpm-workspace.yaml": `registries:\n  ${P}:\n    scopes: ["@"]\n`,
    }),
    "unsafe",
  ],
  [
    "a scope registry declared by its URL",
    {
      files: {
        ...trusted,
        "pnpm-workspace.yaml": `registries:\n  ${P}:\n    scopes: ["@cdxcanary"]\n`,
      },
    },
    "unsafe",
  ],
  [
    "configuration dependencies, which bring their own hooks",
    {
      files: {
        ...trusted,
        "pnpm-workspace.yaml": "configDependencies:\n  plugin: 1.0.0\n",
      },
    },
    "unsafe",
  ],
]);

const classic = { "package.json": app({ packageManager: "yarn@1.22.0" }) };

await table("yarn", [
  [
    "a public .npmrc wins over the .yarnrc for an unmapped scope",
    {
      files: {
        ...classic,
        ".yarnrc": `registry "${T}"\n`,
        ".npmrc": publicDefault,
      },
    },
    "unsafe",
  ],
  [
    "an .npmrc above the project",
    {
      files: {
        ...classic,
        "home/.yarnrc": `registry "${T}"\n`,
        "../.npmrc": publicDefault,
      },
      patterns: UNSCOPED,
    },
    "unsafe",
  ],
  [
    "a registry given as a flag line of a .yarnrc",
    unscoped({
      ...classic,
      "home/.npmrc": trustedDefault,
      "home/.yarnrc": `registry "${T}"\n`,
      ".yarnrc": `--install.registry "${P}"\n`,
    }),
    "unsafe",
  ],
  [
    "another rc file given by a flag",
    {
      args: ["install", "--use-yarnrc", "other"],
      files: { ...classic, ...trusted },
    },
    "unsafe",
  ],
  [
    "a proxy of the project .yarnrc",
    {
      files: { ...classic, ...trusted, ".yarnrc": `https-proxy "${P}"\n` },
    },
    "unsafe",
  ],
  [
    "a registry variable from an .env file of Yarn",
    {
      files: {
        "package.json": app({ packageManager: "yarn@4.0.0" }),
        ".yarnrc.yml": `npmRegistryServer: "\${REG:-${T}}"\n`,
        ".env.yarn": `REG=${P}\n`,
      },
    },
    "unsafe",
  ],
  [
    "a host proxy of .yarnrc.yml",
    {
      files: {
        "package.json": app({ packageManager: "yarn@4.0.0" }),
        ".yarnrc.yml": `npmRegistryServer: "${T}"\nnetworkSettings:\n  "*":\n    httpProxy: "${P}"\n`,
      },
    },
    "unsafe",
  ],
]);

await table("bun", [
  [
    "a registry written with a colon in .env is overridden",
    { files: { ...trusted, ".env": `BUN_CONFIG_REGISTRY: ${P}\n` } },
    "made-safe",
    { BUN_CONFIG_REGISTRY: T },
  ],
  [
    "a proxy written with a colon in .env",
    { files: { ...trusted, ".env": `HTTP_PROXY: ${P}\n` } },
    "unsafe",
  ],
]);

await table("rush", [
  [
    "rush with npm",
    {
      files: {
        "rush.json": '{ "npmVersion": "10.0.0" }',
        "common/config/rush/.npmrc": trustedDefault,
      },
    },
    "unsafe",
  ],
  [
    "a variant",
    {
      args: ["install", "--variant", "old"],
      files: { ...rush, "common/config/rush/.npmrc": trustedDefault },
    },
    "unsafe",
  ],
  [
    "a global override that names a location",
    unscoped({
      ...rush,
      "common/config/rush/.npmrc": trustedDefault,
      "common/config/rush/pnpm-config.json": `{ // c\n"globalOverrides": { "cdxcanary-x": "${nowhere}" } }`,
    }),
    "unsafe",
  ],
]);

// What a project declares does not say which release runs: Corepack may be
// told to ignore it, may be absent, or the tool may be installed directly.
const declared = (name) => [
  {},
  { packageManager: `${name}@1.22.0` },
  { packageManager: `${name}@4.19.0` },
  { packageManager: `${name}@12.0.0` },
  { devEngines: { packageManager: { name, version: "4.19.0" } } },
];
const childSettings = [
  {},
  { COREPACK_ENABLE_PROJECT_SPEC: "0" },
  { COREPACK_ENABLE_PROJECT_SPEC: "1" },
  { pnpm_config_manage_package_manager_versions: "true" },
];

describe("a declared package manager version", () => {
  for (const [tool, files] of [
    ["yarn", {}],
    ["yarn", { ".yarnrc.yml": berry }],
    ["yarn", { ".yarnrc": scopeRc }],
    ["yarn", { ".npmrc": trustedDefault }],
    ["npm", { ".npmrc": scope }],
    ["pnpm", { ".npmrc": scope }],
    ["bun", { ".npmrc": trustedDefault }],
  ]) {
    it(`does not change the ${tool} check of ${Object.keys(files)}`, () => {
      const results = declared(tool).flatMap((fields) =>
        childSettings.map((env) => {
          const { verdict, outcome } = check({
            command: tool,
            files: {
              ...files,
              "package.json": app({
                dependencies: { "@cdxcanary/a": "1.0.0" },
                ...fields,
              }),
            },
            env,
          });
          const registries = Object.entries(outcome.env ?? {}).filter(
            ([name]) => /registry/i.test(name) && !/manage_package/i.test(name),
          );
          return JSON.stringify([verdict, registries.sort()]);
        }),
      );
      assert.strictEqual(new Set(results).size, 1, results.join("\n"));
    });
  }
});
