import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { strict as assert, describe, test } from "poku";
import sinon from "sinon";

import {
  auditInstallTargetLinks,
  auditJavaScriptInstallConfig,
  auditNpmrcFile,
  auditPackageJsonWorkspaces,
  auditPnpmProjectConfig,
  auditWorkspaceMemberLinks,
  auditYarnProjectConfig,
  expandBracePattern,
  findPnpmWorkspaceFile,
  hardenedInstallArgString,
  hardenedInstallArgs,
  hardenedInstallEnv,
  insecureRegistryReason,
  locationEscapeReason,
  noteIgnoredPackageManagerPin,
  npmInstallEnvironment,
  PNPM_HARDENING_ENV,
  parseYarnrc,
  refuseDangerousConfiguration,
  resetPackageManagerPinNotice,
  workspacePatternEscapeReason,
  yarnInstallEnvironment,
} from "./installHardening.js";
import { parseNpmrc } from "./npmrc.js";

/**
 * Run a function with a fresh project directory inside a fresh parent, so
 * that "outside the project" is a directory the test owns.
 */
function withProject(fn) {
  const parent = mkdtempSync(join(tmpdir(), "cdxgen-install-hardening-"));
  const project = join(parent, "project");
  mkdirSync(project);
  try {
    return fn(project, parent);
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
}

function write(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
}

// biome-ignore-start lint/suspicious/noTemplateCurlyInString: Test data
describe("hardenedInstallArgs()", () => {
  test("adds --install-strategy=hoisted last for npm", () => {
    const args = hardenedInstallArgs("npm", ["install", "--ignore-scripts"]);
    assert.deepStrictEqual(args, [
      "install",
      "--ignore-scripts",
      "--install-strategy=hoisted",
    ]);
  });

  test("drops an install strategy that the operator or the project asked for", () => {
    for (const given of [
      ["--install-strategy=linked"],
      ["--install-strategy", "linked"],
      ["--install-strategy=nested", "--legacy-peer-deps"],
    ]) {
      const args = hardenedInstallArgs("npm", ["install", ...given]);
      assert.strictEqual(
        args.filter((a) => a.startsWith("--install-strategy")).length,
        1,
        given.join(" "),
      );
      assert.strictEqual(args.at(-1), "--install-strategy=hoisted");
      assert.ok(!args.includes("linked"));
      assert.ok(!args.includes("nested"));
    }
    assert.ok(
      hardenedInstallArgs("npm", [
        "install",
        "--install-strategy=linked",
        "--legacy-peer-deps",
      ]).includes("--legacy-peer-deps"),
    );
  });

  test("adds --config.enable-global-virtual-store=false last for pnpm", () => {
    const args = hardenedInstallArgs("pnpm", [
      "install",
      "--ignore-scripts",
      "--ignore-pnpmfile",
    ]);
    assert.strictEqual(args[0], "install");
    assert.strictEqual(
      args.at(-1),
      "--config.enable-global-virtual-store=false",
    );
  });

  test("drops every spelling that turns the global virtual store on", () => {
    for (const given of [
      ["--config.enable-global-virtual-store=true"],
      ["--enable-global-virtual-store"],
      ["--enable-global-virtual-store=true"],
      ["--virtual-store-type=global"],
      ["--virtual-store-type", "global"],
      ["--config.virtual-store-type", "global"],
    ]) {
      const args = hardenedInstallArgs("pnpm", ["install", ...given]);
      assert.deepStrictEqual(
        args,
        ["install", "--config.enable-global-virtual-store=false"],
        given.join(" "),
      );
    }
  });

  test("leaves the arguments of yarn alone", () => {
    assert.deepStrictEqual(hardenedInstallArgs("yarn", ["install", "--x"]), [
      "install",
      "--x",
    ]);
  });

  test("does not change the list it is given", () => {
    const given = ["install", "--install-strategy=linked"];
    hardenedInstallArgs("npm", given);
    assert.deepStrictEqual(given, ["install", "--install-strategy=linked"]);
  });

  test("hardenedInstallArgString() applies the same rules to a command line", () => {
    assert.strictEqual(
      hardenedInstallArgString(
        "npm",
        "--package-lock-only --install-strategy=linked",
      ),
      "--package-lock-only --install-strategy=hoisted",
    );
  });
});

describe("hardenedInstallEnv()", () => {
  test("pins the pnpm settings under both prefixes and keeps the rest", () => {
    const env = hardenedInstallEnv("pnpm", {
      env: {
        PATH: "/bin",
        pnpm_config_enable_global_virtual_store: "true",
        pnpm_config_manage_package_manager_versions: "true",
      },
    });
    assert.strictEqual(env.PATH, "/bin");
    for (const [name, value] of Object.entries(PNPM_HARDENING_ENV)) {
      assert.strictEqual(env[name], value, name);
    }
    assert.strictEqual(env.pnpm_config_enable_global_virtual_store, "false");
    assert.strictEqual(env.npm_config_enable_global_virtual_store, "false");
    assert.strictEqual(
      env.pnpm_config_manage_package_manager_versions,
      "false",
    );
    assert.strictEqual(env.npm_config_manage_package_manager_versions, "false");
    assert.strictEqual(env.npm_config_install_strategy, undefined);
  });

  test("pins npm's install strategy, git program and node options", () => {
    const env = hardenedInstallEnv("npm", {
      env: { PATH: "/bin", npm_config_install_strategy: "linked" },
      extraEnv: { npm_config_proxy: "null", npm_config_git: "./evil.sh" },
      gitCommand: "git",
    });
    assert.strictEqual(env.npm_config_install_strategy, "hoisted");
    assert.strictEqual(env.npm_config_git, "git");
    assert.strictEqual(env.npm_config_node_options, " ");
    assert.strictEqual(env.npm_config_proxy, "null");
    assert.strictEqual(env.pnpm_config_enable_global_virtual_store, undefined);
  });

  test("ends only the npm that prepares a git dependency", () => {
    const { env, cleanup } = npmInstallEnvironment([], {
      env: { PATH: process.env.PATH },
      ignoreScripts: true,
    });
    const run = (extra) =>
      // npm is a Node.js program, also when bun runs this test.
      spawnSync("node", ["-e", "console.log('ran')"], {
        encoding: "utf-8",
        env: {
          ...process.env,
          NODE_OPTIONS: env.npm_config_node_options,
          ...extra,
        },
      });
    try {
      const nested = run({ _PACOTE_NO_PREPARE_: "git+ssh://host/a.git#1" });
      assert.strictEqual(nested.status, 0, nested.stderr);
      assert.strictEqual(nested.stdout, "");
      assert.strictEqual(run({}).stdout.trim(), "ran");
    } finally {
      cleanup();
    }
    // An install that runs scripts needs the dependencies in the clone.
    const withScripts = npmInstallEnvironment([], { env: {} });
    assert.strictEqual(withScripts.env.npm_config_node_options, " ");
  });

  test("keeps Yarn 1 away from the scripts and settings of a git dependency", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-guard-"));
    const clone = join(dir, "abc.prepare");
    mkdirSync(clone);
    for (const file of [
      join(clone, ".npmrc"),
      join(clone, ".yarnrc"),
      join(clone, "package.json"),
      join(dir, ".npmrc"),
    ]) {
      writeFileSync(file, "text");
    }
    const { env, cleanup } = yarnInstallEnvironment({
      env: { ...process.env, yarn_ignore_scripts: "false" },
    });
    try {
      assert.strictEqual(env.YARN_IGNORE_SCRIPTS, "true");
      assert.strictEqual(env.yarn_ignore_scripts, undefined);
      const read = (file) => {
        const script =
          "require('fs').readFile(process.argv[1], 'utf8', (err, text) => console.log(JSON.stringify([err, text])))";
        const { stdout } = spawnSync("node", ["-e", script, file], {
          encoding: "utf-8",
          env,
        });
        return JSON.parse(stdout)[1];
      };
      assert.strictEqual(read(join(clone, ".npmrc")), "");
      assert.strictEqual(read(join(clone, ".yarnrc")), "");
      assert.strictEqual(read(join(clone, "package.json")), "text");
      assert.strictEqual(read(join(dir, ".npmrc")), "text");
    } finally {
      cleanup();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("hides credentials that name no registry from Yarn 1", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-yarn-guard-"));
    const scoped = "//npm.invalid/:_authToken=a\nalways-auth=true";
    const text = `_authToken=b\n"_auth" = c\n_password=d\n${scoped}`;
    const files = [join(dir, ".npmrc"), join(dir, "own-config")];
    for (const file of files) {
      writeFileSync(file, text);
    }
    const script =
      "require('fs').readFile(process.argv[1], (err, data) => console.log(JSON.stringify(String(data))))";
    try {
      for (const withholdCredentials of [true, false]) {
        const { env, cleanup } = yarnInstallEnvironment({
          env: { ...process.env, npm_config_userconfig: files[1] },
          withholdCredentials,
        });
        for (const file of files) {
          const { stdout } = spawnSync("node", ["-e", script, file], {
            encoding: "utf-8",
            env,
          });
          assert.strictEqual(
            JSON.parse(stdout),
            withholdCredentials ? scoped : text,
          );
        }
        cleanup();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("keeps Corepack and Yarn from running a version or script of the project", () => {
    for (const pkgMgr of ["npm", "pnpm", "yarn", "rush"]) {
      const env = hardenedInstallEnv(pkgMgr, { env: {} });
      assert.strictEqual(env.YARN_IGNORE_PATH, "1", pkgMgr);
      assert.strictEqual(env.COREPACK_ENABLE_AUTO_PIN, "0", pkgMgr);
      assert.strictEqual(env.COREPACK_ENABLE_PROJECT_SPEC, "0", pkgMgr);
    }
  });

  test("rush, which starts pnpm, gets the pnpm settings", () => {
    const env = hardenedInstallEnv("rush", { env: {} });
    assert.strictEqual(env.pnpm_config_enable_global_virtual_store, "false");
    assert.strictEqual(
      env.pnpm_config_manage_package_manager_versions,
      "false",
    );
  });

  test("does not change the environment it starts from", () => {
    const base = { PATH: "/bin" };
    hardenedInstallEnv("pnpm", { env: base });
    assert.deepStrictEqual(base, { PATH: "/bin" });
  });
});

describe("npmInstallEnvironment()", () => {
  test("replaces project proxy settings and removes its temporary files", () => {
    const { env, cleanup } = npmInstallEnvironment(["ca"], {
      env: { PATH: "/bin" },
      gitCommand: "git",
    });
    try {
      assert.strictEqual(env.npm_config_install_strategy, "hoisted");
      assert.ok(env.npm_config_cafile, "cafile should point at a file");
      assert.ok(
        existsSync(env.npm_config_cafile) || process.platform === "win32",
      );
    } finally {
      cleanup();
    }
    assert.ok(!existsSync(env.npm_config_cafile));
    cleanup();
  });

  test("makes no temporary files without proxy or TLS keys", () => {
    const { env, cleanup } = npmInstallEnvironment([], { env: {} });
    assert.strictEqual(env.npm_config_cafile, undefined);
    cleanup();
  });
});

describe("locationEscapeReason()", () => {
  test("accepts values that stay in the project", () => {
    withProject((project) => {
      for (const value of [
        "node_modules",
        "./node_modules",
        ".pnpm-store",
        "a/b/../c",
        join(project, "inside"),
        "",
        undefined,
        null,
      ]) {
        assert.strictEqual(
          locationEscapeReason(value, project, project),
          undefined,
          String(value),
        );
      }
    });
  });

  test("refuses values that leave it", () => {
    withProject((project, parent) => {
      for (const value of [
        "../OUT",
        "a/../../OUT",
        parent,
        join(parent, "OUT"),
        "~/store",
        "~",
        "${HOME}/store",
        "${CDXGEN_UNSET_TEST_VARIABLE?}/x",
        "/",
        ["a"],
        { a: 1 },
        true,
        "x\0y",
      ]) {
        assert.ok(
          locationEscapeReason(value, project, project),
          JSON.stringify(value),
        );
      }
    });
  });

  test("takes a relative value from the directory that holds it", () => {
    withProject((project) => {
      const sub = join(project, "sub");
      mkdirSync(sub);
      assert.strictEqual(locationEscapeReason("../x", sub, project), undefined);
      assert.ok(locationEscapeReason("../../x", sub, project));
    });
  });

  test("follows a symbolic link in the project out of it", () => {
    withProject((project, parent) => {
      mkdirSync(join(parent, "elsewhere"));
      symlinkSync(join(parent, "elsewhere"), join(project, "link"), "dir");
      assert.ok(locationEscapeReason("link/store", project, project));
      assert.ok(locationEscapeReason("link", project, project));
    });
  });

  test("refuses a symbolic link that does not resolve", () => {
    withProject((project, parent) => {
      symlinkSync(join(parent, "missing"), join(project, "dangling"));
      assert.ok(locationEscapeReason("dangling/x", project, project));
    });
  });
});

describe("workspacePatternEscapeReason()", () => {
  test("accepts patterns inside the workspace", () => {
    for (const pattern of [
      "packages/*",
      "./packages/*",
      "packages//*",
      "components/**",
      "!../outside",
      "a/../b",
      "a/b/../../c",
      "apps/web",
      42,
    ]) {
      assert.strictEqual(
        workspacePatternEscapeReason(pattern),
        undefined,
        String(pattern),
      );
    }
  });

  test("refuses patterns that select directories outside", () => {
    for (const pattern of [
      "../sibling",
      "../*",
      "./../sibling",
      "a/../../b",
      "packages/*/../../..",
      "/etc",
      "C:\\projects",
      "\\\\host\\share",
      "~/work",
      "${HOME}/work",
      "..",
      "{..,x}/sibling",
      "@(..)/sibling",
      "packages/{a,..}",
    ]) {
      assert.ok(workspacePatternEscapeReason(pattern), pattern);
    }
  });
});

describe("auditPnpmProjectConfig()", () => {
  const audit = (files, packageJson) =>
    withProject((project, parent) => {
      for (const [name, content] of Object.entries(files)) {
        write(join(project, name), content);
      }
      return {
        findings: auditPnpmProjectConfig(project, packageJson),
        project,
        parent,
      };
    });

  test("finds nothing in an ordinary workspace file", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": [
        "packages:",
        "  - 'packages/*'",
        "  - '!**/test/**'",
        "storeDir: .pnpm-store",
        "modulesDir: node_modules",
        "virtualStoreDir: node_modules/.pnpm",
        "catalog:",
        "  chalk: ^4.1.2",
        "configDependencies:",
        "  pnpm-plugin-x: 1.0.0",
        "",
      ].join("\n"),
    });
    assert.deepStrictEqual(findings, []);
  });

  test("finds nothing when there is no workspace file or package.json field", () => {
    assert.deepStrictEqual(audit({}).findings, []);
  });

  test("finds each location key in the spellings pnpm and older pnpm accept", () => {
    for (const key of [
      "modulesDir",
      "virtualStoreDir",
      "storeDir",
      "globalVirtualStoreDir",
      "lockfileDir",
      "cacheDir",
      "stateDir",
      "globalDir",
      "globalBinDir",
      "pnpmHomeDir",
      "modules-dir",
      "virtual-store-dir",
      "store-dir",
      "global-virtual-store-dir",
      "lockfile-dir",
      "cache-dir",
      "state-dir",
      "MODULES_DIR",
      '"modulesDir"',
      "'storeDir'",
    ]) {
      const { findings } = audit({
        "pnpm-workspace.yaml": `${key}: ../OUT\n`,
      });
      assert.strictEqual(findings.length, 1, key);
      assert.strictEqual(findings[0].value, "../OUT", key);
      assert.match(findings[0].file, /pnpm-workspace\.yaml$/);
    }
  });

  test("finds a value written as an absolute path or an environment reference", () => {
    for (const value of ["/var/tmp/store", "'${HOME}/store'", "~/store"]) {
      const { findings } = audit({
        "pnpm-workspace.yaml": `storeDir: ${value}\n`,
      });
      assert.strictEqual(findings.length, 1, value);
    }
  });

  test("resolves anchors, aliases and merge keys as pnpm does", () => {
    const cases = {
      alias: "base: &b ../OUT\nmodulesDir: *b\n",
      merge: "defaults: &d\n  modulesDir: ../OUT\n<<: *d\n",
      "merge of a flow mapping": "d: &d {storeDir: ../OUT}\n<<: *d\n",
      "alias in a list merge":
        "a: &a {cacheDir: ../OUT}\nb: &b {x: 1}\n<<: [*b, *a]\n",
      "flow style": "{modulesDir: ../OUT, packages: [a]}\n",
      "key through an alias": "k: &k modulesDir\n? *k\n: ../OUT\n",
    };
    for (const [name, yaml] of Object.entries(cases)) {
      const { findings } = audit({ "pnpm-workspace.yaml": yaml });
      assert.ok(findings.length >= 1, name);
    }
  });

  test("checks the per-project settings in packageConfigs", () => {
    const map = audit({
      "pnpm-workspace.yaml":
        "packageConfigs:\n  project-1:\n    modulesDir: ../OUT\n    saveExact: true\n",
    });
    assert.strictEqual(map.findings.length, 1);
    const list = audit({
      "pnpm-workspace.yaml": [
        "packageConfigs:",
        "  - match: [project-1]",
        "    storeDir: ../OUT",
        "",
      ].join("\n"),
    });
    assert.strictEqual(list.findings.length, 1);
  });

  test("finds workspace package patterns that select outside directories", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n  - '../sibling'\n",
    });
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].key, "packages");
    assert.strictEqual(findings[0].value, "../sibling");
  });

  test("audits the files that include names, which may hold any setting", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": "include:\n  ./config/s.yaml: '*'\n",
      "config/s.yaml": "modulesDir: ../../OUT\n",
    });
    assert.strictEqual(findings.length, 1);
    assert.match(findings[0].file, /config[\\/]s\.yaml$/);
  });

  test("takes a value in an included file from that file", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": "include:\n  ./config/s.yaml: [storeDir]\n",
      // Relative to config/, so this stays in the project.
      "config/s.yaml": "storeDir: ../.store\n",
    });
    assert.deepStrictEqual(findings, []);
  });

  test("treats an include source with Windows separators as a path", () => {
    for (const source of ["..\\\\outside.yaml", ".\\\\inside.yaml"]) {
      const { findings } = audit({
        "pnpm-workspace.yaml": `include:\n  '${source}': '*'\n`,
        "inside.yaml": "modulesDir: ../../OUT\n",
      });
      assert.strictEqual(findings.length, 1, source);
    }
    const { findings } = audit({
      "pnpm-workspace.yaml": "include:\n  'C:\\\\x\\\\y.yaml': '*'\n",
    });
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].key, "include");
  });

  test("refuses an included file outside the project", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": "include:\n  ../outside.yaml: '*'\n",
    });
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].key, "include");
  });

  test("ignores an include source that names a config dependency", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml":
        "configDependencies:\n  '@acme/policy': 1.0.0\ninclude:\n  '@acme/policy': [minimumReleaseAge]\n",
    });
    assert.deepStrictEqual(findings, []);
  });

  test("a missing included file is left to pnpm", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": "include:\n  ./config/missing.yaml: '*'\n",
    });
    assert.deepStrictEqual(findings, []);
  });

  test("reports a file it cannot read as a finding", () => {
    for (const yaml of [
      "modulesDir: a\nmodulesDir: ../OUT\n",
      "a: [unclosed\n",
      "? [a]\n: b\n",
    ]) {
      const { findings } = audit({ "pnpm-workspace.yaml": yaml });
      assert.strictEqual(findings.length, 1, yaml);
      assert.strictEqual(findings[0].key, "(file)");
    }
  });

  test("reports a file that is too large to check", () => {
    const { findings } = audit({
      "pnpm-workspace.yaml": `packages:\n${"  - a\n".repeat(400000)}`,
    });
    assert.strictEqual(findings[0]?.key, "(file)");
  });

  test("checks the pnpm field of package.json, which older pnpm reads", () => {
    const { findings } = audit(
      {},
      { name: "x", pnpm: { storeDir: "../OUT", overrides: { a: "1" } } },
    );
    assert.strictEqual(findings.length, 1);
    assert.match(findings[0].file, /package\.json$/);
  });

  test("uses the nearest workspace file above the project, as pnpm does", () => {
    withProject((project, parent) => {
      write(join(parent, "pnpm-workspace.yaml"), "modulesDir: ../OUT\n");
      assert.strictEqual(
        findPnpmWorkspaceFile(project),
        join(parent, "pnpm-workspace.yaml"),
      );
      assert.strictEqual(auditPnpmProjectConfig(project).length, 1);
      write(join(project, "pnpm-workspace.yaml"), "packages: [a]\n");
      assert.deepStrictEqual(auditPnpmProjectConfig(project), []);
    });
  });

  test("an ancestor workspace file may keep its own directory", () => {
    withProject((project, parent) => {
      write(join(parent, "pnpm-workspace.yaml"), "storeDir: .store\n");
      assert.deepStrictEqual(auditPnpmProjectConfig(project), []);
    });
  });

  test("a symbolic link that leaves the project counts as leaving it", () => {
    withProject((project, parent) => {
      mkdirSync(join(parent, "elsewhere"));
      symlinkSync(join(parent, "elsewhere"), join(project, "store"), "dir");
      write(join(project, "pnpm-workspace.yaml"), "storeDir: store\n");
      assert.strictEqual(auditPnpmProjectConfig(project).length, 1);
    });
  });
});

describe("auditNpmrcFile()", () => {
  const audit = (npmrc, pkgMgr = "npm") =>
    withProject((project) => {
      const file = join(project, ".npmrc");
      write(file, npmrc);
      return auditNpmrcFile(file, pkgMgr, { parsed: parseNpmrc(npmrc) });
    });

  test("finds npm settings that move the cache or the logs outside the project", () => {
    for (const npmrc of [
      "cache=../OUT\n",
      "logs-dir=../LOGS\n",
      "cache=/var/tmp/cache\n",
      "cache=~/cache\n",
      "cache=${HOME}/cache\n",
      '"cache"=../OUT\n',
      "'logs-dir'=../OUT\n",
      "cache ;x=../OUT\n",
    ]) {
      assert.strictEqual(audit(npmrc).findings.length, 1, npmrc);
    }
  });

  test("keeps a cache or log directory inside the project", () => {
    for (const npmrc of [
      "cache=.npm-cache\n",
      "cache=./cache/npm\n",
      "logs-dir=logs\n",
    ]) {
      assert.deepStrictEqual(audit(npmrc).findings, [], npmrc);
    }
  });

  test("still finds the keys on the blocklist", () => {
    for (const npmrc of [
      "script-shell=./evil.sh\n",
      "prefix=/opt\n",
      "foreground-scripts=true\n",
    ]) {
      assert.strictEqual(audit(npmrc).findings.length, 1, npmrc);
    }
  });

  test("returns the proxy and TLS keys of npm as replaced, not as findings", () => {
    const { findings, operatorKeys } = audit(
      "proxy=http://p.invalid\nfund=false\n",
    );
    assert.deepStrictEqual(findings, []);
    assert.deepStrictEqual(operatorKeys, ["proxy"]);
  });

  test("treats the proxy keys as findings for pnpm and Yarn, which do not replace them", () => {
    for (const pkgMgr of ["pnpm", "yarn"]) {
      for (const npmrc of [
        "proxy=http://p.invalid\n",
        "https-proxy=http://p.invalid\n",
        "strict-ssl=false\n",
        "ca=x\n",
        "cafile=./ca.pem\n",
      ]) {
        const { findings } = audit(npmrc, pkgMgr);
        assert.strictEqual(findings.length, 1, `${pkgMgr} ${npmrc}`);
        assert.match(findings[0].reason, /proxy, the certificates/);
      }
    }
  });

  test("keeps noproxy for pnpm and Yarn, which only lists hosts that skip a proxy", () => {
    for (const pkgMgr of ["pnpm", "yarn"]) {
      assert.deepStrictEqual(
        audit("noproxy=internal.example\n", pkgMgr).findings,
        [],
        pkgMgr,
      );
    }
  });

  test("checks a relative location from the directory npm runs in as well", () => {
    withProject((_project, parent) => {
      const outer = join(parent, "outer");
      const inner = join(outer, "inner");
      mkdirSync(inner, { recursive: true });
      const file = join(outer, ".npmrc");
      write(file, "");
      const check = (value, basePath) =>
        auditNpmrcFile(file, "npm", {
          parsed: parseNpmrc(`cache=${value}\n`),
          basePath,
        }).findings;
      // ../outer/x stays in `outer` when taken from the .npmrc directory and
      // leaves `inner` when taken from the directory npm runs in.
      assert.deepStrictEqual(check("../outer/x", outer), []);
      assert.strictEqual(check("../outer/x", inner).length, 1);
      assert.deepStrictEqual(check(".npm-cache", inner), []);
    });
  });

  test("refuses a registry for pnpm and Yarn unless it is literally https", () => {
    for (const pkgMgr of ["pnpm", "yarn"]) {
      for (const npmrc of [
        "registry=http://evil.example/\n",
        "registry=${CDXGEN_TEST_REG}\n",
        "@s:registry=//evil.example/\n",
      ]) {
        assert.strictEqual(
          audit(npmrc, pkgMgr).findings.length,
          1,
          `${pkgMgr} ${npmrc}`,
        );
      }
      assert.deepStrictEqual(
        audit("registry=https://registry.example/\n", pkgMgr).findings,
        [],
      );
      assert.deepStrictEqual(
        audit("registry=http://localhost:4873/\n", pkgMgr).findings,
        [],
      );
    }
  });

  test("finds pnpm location keys outside the project for pnpm only", () => {
    for (const npmrc of [
      "store-dir=../OUT\n",
      "virtual-store-dir=../OUT\n",
      "modules-dir=../OUT\n",
      "state-dir=/var/tmp/x\n",
      "cache-dir=../OUT\n",
    ]) {
      assert.strictEqual(audit(npmrc, "pnpm").findings.length, 1, npmrc);
      assert.deepStrictEqual(audit(npmrc, "npm").findings, [], npmrc);
    }
    assert.deepStrictEqual(
      audit("store-dir=.pnpm-store\n", "pnpm").findings,
      [],
    );
  });
});

describe("auditYarnProjectConfig()", () => {
  const audit = (files) =>
    withProject((project) => {
      for (const [name, content] of Object.entries(files)) {
        write(join(project, name), content);
      }
      return auditYarnProjectConfig(project);
    });

  test("finds the Yarn 1 folders that leave the project", () => {
    const findings = audit({
      ".yarnrc":
        'cache-folder "../OUT"\nmodules-folder ../MOD\n--install.prefer-offline true\n',
    });
    assert.strictEqual(findings.length, 2);
  });

  test("finds the Yarn 2 and later folders that leave the project", () => {
    const findings = audit({
      ".yarnrc.yml":
        "cacheFolder: ../OUT\nglobalFolder: /var/tmp/yarn\nnodeLinker: node-modules\n",
    });
    assert.strictEqual(findings.length, 2);
  });

  test("keeps folders inside the project", () => {
    assert.deepStrictEqual(
      audit({
        ".yarnrc": 'cache-folder ".yarn/cache"\n',
        ".yarnrc.yml": "cacheFolder: .yarn/cache\n",
      }),
      [],
    );
  });

  test("reports a .yarnrc.yml it cannot read", () => {
    const findings = audit({ ".yarnrc.yml": "a: [unclosed\n" });
    assert.strictEqual(findings[0]?.key, "(file)");
  });
});

describe("auditInstallTargetLinks()", () => {
  test("finds a lockfile that is a link out of the project", () => {
    withProject((project, parent) => {
      symlinkSync(
        join(parent, "LOCK.json"),
        join(project, "package-lock.json"),
      );
      const findings = auditInstallTargetLinks(project);
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].key, "package-lock.json");
    });
  });

  test("finds a node_modules that is a link out of the project", () => {
    withProject((project, parent) => {
      mkdirSync(join(parent, "elsewhere"));
      symlinkSync(
        join(parent, "elsewhere"),
        join(project, "node_modules"),
        "dir",
      );
      assert.strictEqual(auditInstallTargetLinks(project).length, 1);
    });
  });

  test("accepts regular files and links inside the project", () => {
    withProject((project) => {
      write(join(project, "package-lock.json"), "{}");
      mkdirSync(join(project, "store"));
      symlinkSync(join(project, "store"), join(project, "node_modules"), "dir");
      assert.deepStrictEqual(auditInstallTargetLinks(project), []);
    });
  });
});

describe("refuseDangerousConfiguration()", () => {
  test("does nothing without findings", () => {
    refuseDangerousConfiguration([], "pnpm", "install");
  });

  test("warns about each finding and throws naming the first", () => {
    const warn = sinon.stub(console, "warn");
    try {
      assert.throws(
        () =>
          refuseDangerousConfiguration(
            [
              {
                file: "/p/a.yaml",
                key: "storeDir",
                value: "../x",
                reason: "r1",
              },
              {
                file: "/p/b.yaml",
                key: "modulesDir",
                value: "../y",
                reason: "r2",
              },
            ],
            "pnpm",
            "install",
          ),
        /Refusing to run pnpm install with the dangerous configuration storeDir in \/p\/a\.yaml/,
      );
      assert.strictEqual(warn.callCount, 2);
    } finally {
      warn.restore();
    }
  });
});

describe("noteIgnoredPackageManagerPin()", () => {
  test("says once that the pnpm version of the project is not used", () => {
    resetPackageManagerPinNotice();
    const log = sinon.stub(console, "log");
    try {
      assert.strictEqual(
        noteIgnoredPackageManagerPin({ packageManager: "pnpm@12.9.1" }, "pnpm"),
        true,
      );
      assert.strictEqual(
        noteIgnoredPackageManagerPin({ packageManager: "pnpm@12.9.1" }, "pnpm"),
        false,
      );
      assert.strictEqual(log.callCount, 1);
      assert.match(String(log.firstCall.args[0]), /packageManager version/);
    } finally {
      log.restore();
      resetPackageManagerPinNotice();
    }
  });

  test("stays quiet without a pin or for another package manager", () => {
    resetPackageManagerPinNotice();
    const log = sinon.stub(console, "log");
    try {
      assert.strictEqual(noteIgnoredPackageManagerPin({}, "pnpm"), false);
      assert.strictEqual(
        noteIgnoredPackageManagerPin({ packageManager: "npm@11.0.0" }, "npm"),
        false,
      );
      assert.strictEqual(log.callCount, 0);
      assert.strictEqual(
        noteIgnoredPackageManagerPin(
          {
            devEngines: { packageManager: { name: "pnpm", version: "12.9.1" } },
          },
          "pnpm",
        ),
        true,
      );
    } finally {
      log.restore();
      resetPackageManagerPinNotice();
    }
  });
});
describe("auditWorkspaceMemberLinks()", () => {
  const outsideMember = (parent) => {
    write(join(parent, "elsewhere", "package.json"), "{}");
    return join(parent, "elsewhere");
  };

  test("finds a member that is a link to a directory outside", () =>
    withProject((project, parent) => {
      mkdirSync(join(project, "packages"));
      write(join(project, "packages", "ok", "package.json"), "{}");
      symlinkSync(outsideMember(parent), join(project, "packages", "evil"));
      const findings = auditWorkspaceMemberLinks(
        project,
        ["packages/*"],
        "pnpm-workspace.yaml",
      );
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].value, join("packages", "evil"));
    }));

  test("finds a link in the fixed part of a pattern", () =>
    withProject((project, parent) => {
      symlinkSync(outsideMember(parent), join(project, "apps"));
      assert.strictEqual(
        auditWorkspaceMemberLinks(project, ["apps/*"], "f").length,
        1,
      );
      assert.strictEqual(
        auditWorkspaceMemberLinks(project, ["apps"], "f").length,
        1,
      );
    }));

  test("walks as deep as ** reaches, and no deeper than * does", () =>
    withProject((project, parent) => {
      mkdirSync(join(project, "packages", "group", "nested"), {
        recursive: true,
      });
      symlinkSync(
        outsideMember(parent),
        join(project, "packages", "group", "nested", "evil"),
      );
      assert.strictEqual(
        auditWorkspaceMemberLinks(project, ["packages/*"], "f").length,
        0,
      );
      assert.strictEqual(
        auditWorkspaceMemberLinks(project, ["packages/**"], "f").length,
        1,
      );
    }));

  test("accepts links inside the project, dangling links and negations", () =>
    withProject((project, parent) => {
      write(join(project, "shared", "package.json"), "{}");
      mkdirSync(join(project, "packages"));
      symlinkSync(join(project, "shared"), join(project, "packages", "inner"));
      symlinkSync(join(parent, "missing"), join(project, "packages", "gone"));
      symlinkSync(outsideMember(parent), join(project, "ignored"));
      assert.deepStrictEqual(
        auditWorkspaceMemberLinks(project, ["packages/*", "!ignored"], "f"),
        [],
      );
    }));

  test("pnpm-workspace.yaml packages are checked through it", () =>
    withProject((project, parent) => {
      write(
        join(project, "pnpm-workspace.yaml"),
        "packages:\n  - 'packages/*'\n",
      );
      mkdirSync(join(project, "packages"));
      symlinkSync(outsideMember(parent), join(project, "packages", "evil"));
      const findings = auditPnpmProjectConfig(project, {});
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].key, "(workspace member)");
    }));
});

describe("auditPackageJsonWorkspaces()", () => {
  test("checks the patterns and links of the npm and Yarn workspaces field", () =>
    withProject((project, parent) => {
      write(join(parent, "elsewhere", "package.json"), "{}");
      mkdirSync(join(project, "packages"));
      symlinkSync(join(parent, "elsewhere"), join(project, "packages", "evil"));
      assert.strictEqual(
        auditPackageJsonWorkspaces(project, {
          workspaces: ["packages/*", "../sibling"],
        }).length,
        2,
      );
      assert.strictEqual(
        auditPackageJsonWorkspaces(project, {
          workspaces: { packages: ["packages/*"] },
        }).length,
        1,
      );
      assert.deepStrictEqual(auditPackageJsonWorkspaces(project, {}), []);
      assert.deepStrictEqual(
        auditPackageJsonWorkspaces(project, undefined),
        [],
      );
    }));
});

describe("include and Yarn plugins", () => {
  test("an absolute include path outside the project is refused", () =>
    withProject((project, parent) => {
      write(join(parent, "outside.yaml"), "modulesDir: node_modules\n");
      write(
        join(project, "pnpm-workspace.yaml"),
        `include:\n  '${join(parent, "outside.yaml")}': '*'\n`,
      );
      const findings = auditPnpmProjectConfig(project, {});
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].key, "include");
    }));

  test("Yarn plugins in .yarnrc.yml are refused, an empty list is not", () =>
    withProject((project) => {
      write(
        join(project, ".yarnrc.yml"),
        "plugins:\n  - path: .yarn/plugins/evil.cjs\n",
      );
      const findings = auditYarnProjectConfig(project);
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].value, ".yarn/plugins/evil.cjs");
      write(join(project, ".yarnrc.yml"), "plugins: []\n");
      assert.deepStrictEqual(auditYarnProjectConfig(project), []);
    }));
});

describe("hardenedInstallEnv() npm install pins", () => {
  test("pins the settings a project .npmrc must not change", () => {
    const env = hardenedInstallEnv("npm", {
      env: {
        PATH: "/bin",
        NPM_CONFIG_GLOBAL: "true",
        npm_config_location: "global",
        npm_config_userconfig: join(tmpdir(), "operator.npmrc"),
      },
    });
    assert.strictEqual(env.npm_config_global, "false");
    assert.strictEqual(env.NPM_CONFIG_GLOBAL, undefined);
    assert.strictEqual(env.npm_config_location, "project");
    assert.strictEqual(env.npm_config_install_links, "false");
    assert.strictEqual(env.npm_config_foreground_scripts, "false");
    assert.strictEqual(env.npm_config_bin_links, "false");
    assert.strictEqual(
      env.npm_config_userconfig,
      join(tmpdir(), "operator.npmrc"),
    );
  });

  test("pins userconfig to the default file when the operator set none", () => {
    const env = hardenedInstallEnv("npm", { env: {} });
    assert.ok(env.npm_config_userconfig.endsWith(".npmrc"));
  });

  test("exports ignore-scripts for nested installs unless the operator set it", () => {
    assert.strictEqual(
      hardenedInstallEnv("npm", { env: {}, ignoreScripts: true })
        .npm_config_ignore_scripts,
      "true",
    );
    assert.strictEqual(
      hardenedInstallEnv("npm", {
        env: { npm_config_ignore_scripts: "false" },
        ignoreScripts: true,
      }).npm_config_ignore_scripts,
      "false",
    );
    assert.strictEqual(
      hardenedInstallEnv("npm", { env: {} }).npm_config_ignore_scripts,
      undefined,
    );
  });
});

describe("auditNpmrcFile() keys written to look different from npm", () => {
  const audit = (npmrc, pkgMgr = "npm") =>
    withProject((project) => {
      const file = join(project, ".npmrc");
      write(file, npmrc);
      return auditNpmrcFile(file, pkgMgr, { parsed: parseNpmrc(npmrc) });
    });

  test("refuses every spelling that reaches a blocked or operator-owned key", () => {
    for (const npmrc of [
      '"https-proxy[]"=http://p.invalid\n',
      "'ca[]'=x\n",
      '"script-shell[]"=./evil.sh\n',
      '"proxy[]"=http://p.invalid\n',
      "https-proxy[] ;c =http://p.invalid\n",
      "ca[] #c =x\n",
      `'"https-proxy"'=http://p.invalid\n`,
      `'"script-shell"'=./evil.sh\n`,
      `'"userconfig"'=./inner.rc\n`,
      `\${${"A".repeat(300)}?}https-proxy=http://p.invalid\n`,
      "global\n",
      "install-links\n",
      "foreground-scripts\n",
      "bin-links\n",
      "location=global\n",
    ]) {
      const { findings, operatorKeys } = audit(npmrc);
      assert.ok(
        findings.length > 0 || operatorKeys.length > 0,
        JSON.stringify(npmrc),
      );
      if (operatorKeys.length) {
        assert.ok(
          operatorKeys.every((k) =>
            [
              "proxy",
              "https-proxy",
              "ca",
              "cafile",
              "strict-ssl",
              "noproxy",
            ].includes(k),
          ),
        );
      }
    }
  });

  test("an array spelling of an operator key is replaced, not applied", () => {
    for (const [npmrc, key] of [
      ['"https-proxy[]"=http://p.invalid\n', "https-proxy"],
      ["'ca[]'=x\n", "ca"],
      ["https-proxy[] ;c =x\n", "https-proxy"],
      ["noproxy=evil.example\n", "noproxy"],
    ]) {
      assert.deepStrictEqual(audit(npmrc).operatorKeys, [key], npmrc);
    }
  });

  test("a quoted or escaped value cannot hide a location outside the project", () => {
    for (const npmrc of [
      'logs-dir="/var/out"\n',
      `cache='"/var/out"'\n`,
      'cache="${HOME}/x"\n',
      "cache=\\${HOME}/x\n",
    ]) {
      assert.strictEqual(audit(npmrc).findings.length, 1, npmrc);
    }
    assert.deepStrictEqual(audit('cache=".npm-cache"\n').findings, []);
  });

  test("a policy key the project names is returned for the operator's value", () => {
    assert.deepStrictEqual(
      audit("allow-git=all\nignore-scripts=false\n").operatorKeys.sort(),
      ["allow-git", "ignore-scripts"],
    );
    assert.deepStrictEqual(audit("allow-git=all\n", "pnpm").findings, []);
    assert.deepStrictEqual(audit("ignore-scripts=true\n", "yarn").findings, []);
  });

  test("refuses a plain http registry and keeps https", () => {
    for (const npmrc of [
      "registry=http://registry.example/\n",
      "@scope:registry=http://registry.example/\n",
      "registry=HTTP://registry.example/\n",
      '"registry"="http://registry.example/"\n',
    ]) {
      for (const pkgMgr of ["npm", "pnpm", "yarn"]) {
        assert.strictEqual(audit(npmrc, pkgMgr).findings.length, 1, npmrc);
      }
    }
    for (const npmrc of [
      "registry=https://registry.npmjs.org/\n",
      "@scope:registry=https://npm.example/\n",
      "registry=http://localhost:4873/\n",
      "registry=http://127.0.0.1:4873/\n",
      "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
      "save-exact=true\nlegacy-peer-deps=true\nengine-strict=true\n",
    ]) {
      assert.deepStrictEqual(audit(npmrc).findings, [], npmrc);
    }
  });

  test("does not copy credentials of a registry URL into the finding", () => {
    const npmrc =
      "registry=http://user:s3cret@registry.example/path?token=abc\n";
    const { findings } = audit(npmrc);
    assert.strictEqual(findings.length, 1);
    assert.ok(!JSON.stringify(findings).includes("s3cret"));
    assert.ok(!JSON.stringify(findings).includes("token=abc"));
    assert.strictEqual(findings[0].value, "http://registry.example");
  });

  test("expands a variable in a registry before it judges the scheme", () => {
    const name = "CDXGEN_TEST_REGISTRY_URL";
    try {
      process.env[name] = "http://registry.example/";
      assert.ok(insecureRegistryReason("${CDXGEN_TEST_REGISTRY_URL}"));
      process.env[name] = "https://registry.example/";
      assert.strictEqual(
        insecureRegistryReason("${CDXGEN_TEST_REGISTRY_URL}"),
        undefined,
      );
    } finally {
      delete process.env[name];
    }
  });

  test("applies the Yarn location keys to the .npmrc that Yarn 1 reads", () => {
    for (const npmrc of [
      "cache-folder=../OUT\n",
      "yarn-offline-mirror=../MIRROR\n",
      "preferred-cache-folder=../OUT\n",
      '"cache-folder"="../OUT"\n',
    ]) {
      assert.strictEqual(audit(npmrc, "yarn").findings.length, 1, npmrc);
      assert.deepStrictEqual(audit(npmrc, "npm").findings, [], npmrc);
    }
    assert.deepStrictEqual(
      audit("cache-folder=.yarn/cache\n", "yarn").findings,
      [],
    );
  });
});

describe("workspace patterns with brace alternatives", () => {
  test("refuses an alternative that expands to a parent directory", () => {
    for (const pattern of [
      ".{.,x}/outside",
      "{.,x}./outside",
      "{.,.}./outside",
      ".{.,}/outside",
      "{a,.}{a,.}/outside",
      "{packages,..}/x",
      "{/etc,packages}/x",
    ]) {
      assert.ok(workspacePatternEscapeReason(pattern), pattern);
    }
  });

  test("refuses unbalanced, escaped, empty and comma-separated brace patterns", () => {
    for (const pattern of [
      "{x},.}./outside",
      "{a}x,.}./outside",
      "a{b}c,.}./outside",
      "{x},}/tmp/outside",
      "packages/{a}{,b",
      "packages/{a,b",
      "packages/a}",
      "packages/{}",
      "packages/a,b",
      "packages/\\{a,b}",
      "packages/{a\\,b}",
      ".\\.{,}/outside",
      ".{\\.,}/outside",
    ]) {
      assert.ok(workspacePatternEscapeReason(pattern), pattern);
    }
  });

  test("does not overflow the stack on a pattern that opens many groups", () => {
    for (const pattern of [
      "packages/{a}{,b",
      `${"{a,".repeat(50000)}b`,
      `${"{a,b}".repeat(50000)}`,
      "{".repeat(100000),
    ]) {
      assert.ok(workspacePatternEscapeReason(pattern));
    }
    assert.ok(Array.isArray(expandBracePattern("packages/{a}{,b")));
  });

  test("finds the unbalanced patterns in package.json and pnpm-workspace.yaml", () => {
    withProject((project) => {
      for (const pattern of ["{x},.}./outside", "packages/{a}{,b"]) {
        assert.strictEqual(
          auditPackageJsonWorkspaces(project, { workspaces: [pattern] }).length,
          1,
          pattern,
        );
        write(
          join(project, "pnpm-workspace.yaml"),
          `packages:\n  - '${pattern}'\n`,
        );
        assert.ok(
          auditPnpmProjectConfig(project).some((f) => f.key === "packages"),
          pattern,
        );
      }
    });
  });

  test("refuses a pattern with too many alternatives", () => {
    const many = "{a,b}".repeat(9);
    assert.strictEqual(expandBracePattern(many), undefined);
    assert.ok(workspacePatternEscapeReason(many));
  });

  test("keeps ordinary brace patterns", () => {
    for (const pattern of [
      "packages/*",
      "apps/{web,api}",
      "{a,b}/{c,d}/*",
      "{a}/b",
    ]) {
      assert.strictEqual(
        workspacePatternEscapeReason(pattern),
        undefined,
        pattern,
      );
    }
    assert.deepStrictEqual(expandBracePattern("a/{b,{c,d}}"), [
      "a/b",
      "a/c",
      "a/d",
    ]);
    assert.deepStrictEqual(expandBracePattern("{a}"), ["{a}"]);
  });

  test("auditPackageJsonWorkspaces() finds them in package.json", () =>
    withProject((project) => {
      assert.strictEqual(
        auditPackageJsonWorkspaces(project, { workspaces: [".{.,x}/outside"] })
          .length,
        1,
      );
      assert.strictEqual(
        auditPackageJsonWorkspaces(project, {
          workspaces: { packages: ["{.,.}./outside"] },
        }).length,
        1,
      );
      assert.deepStrictEqual(
        auditPackageJsonWorkspaces(project, { workspaces: ["packages/*"] }),
        [],
      );
    }));
});

describe("parseYarnrc() and the Yarn 1 .yarnrc", () => {
  const audit = (content) =>
    withProject((project) => {
      write(join(project, ".yarnrc"), content);
      return auditYarnProjectConfig(project);
    });

  test("reads the spellings Yarn 1 accepts", () => {
    for (const line of [
      '"cache-folder" "../x"',
      'cache-folder: "../x"',
      '"cache-folder": ../x',
      'cache-folder "../x" # c',
      'cache-folder, x "../x"',
      '"--modules-folder" "../../x"',
      '--install.modules-folder "../../x"',
      '--*.modules-folder "../../x"',
      '--cache.cache-folder "../x"',
      "yarn-offline-mirror ../mirror",
      'preferred-cache-folder "../x"',
      'offline-cache-folder "../x"',
    ]) {
      assert.strictEqual(audit(`${line}\n`).length, 1, line);
    }
  });

  test("reduces the option name as Yarn does", () => {
    assert.deepStrictEqual(
      parseYarnrc('--install.modules-folder "a"\n').entries,
      [{ key: "modules-folder", value: "a" }],
    );
    assert.deepStrictEqual(
      parseYarnrc('cache-folder, x "a" # note\n').entries.map((e) => e.key),
      ["cache-folder", "x"],
    );
  });

  test("refuses a line it cannot read", () => {
    for (const line of [
      "cache-folder\t../x",
      "cache-folder 'x'",
      'a "unterminated',
      "a b c",
      "cache-folder",
    ]) {
      const findings = audit(`${line}\n`);
      assert.strictEqual(findings.length, 1, line);
      assert.strictEqual(findings[0].key, "(line)", line);
    }
  });

  test("refuses the proxy, certificate and plain http registry settings", () => {
    for (const line of [
      'https-proxy "http://p.invalid"',
      "--add.proxy http://p.invalid",
      "strict-ssl false",
      'cafile "./ca.pem"',
      'ca "x"',
      'registry "http://evil.example/"',
      "--install.registry http://evil.example/",
    ]) {
      assert.strictEqual(audit(`${line}\n`).length, 1, line);
    }
  });

  test("keeps an ordinary .yarnrc", () => {
    assert.deepStrictEqual(
      audit(
        [
          "# yarn lockfile v1",
          "",
          "--install.frozen-lockfile true",
          'registry "https://registry.example/"',
          'yarn-path ".yarn/releases/yarn-1.22.22.cjs"',
          "network-timeout 600000",
          'cache-folder ".yarn/cache"',
          "--*.no-progress true",
          "",
        ].join("\n"),
      ),
      [],
    );
  });
});

describe("auditYarnProjectConfig() for Yarn 2 and later", () => {
  const audit = (content) =>
    withProject((project) => {
      write(join(project, ".yarnrc.yml"), content);
      return auditYarnProjectConfig(project);
    });

  test("refuses the proxy, certificate and registry settings", () => {
    for (const content of [
      "httpProxy: http://p.invalid\n",
      "httpsProxy: http://p.invalid\n",
      "enableStrictSsl: false\n",
      "caFilePath: ./ca.pem\n",
      "httpsCaFilePath: ./ca.pem\n",
      "httpsCertFilePath: ./c.pem\n",
      "httpsKeyFilePath: ./k.pem\n",
      "unsafeHttpWhitelist: [registry.example]\n",
      "networkSettings:\n  registry.example:\n    httpProxy: http://p.invalid\n",
      "npmRegistryServer: http://evil.example\n",
      "npmScopes:\n  scope:\n    npmRegistryServer: http://evil.example\n",
    ]) {
      assert.strictEqual(audit(content).length, 1, content);
    }
  });

  test("refuses an https npmRegistryServer, which receives the operator's token", () => {
    for (const content of [
      "npmRegistryServer: https://registry.example\n",
      "npmScopes:\n  scope:\n    npmRegistryServer: https://npm.example\n",
    ]) {
      const findings = audit(content);
      assert.strictEqual(findings.length, 1, content);
      assert.ok(findings[0].reason.includes("npmAuthToken"));
      // The install is left out and the scan goes on.
      assert.strictEqual(findings[0].skip, true);
    }
  });

  test("keeps ordinary settings and the project's own credentials", () => {
    assert.deepStrictEqual(
      audit(
        "nodeLinker: node-modules\nnpmScopes:\n  scope:\n    npmAuthToken: ${TOKEN}\nnpmAuthToken: ${TOKEN}\n",
      ),
      [],
    );
  });

  test("reads a legacy-format file as Yarn does", () => {
    const findings = audit(
      '# yarn lockfile v1\n\ncache-folder "../x"\nhttps-proxy "http://p.invalid"\n',
    );
    assert.strictEqual(findings.length, 2);
  });

  test("refuses a file that is not a mapping", () => {
    const findings = audit("- a\n- b\n");
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].key, "(file)");
    assert.deepStrictEqual(audit(""), []);
    assert.deepStrictEqual(audit("# only a comment\n"), []);
  });
});

describe("pnpm settings that change the network", () => {
  const audit = (yaml) =>
    withProject((project) => {
      write(join(project, "pnpm-workspace.yaml"), yaml);
      return auditPnpmProjectConfig(project, {});
    });

  test("refuses the proxy and certificate keys in every spelling", () => {
    for (const key of [
      "httpsProxy",
      "https-proxy",
      "proxy",
      "noproxy",
      "noProxy",
      "strictSsl",
      "strict-ssl",
      "ca",
      "cafile",
      "cert",
      "key",
      "localAddress",
    ]) {
      assert.strictEqual(audit(`${key}: x\n`).length, 1, key);
    }
    assert.strictEqual(
      audit("packageConfigs:\n  - match: a\n    httpsProxy: http://p.invalid\n")
        .length,
      1,
    );
  });

  test("refuses a plain http registry and keeps an https one", () => {
    assert.strictEqual(audit("registry: http://evil.example/\n").length, 1);
    assert.deepStrictEqual(audit("registry: https://registry.example/\n"), []);
    assert.deepStrictEqual(audit("packages:\n  - packages/*\n"), []);
  });
});

describe("auditJavaScriptInstallConfig()", () => {
  test("refuses a .npmrc too large to check", () =>
    withProject((root) => {
      write(
        join(root, ".npmrc"),
        `${"; padding\n".repeat(120000)}script-shell=./x.sh\n`,
      );
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "npm", {
        scanRoot: root,
        packageJson: {},
      });
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].file, join(root, ".npmrc"));
      assert.match(findings[0].reason, /cannot be checked/);
    }));

  test("audits a workspace root whose package.json is too large to check", () =>
    withProject((root, parent) => {
      write(
        join(parent, "package.json"),
        `{"workspaces":["project"],"pad":"${"x".repeat(1100000)}"}`,
      );
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "npm", {
        scanRoot: root,
        packageJson: {},
      });
      assert.ok(
        findings.some(
          (finding) =>
            finding.file === join(parent, "package.json") &&
            /cannot be checked/.test(finding.reason),
        ),
        JSON.stringify(findings),
      );
    }));

  test("npm audits the .npmrc of the workspace root, not of every directory above", () =>
    withProject((root) => {
      write(join(root, ".npmrc"), "foreground-scripts=true\n");
      write(join(root, "apps", ".npmrc"), "foreground-scripts=true\n");
      write(join(root, "apps", "web", "package.json"), "{}");
      const options = { scanRoot: root, packageJson: {} };
      const web = join(root, "apps", "web");
      assert.deepStrictEqual(
        auditJavaScriptInstallConfig(web, "npm", options).findings,
        [],
      );
      write(join(root, "package.json"), '{"workspaces":["apps/*"]}');
      const { findings } = auditJavaScriptInstallConfig(web, "npm", options);
      assert.strictEqual(findings.length, 1);
      assert.strictEqual(findings[0].file, join(root, ".npmrc"));
    }));

  test("pnpm audits the .npmrc of the project, not of every directory above", () =>
    withProject((root) => {
      write(join(root, ".npmrc"), "store-dir=/var/out\n");
      write(join(root, "apps", "web", "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(
        join(root, "apps", "web"),
        "pnpm",
        { scanRoot: root, packageJson: {} },
      );
      assert.deepStrictEqual(findings, []);
    }));

  test("Yarn audits the .npmrc of every directory above the project, past the scan root", () =>
    withProject((root, parent) => {
      write(join(root, ".npmrc"), "cache-folder=/var/out\n");
      write(join(parent, ".npmrc"), "cache-folder=/var/other\n");
      write(join(root, "apps", "web", "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(
        join(root, "apps", "web"),
        "yarn",
        { scanRoot: root, packageJson: {}, homeDir: join(parent, "nohome") },
      );
      assert.deepStrictEqual(findings.map((f) => f.file).sort(), [
        join(parent, ".npmrc"),
        join(root, ".npmrc"),
      ]);
    }));

  test("Yarn does not audit the operator's files in the home directory", () =>
    withProject((_root, parent) => {
      const home = join(parent, "home");
      write(join(home, ".npmrc"), "cache-folder=/var/out\n");
      write(join(home, ".yarnrc"), 'cache-folder "/var/out"\n');
      write(join(home, ".yarnrc.yml"), "httpsProxy: http://p.invalid\n");
      write(join(home, "work", "project", "package.json"), "{}");
      const project = join(home, "work", "project");
      const audit = (homeDir) =>
        auditJavaScriptInstallConfig(project, "yarn", {
          scanRoot: project,
          packageJson: {},
          homeDir,
        }).findings;
      assert.deepStrictEqual(audit(home), []);
      assert.strictEqual(audit(join(parent, "other")).length, 3);
    }));

  test("does not audit a directory above the scan root that is no workspace root", () =>
    withProject((root, parent) => {
      write(join(parent, ".npmrc"), "foreground-scripts=true\n");
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "npm", {
        scanRoot: root,
        packageJson: {},
      });
      assert.deepStrictEqual(findings, []);
    }));

  test("audits the workspace root above the scan root", () =>
    withProject((root, parent) => {
      write(
        join(parent, "package.json"),
        JSON.stringify({ workspaces: ["project"] }),
      );
      write(join(parent, ".npmrc"), "https-proxy[]=http://p.invalid\nglobal\n");
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "npm", {
        scanRoot: root,
        packageJson: {},
      });
      assert.ok(findings.some((f) => f.file === join(parent, ".npmrc")));
    }));

  test("audits the workspaces of a workspace root", () =>
    withProject((root, parent) => {
      write(
        join(parent, "package.json"),
        JSON.stringify({ workspaces: [".{.,x}/outside"] }),
      );
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "yarn", {
        scanRoot: root,
        packageJson: {},
      });
      assert.ok(findings.some((f) => f.key === "workspaces"));
    }));

  test("audits the .npmrc next to the pnpm-workspace.yaml that pnpm uses", () =>
    withProject((root, parent) => {
      write(join(parent, "pnpm-workspace.yaml"), "packages:\n  - project\n");
      write(join(parent, ".npmrc"), "registry=http://evil.example/\n");
      write(join(root, "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(root, "pnpm", {
        scanRoot: root,
        packageJson: {},
      });
      assert.ok(findings.some((f) => f.file === join(parent, ".npmrc")));
    }));

  test("audits the Yarn files of every directory above the project", () =>
    withProject((root) => {
      write(join(root, ".yarnrc"), 'cache-folder "../x"\n');
      write(join(root, ".yarnrc.yml"), "httpsProxy: http://p.invalid\n");
      write(join(root, "a", "b", "package.json"), "{}");
      const { findings } = auditJavaScriptInstallConfig(
        join(root, "a", "b"),
        "yarn",
        {
          scanRoot: root,
          packageJson: {},
          homeDir: join(root, "nohome"),
        },
      );
      assert.strictEqual(findings.length, 2);
    }));

  test("merges the operator keys of every .npmrc and keeps ordinary projects clean", () =>
    withProject((root) => {
      write(join(root, ".npmrc"), "proxy=http://p.invalid\n");
      write(join(root, "package.json"), '{"workspaces":["a"]}');
      write(
        join(root, "a", ".npmrc"),
        "noproxy=x\nfund=false\nsave-exact=true\n",
      );
      write(join(root, "a", "package.json"), "{}");
      const { findings, operatorKeys } = auditJavaScriptInstallConfig(
        join(root, "a"),
        "npm",
        { scanRoot: root, packageJson: {} },
      );
      assert.deepStrictEqual(findings, []);
      assert.deepStrictEqual(operatorKeys.sort(), ["noproxy", "proxy"]);
    }));
});
// biome-ignore-end lint/suspicious/noTemplateCurlyInString: Test data
