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

import { strict as assert, describe, test } from "poku";
import sinon from "sinon";

import {
  auditInstallTargetLinks,
  auditNpmrcFile,
  auditPackageJsonWorkspaces,
  auditPnpmProjectConfig,
  auditWorkspaceMemberLinks,
  auditYarnProjectConfig,
  findPnpmWorkspaceFile,
  hardenedInstallArgString,
  hardenedInstallArgs,
  hardenedInstallEnv,
  locationEscapeReason,
  noteIgnoredPackageManagerPin,
  npmInstallEnvironment,
  PNPM_HARDENING_ENV,
  refuseDangerousConfiguration,
  resetPackageManagerPinNotice,
  workspacePatternEscapeReason,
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

  test("treats the proxy keys as findings for pnpm, which does not replace them", () => {
    assert.strictEqual(
      audit("proxy=http://p.invalid\n", "pnpm").findings.length,
      1,
    );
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
// biome-ignore-end lint/suspicious/noTemplateCurlyInString: Test data
