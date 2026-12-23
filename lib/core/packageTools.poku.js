import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { isDeepStrictEqual } from "node:util";

import { assert, describe, it } from "poku";

import { safeSpawn, safeSpawnSync } from "./fs.js";
import { createPackagePolicy, withPackagePolicy } from "./packagePolicy.js";
import {
  isNetworkCapableInvocation,
  PACKAGE_TOOL_FAMILIES,
  preflightCommand,
  registerPreflight,
  resetPreflights,
  setToolSkipRecorder,
  TOOL_REMEDIATION_IDS,
  TOOL_SKIPPED_ERROR_CODE,
} from "./packageTools.js";
import { isWin } from "./paths.js";

const dir = mkdtempSync(join(tmpdir(), "cdxgen-tools-"));
process.on("exit", () => rmSync(dir, { force: true, recursive: true }));
const marker = join(dir, "marker");

/** A stand-in executable that records its arguments and GOPRIVATE. */
function stub(name) {
  const path = join(dir, isWin ? `${name}.cmd` : name);
  writeFileSync(
    path,
    isWin
      ? `@echo off\r\necho %* GOPRIVATE=%GOPRIVATE% STUB=%CDXGEN_STUB%>>"${marker}"\r\n`
      : `#!/bin/sh\necho "$* GOPRIVATE=$GOPRIVATE STUB=$CDXGEN_STUB" >> "${marker}"\n`,
  );
  chmodSync(path, 0o755);
  return path;
}

const mvn = stub("mvn");
const go = stub("go");
const spawnOptions = () => ({ shell: isWin });

const ran = () => (existsSync(marker) ? readFileSync(marker, "utf-8") : "");
const forget = () => rmSync(marker, { force: true });

const policyAt = (level, patterns = ["cdxcanary"]) =>
  createPackagePolicy({
    options: {
      internalPackagePrefix: patterns,
      internalPackagePolicy: level,
    },
    env: {},
  });

/** Run the stub under a policy, returning the result and what it recorded. */
function run(policy, command = mvn, args = ["dependency:tree"]) {
  forget();
  const result = withPackagePolicy(policy, () =>
    safeSpawnSync(command, args, spawnOptions()),
  );
  return { result, output: ran() };
}

const quietly = (fn) => {
  const original = console.warn;
  console.warn = () => undefined;
  try {
    return fn();
  } finally {
    console.warn = original;
  }
};

const skips = [];
setToolSkipRecorder((remediationId, fields) =>
  skips.push({ remediationId, ...fields }),
);

await describe("isNetworkCapableInvocation()", async () => {
  await it("lets local uses through", () => {
    for (const [command, args] of [
      ["mvn", ["--version"]],
      ["mvn", ["-v"]],
      ["/opt/x/gradlew", ["--version", "--quiet"]],
      ["npm", ["config", "get", "registry"]],
      ["npm", ["ls", "--json"]],
      ["pip", ["list", "--format=json"]],
      ["pip", ["freeze"]],
      ["pip3.11", ["config", "list"]],
      ["go", ["env", "GOWORK"]],
      ["go", ["version"]],
      ["cargo", ["metadata", "--offline"]],
      ["cargo", ["--version"]],
      ["mvn", ["-o", "dependency:tree"]],
      ["gradle", ["--offline", "dependencies"]],
      ["bundle", ["platform"]],
      ["gem", ["env", "gemdir"]],
      ["swift", ["package", "dump-package"]],
      ["dotnet", ["nuget", "list", "source"]],
      ["docker", ["inspect", "img"]],
      ["docker", ["image", "inspect", "img"]],
      ["git", ["fetch"]],
      ["python", ["-c", "import pip"]],
      ["python", ["-m", "venv", "x"]],
    ]) {
      assert.strictEqual(
        isNetworkCapableInvocation(command, args),
        false,
        `${command} ${args.join(" ")}`,
      );
    }
  });

  await it("recognises resolving uses through wrappers", () => {
    for (const [command, args, options] of [
      ["mvn", ["-v", "dependency:tree"]],
      ["./mvnw", ["dependency:tree"]],
      ["C:\\p\\gradlew.bat", ["--info", "dependencies"]],
      ["gradle", ["help"]],
      ["python3", ["-S", "-m", "pip", "install", "x"]],
      ["uv", ["pip", "install", "x"]],
      ["corepack", ["pnpm", "install"]],
      ["yarn", []],
      ["bundle", ["install"]],
      ["composer.cmd", ["install"]],
      ["php", ["/x/composer.phar", "install"]],
      ["sh", ["-c", "cd /x && FOO=1 mvn package"]],
      ["cmd.exe", ["/d", "/c", "npm install"]],
      ["cd /x && ./gradlew dependencies", [], { shell: true }],
      ["/opt/some dir/npm", ["install"], { shell: true }],
      ["go", ["list", "-deps", "./..."]],
      ["gem", ["install", "x", "--version", "7"]],
      ["pip", ["list", "--outdated"]],
      ["docker", ["pull", "img"]],
      ["/plugins/golem-linux-amd64", ["analyze"]],
    ]) {
      assert.strictEqual(
        isNetworkCapableInvocation(command, args, options),
        true,
        `${command} ${args.join(" ")}`,
      );
    }
  });
});

await describe("preflight of spawns", async () => {
  await it("leaves a run without patterns alone", () => {
    const { result, output } = run(createPackagePolicy({ env: {} }));
    assert.strictEqual(result.status, 0);
    assert.match(output, /dependency:tree/);
  });

  await it("treats a tool without a check as unsafe, by level", () => {
    resetPreflights();
    skips.length = 0;
    for (const level of ["safe", "strict"]) {
      const policy = policyAt(level);
      const { result, output } = quietly(() => run(policy));
      assert.strictEqual(result.status, 1);
      assert.strictEqual(result.error.code, TOOL_SKIPPED_ERROR_CODE);
      assert.strictEqual(output, "");
      assert.strictEqual(policy.summary().tools[0].verdict, "unsafe");
    }
    assert.strictEqual(skips[0].remediationId, TOOL_REMEDIATION_IDS.maven);
    const loose = quietly(() => run(policyAt("metadata-only")));
    assert.strictEqual(loose.result.status, 0);
    assert.match(loose.output, /dependency:tree/);
  });

  await it("never blocks a version probe", () => {
    const { output } = run(policyAt("strict"), mvn, ["--version"]);
    assert.match(output, /--version/);
  });

  await it("ignores patterns that cannot name the tool's packages", () => {
    const policy = policyAt("strict", ["pkg:golang/git.cdxcanary.invalid/"]);
    assert.strictEqual(run(policy).result.status, 0);
  });

  await it("runs a safe tool and applies what a made-safe check adds", () => {
    const environment = { ...process.env };
    resetPreflights();
    registerPreflight(PACKAGE_TOOL_FAMILIES.maven, () => ({ verdict: "safe" }));
    assert.match(run(policyAt("strict")).output, /dependency:tree/);

    let cleaned = 0;
    registerPreflight("mvn", ({ args, tool, toolArgs, policy, cwd }) => {
      assert.strictEqual(tool, "mvn");
      assert.ok(cwd && policy.active);
      assert.deepStrictEqual(toolArgs, args);
      return {
        verdict: "made-safe",
        env: { CDXGEN_STUB: "added" },
        args: [...args, "-Dextra"],
        cleanup: () => cleaned++,
      };
    });
    const { output } = run(policyAt("safe"));
    assert.match(output, /dependency:tree -Dextra .*STUB=added/);
    assert.strictEqual(cleaned, 1);
    // Not a deep comparison by assert, which would print every variable.
    assert.ok(
      isDeepStrictEqual({ ...process.env }, environment),
      "process.env has changed",
    );
  });

  await it("treats a failing or unclear check as unsafe", () => {
    for (const check of [
      () => {
        throw new Error("unreadable");
      },
      () => undefined,
      async () => ({ verdict: "safe" }),
    ]) {
      registerPreflight("mvn", check);
      const { result } = quietly(() => run(policyAt("safe")));
      assert.strictEqual(result.error.code, TOOL_SKIPPED_ERROR_CODE);
    }
  });

  await it("does not recurse when a check runs a package tool", () => {
    let calls = 0;
    registerPreflight("mvn", () => {
      calls++;
      const inner = safeSpawnSync(mvn, ["help:effective-settings"], {
        shell: isWin,
      });
      assert.strictEqual(inner.error.code, TOOL_SKIPPED_ERROR_CODE);
      return { verdict: "safe" };
    });
    assert.strictEqual(run(policyAt("safe")).result.status, 0);
    assert.strictEqual(calls, 1);
  });

  await it("gives Go runs the privacy variables", () => {
    resetPreflights();
    const policy = () =>
      policyAt("metadata-only", ["pkg:golang/git.cdxcanary.invalid/"]);
    const unsafe = quietly(() => run(policy(), go, ["mod", "graph"]));
    assert.match(unsafe.output, /GOPRIVATE=git\.cdxcanary\.invalid/);
    registerPreflight("go", () => ({ verdict: "safe" }));
    assert.match(
      run(policy(), go, ["mod", "graph"]).output,
      /GOPRIVATE=git\.cdxcanary\.invalid/,
    );
    resetPreflights();
  });

  await it("checks the asynchronous spawn too", async () => {
    forget();
    const skipped = await quietly(() =>
      withPackagePolicy(policyAt("safe"), () =>
        safeSpawn(mvn, ["package"], spawnOptions()),
      ),
    );
    assert.strictEqual(skipped.error.code, TOOL_SKIPPED_ERROR_CODE);
    assert.strictEqual(ran(), "");
    let cleaned = 0;
    registerPreflight("mvn", () => ({
      verdict: "safe",
      cleanup: () => cleaned++,
    }));
    const result = await withPackagePolicy(policyAt("safe"), () =>
      safeSpawn(mvn, ["package"], spawnOptions()),
    );
    assert.strictEqual(result.status, 0);
    assert.strictEqual(cleaned, 1);
    resetPreflights();
  });
});

await describe("families", async () => {
  await it("has a remediation for each", () => {
    assert.deepStrictEqual(
      Object.keys(PACKAGE_TOOL_FAMILIES).sort(),
      Object.keys(TOOL_REMEDIATION_IDS).sort(),
    );
    assert.ok(Object.isFrozen(TOOL_REMEDIATION_IDS));
  });
});

await describe("commands a wrapper or a flag could hide", async () => {
  await it("counts them as able to reach a registry", () => {
    for (const [command, ...args] of [
      ["env", "A=1", "npm", "install"],
      ["sudo", "-u", "build", "npm", "install"],
      ["xcrun", "swift", "package", "resolve"],
      ["rbenv", "exec", "bundle", "install"],
      ["rush", "install"],
      ["rye", "sync"],
      ["conda", "env", "create", "-f", "environment.yml"],
      ["composer", "show", "--available"],
      ["bun", "pm", "view", "left-pad"],
      ["docker", "--context", "images", "pull", "alpine"],
      ["npm", "--prefix", "config", "install"],
      ["bash", "-c", "{ npm install; }"],
      ["bash", "-c", "if true; then npm ci; fi"],
      ["/usr/bin/fish", "-i", "-c", "npm install"],
      ["npm", "--offline", "false", "install"],
      ["npm", "install", "--offline", "--no-offline"],
      ["npm", "install", "--offline", "--offline=false"],
      ["yarn", "list", "--json"],
      ["bun", "install", "--offline"],
      ["python3", "-mpip", "install", "left-pad"],
      ["python3", "-Im", "pip", "install", "left-pad"],
      ["java", "-Xss4m", "-jar", "C:\\sbt\\sbt-launch.jar", "update"],
    ]) {
      assert.ok(
        isNetworkCapableInvocation(command, args, {}),
        [command, ...args].join(" "),
      );
    }
  });

  await it("leaves local uses alone", () => {
    for (const [command, ...args] of [
      ["conda", "env", "list"],
      ["bun", "pm", "ls"],
      ["composer", "show", "--no-interaction"],
      ["pip", "--disable-pip-version-check", "list"],
      ["npm", "ls", "--all"],
      ["helm", "version"],
      ["env", "A=1", "make"],
    ]) {
      assert.ok(
        !isNetworkCapableInvocation(command, args, {}),
        [command, ...args].join(" "),
      );
    }
  });
});

await it("refuses a tool whose command line sets variables", () => {
  resetPreflights();
  registerPreflight("npm", () => ({ verdict: "safe" }));
  withPackagePolicy(policyAt("safe"), () => {
    for (const [command, args] of [
      ["env", ["npm_config_registry=https://public.invalid", "npm", "install"]],
      ["sh", ["-c", "npm_config_registry=https://public.invalid npm install"]],
    ]) {
      assert.ok(preflightCommand(command, args).result, args.join(" "));
    }
    assert.ok(!preflightCommand("env", ["npm", "install"]).result);
  });
  resetPreflights();
});

await describe("tools run in a container", async () => {
  await it("are checked whatever the patterns name", () => {
    resetPreflights();
    const seen = [];
    registerPreflight("docker", ({ toolArgs }) => {
      seen.push(toolArgs[0]);
      return { verdict: "unsafe" };
    });
    const policy = createPackagePolicy({
      options: { internalPackagePrefix: ["pkg:gem/cdxcanary"] },
      env: {},
    });
    withPackagePolicy(policy, () => {
      assert.ok(
        preflightCommand("docker", ["run", "ruby", "bundle", "install"]).result,
      );
      assert.strictEqual(
        preflightCommand("docker", ["pull", "ruby"]),
        undefined,
      );
    });
    assert.deepStrictEqual(seen, ["run"]);
    resetPreflights();
  });
});

await describe("variable names on Windows", async () => {
  const onWindows = (fn) => {
    const platform = Object.getOwnPropertyDescriptor(process, "platform");
    Object.defineProperty(process, "platform", {
      configurable: true,
      value: "win32",
    });
    try {
      return fn();
    } finally {
      Object.defineProperty(process, "platform", platform);
    }
  };
  const check = (tool, env, result, patterns) => {
    resetPreflights();
    let read;
    registerPreflight(tool, ({ options }) => {
      read = options.env.CDXGEN_STUB;
      return result;
    });
    const outcome = withPackagePolicy(policyAt("safe", patterns), () =>
      preflightCommand(tool, ["install"], { env }),
    );
    resetPreflights();
    return { read, env: outcome?.env };
  };
  const madeSafe = { verdict: "made-safe", env: { cdxgen_stub: "safe" } };

  await it("are read in any case", () => {
    const env = { Cdxgen_Stub: "given" };
    const safe = { verdict: "safe" };
    assert.strictEqual(onWindows(() => check("npm", env, safe)).read, "given");
    if (!isWin) {
      assert.strictEqual(check("npm", env, safe).read, undefined);
    }
    const both = { cdxgen_stub: "ignored", CDXGEN_STUB: "used" };
    assert.strictEqual(onWindows(() => check("npm", both, safe)).read, "used");
  });

  await it("leave no other spelling beside a variable that is set", () => {
    const env = { CDXGEN_STUB: "given", KEPT: "1" };
    assert.deepStrictEqual(onWindows(() => check("npm", env, madeSafe)).env, {
      KEPT: "1",
      cdxgen_stub: "safe",
    });
    assert.deepStrictEqual(env, { CDXGEN_STUB: "given", KEPT: "1" });
    if (!isWin) {
      assert.deepStrictEqual(check("npm", env, madeSafe).env, {
        ...env,
        cdxgen_stub: "safe",
      });
    }
  });

  await it("keep what Go was given in another case", () => {
    const { env } = onWindows(() =>
      check("go", { goprivate: "git.given.invalid" }, { verdict: "safe" }, [
        "pkg:golang/git.cdxcanary.invalid/",
      ]),
    );
    assert.ok(!("goprivate" in env));
    assert.match(env.GOPRIVATE, /git\.given\.invalid/);
    assert.match(env.GOPRIVATE, /git\.cdxcanary\.invalid/);
  });
});
