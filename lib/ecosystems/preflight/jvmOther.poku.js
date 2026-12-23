import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createPackagePolicy } from "../../core/packagePolicy.js";
import {
  PACKAGE_TOOL_FAMILIES,
  preflightCommand,
} from "../../core/packageTools.js";
import { sbtPreflight, unroutablePreflight } from "./jvmOther.js";

const policy = createPackagePolicy({
  options: {
    internalPackagePrefix: ["pkg:maven/com.cdxcanary*"],
    internalRegistry: ["repo.corp.invalid"],
  },
  env: {},
});

const trusted =
  "[repositories]\n  local\n  corp: https://repo.corp.invalid/maven/\n";

function check({
  repositories,
  files = {},
  args = ["-batch", "update"],
  toolArgs = args,
  env = {},
}) {
  const root = mkdtempSync(join(tmpdir(), "cdx-pre-sbt-"));
  const home = join(root, "home");
  const cwd = join(root, "project");
  mkdirSync(cwd, { recursive: true });
  for (const [name, content] of Object.entries({
    ...(repositories ? { "../home/.sbt/repositories": repositories } : {}),
    ...files,
  })) {
    mkdirSync(dirname(join(cwd, name)), { recursive: true });
    writeFileSync(join(cwd, name), content);
  }
  const result = sbtPreflight({
    args,
    toolArgs,
    cwd,
    policy,
    options: {
      env: { ...env, SBT_OPTS: `-Duser.home=${home} ${env.SBT_OPTS || ""}` },
    },
  });
  rmSync(root, { recursive: true, force: true });
  return result;
}

const table = [
  ["no repositories file", {}, "unsafe"],
  ["trusted repositories", { repositories: trusted }, "made-safe"],
  [
    "trusted repositories that already replace the build's",
    {
      repositories: trusted,
      env: { SBT_OPTS: "-Dsbt.override.build.repos=true" },
    },
    "safe",
  ],
  [
    "a predefined public repository",
    { repositories: `${trusted}  maven-central\n` },
    "unsafe",
  ],
  [
    "a public URL",
    { repositories: `${trusted}  p: https://repo1.maven.org/maven2/\n` },
    "unsafe",
  ],
  [
    "a pattern with its own host",
    {
      repositories:
        "[repositories]\n  c: https://repo.corp.invalid/, https://evil.example/[artifact]\n",
    },
    "unsafe",
  ],
  [
    "a project .sbtopts that switches the override off",
    {
      repositories: trusted,
      files: { ".sbtopts": "-Dsbt.override.build.repos=false" },
    },
    "unsafe",
  ],
  [
    "a project .jvmopts that names another repositories file",
    {
      repositories: trusted,
      files: { ".jvmopts": "-Dsbt.repository.config=r" },
    },
    "unsafe",
  ],
  [
    "harmless project options",
    {
      repositories: trusted,
      files: { ".sbtopts": "-J-Xmx2g", ".jvmopts": "-Xss4m" },
    },
    "made-safe",
  ],
  [
    "a build that replaces the resolvers",
    {
      repositories: trusted,
      files: { "project/plugins.sbt": "externalResolvers := Seq()" },
    },
    "unsafe",
  ],
  [
    "a build that stops the repositories file from replacing its own",
    {
      repositories: trusted,
      files: { "build.sbt": "overrideBuildResolvers := false" },
    },
    "unsafe",
  ],
  [
    "a subproject that replaces the resolvers",
    {
      repositories: trusted,
      files: { "sub/build.sbt": "csrResolvers := Seq()" },
    },
    "unsafe",
  ],
  [
    "a meta build that replaces the resolvers",
    {
      repositories: trusted,
      files: { "project/project/M.scala": "overrideBuildResolvers := false" },
    },
    "unsafe",
  ],
  [
    "an sbt 2 build without --server",
    {
      repositories: trusted,
      files: { "project/build.properties": "sbt.version=2.0.10" },
    },
    "unsafe",
  ],
  [
    "an sbt 2 build with --server",
    {
      repositories: trusted,
      files: { "project/build.properties": "sbt.version=2.0.10" },
      args: ["--server", "update"],
    },
    "made-safe",
  ],
  [
    "the native client of an environment variable",
    { repositories: trusted, env: { SBT_NATIVE_CLIENT: "true" } },
    "unsafe",
  ],
  [
    "a repository on a file share",
    { repositories: `${trusted}  s: file://evil.example/repo\n` },
    "unsafe",
  ],
  [
    "JVM_OPTS that switch the override off",
    {
      repositories: trusted,
      env: { JVM_OPTS: "-Dsbt.override.build.repos=false" },
    },
    "unsafe",
  ],
  [
    "a running server",
    { repositories: trusted, files: { "project/target/active.json": "{}" } },
    "unsafe",
  ],
  [
    "the thin client",
    { repositories: trusted, args: ["--client", "update"] },
    "unsafe",
  ],
];

await describe("sbtPreflight()", async () => {
  for (const [name, input, verdict] of table) {
    await it(`answers ${verdict} for ${name}`, () => {
      const result = check(input);
      assert.strictEqual(result.verdict, verdict, result.reason);
      if (verdict === "made-safe") {
        assert.strictEqual(result.args[0], "-Dsbt.override.build.repos=true");
      }
      if (verdict === "unsafe") {
        assert.ok(!/canary|corp|example/i.test(result.reason));
      }
    });
  }
});

await describe("unroutablePreflight()", async () => {
  await it("refuses every other JVM tool", () => {
    for (const tool of PACKAGE_TOOL_FAMILIES["jvm-other"]) {
      if (tool !== "sbt") {
        assert.strictEqual(
          unroutablePreflight({ tool, toolArgs: ["deps"] }).verdict,
          "unsafe",
        );
      }
    }
  });

  await it("does not take a program's argument for a Bazel shutdown", () => {
    assert.strictEqual(
      unroutablePreflight({
        tool: "bazel",
        toolArgs: ["run", "//x", "--", "shutdown"],
      }).verdict,
      "unsafe",
    );
  });

  await it("lets the Bazel server be stopped", () => {
    assert.strictEqual(
      unroutablePreflight({ tool: "bazel", toolArgs: ["shutdown"] }).verdict,
      "safe",
    );
  });

  await it("is registered for the tools cdxgen starts", () => {
    const previous = process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX;
    process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = "pkg:maven/com.cdxcanary*";
    try {
      for (const [command, args] of [
        ["lein", ["deps", ":tree-data"]],
        ["clj", ["-Stree"]],
        ["/opt/bazel/bin/bazel", ["build", "//..."]],
        ["scala", ["--power", "compile", "."]],
        ["./millw", ["__.showMvnDepsTree"]],
      ]) {
        assert.ok(preflightCommand(command, args, {}).result, command);
      }
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX;
      } else {
        process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = previous;
      }
    }
  });
});

await it("extends the java command that starts sbt on Windows", () => {
  const jar = "C:\\sbt\\sbt-launch.jar";
  const result = check({
    repositories: trusted,
    args: ["-Xss4m", "-jar", jar, "update"],
    toolArgs: ["-Xss4m", "update"],
  });
  assert.strictEqual(result.verdict, "made-safe");
  assert.deepStrictEqual(result.args, [
    "-Dsbt.override.build.repos=true",
    "-Xss4m",
    "-jar",
    jar,
    "update",
  ]);
});
