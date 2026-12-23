import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createPackagePolicy } from "../../core/packagePolicy.js";
import {
  GRADLE_ROUTES_VARIABLE,
  gradlePreflight,
  internalGroupRegexes,
} from "./gradle.js";

const policyFor = (internalPackagePrefix) =>
  createPackagePolicy({
    options: {
      internalPackagePrefix,
      internalRegistry: ["repo.corp.invalid:8443"],
    },
    env: {},
  });
const policy = policyFor(["pkg:maven/com.cdxcanary*"]);

function check(files = {}, args = ["dependencies"], used = policy) {
  const cwd = mkdtempSync(join(tmpdir(), "cdx-pre-gradle-"));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(cwd, name)), { recursive: true });
    writeFileSync(join(cwd, name), content);
  }
  const result = gradlePreflight({
    args,
    toolArgs: args,
    cwd,
    options: {},
    policy: used,
  });
  rmSync(cwd, { recursive: true, force: true });
  return result;
}

// Java's matching of the whole group, with the inline flag JavaScript lacks.
const excludes = (regexes, group) =>
  regexes.some((regex) =>
    new RegExp(`^(?:${regex.replace("(?i)", "")})$`, "i").test(group),
  );

const unsafeTable = [
  ["a project proxy", { "gradle.properties": "systemProp.https.proxyHost=x" }],
  [
    "a project agent",
    { "gradle.properties": "org.gradle.jvmargs=-Xmx1g -javaagent:a.jar" },
  ],
  [
    "a proxy under an escaped key",
    { "gradle.properties": "systemProp\\.http.proxyHost=x" },
  ],
  [
    "a proxy under a key with a unicode escape",
    { "gradle.properties": "systemProp.htt\\u0070.proxyHost=x" },
  ],
  [
    "an agent on a continued line",
    { "gradle.properties": "org.gradle.jvmargs=-Xmx1g \\\n  -javaagent:a.jar" },
  ],
  [
    "JVM arguments in a file",
    { "gradle.properties": "org.gradle.jvmargs=-Xmx1g @jvm.args" },
  ],
  [
    "a proxy of buildSrc",
    { "buildSrc/gradle.properties": "systemProp.https.proxyHost=x" },
  ],
];

await describe("gradlePreflight()", async () => {
  await it("adds the init script after the arguments and keeps them", () => {
    const result = check({}, ["--init-script", "mine.gradle", "dependencies"]);
    assert.strictEqual(result.verdict, "made-safe", result.reason);
    assert.deepStrictEqual(result.args.slice(0, 3), [
      "--init-script",
      "mine.gradle",
      "dependencies",
    ]);
    assert.strictEqual(result.args[3], "--init-script");
    const script = readFileSync(result.args[4], "utf-8");
    assert.ok(!/cdxcanary|corp\.invalid/.test(script), "no names on disk");
    const routes = JSON.parse(result.env[GRADLE_ROUTES_VARIABLE]);
    assert.deepStrictEqual(routes.hosts, ["repo.corp.invalid:8443"]);
    assert.ok(excludes(routes.groups, "com.CdxCanary.sub"));
    assert.ok(!excludes(routes.groups, "org.apache"));
    result.cleanup();
    assert.ok(!existsSync(result.args[4]));
  });

  await it("puts the init script before --", () => {
    const result = check({}, ["dependencies", "--"]);
    assert.strictEqual(result.args.at(-1), "--");
    assert.strictEqual(result.args.at(-4), "--init-script");
    result.cleanup();
  });

  await it("reads the properties of a directory attached to -p", () => {
    const result = check(
      { "app/gradle.properties": "systemProp.http.proxyHost=x" },
      ["-papp", "dependencies"],
    );
    assert.strictEqual(result.verdict, "unsafe");
  });

  await it("filters what script classpaths and Ivy patterns reach", () => {
    // Only Gradle can run the script; these hold what it must not lose.
    const result = check();
    const script = readFileSync(
      result.args[result.args.indexOf("--init-script") + 1],
      "utf-8",
    );
    assert.match(
      script,
      /gradle\.addListener\(new DependencyResolutionListener/,
    );
    assert.match(
      script,
      /descriptor\.artifactPatterns \+ descriptor\.ivyPatterns/,
    );
    assert.match(script, /return !url\.host/);
    result.cleanup();
  });

  await it("hands itself on to the builds a GradleBuild task starts", () => {
    const result = check();
    const script = result.args[result.args.indexOf("--init-script") + 1];
    assert.match(
      readFileSync(script, "utf-8"),
      /task\.startParameter\.addInitScript\(new File\(cdxgenRoutes\.script\)\)/,
    );
    assert.strictEqual(
      JSON.parse(result.env[GRADLE_ROUTES_VARIABLE]).script,
      script,
    );
    result.cleanup();
  });

  await it("covers what Gradle 7 and 8 do differently", () => {
    const result = check();
    const script = readFileSync(
      result.args[result.args.indexOf("--init-script") + 1],
      "utf-8",
    );
    // The outer instance of the resolvable dependencies, and buildSrc.
    assert.ok(script.includes("cdxgenField(dependencies, 'this$0')"));
    assert.match(script, /cdxgenUnfilteredBuildSrc\(settings\.rootDir\)/);
    assert.ok(
      result.args.includes("-Dorg.gradle.unsafe.configuration-cache=false"),
    );
    result.cleanup();
  });

  await it("accepts harmless project properties", () => {
    const result = check({
      "gradle.properties": "org.gradle.jvmargs=-Xmx1g\n",
    });
    assert.strictEqual(result.verdict, "made-safe");
    result.cleanup();
  });

  for (const [name, files] of unsafeTable) {
    await it(`answers unsafe for ${name}`, () => {
      assert.strictEqual(check(files).verdict, "unsafe");
    });
  }

  await it("reads the properties of the directory given with -p", () => {
    const result = check(
      { "app/gradle.properties": "systemProp.http.proxyHost=x" },
      ["-p", "app", "dependencies"],
    );
    assert.strictEqual(result.verdict, "unsafe");
  });

  await it("answers unsafe for a pattern with no start of a group", () => {
    const result = check({}, ["dependencies"], policyFor(["*cdxcanary*"]));
    assert.strictEqual(result.verdict, "unsafe");
    assert.ok(!/cdxcanary/.test(result.reason));
  });

  await it("answers unsafe when the command line cannot be extended", () => {
    const result = gradlePreflight({
      args: ["-c", "gradle dependencies"],
      toolArgs: ["dependencies"],
      cwd: tmpdir(),
      options: {},
      policy,
    });
    assert.strictEqual(result.verdict, "unsafe");
  });

  await it("lets a daemon be stopped", () => {
    assert.strictEqual(check({}, ["--stop"]).verdict, "safe");
  });
});

await describe("internalGroupRegexes()", async () => {
  await it("leaves out at least what a pattern matches", () => {
    const table = [
      ["pkg:maven/com.cdxcanary/*", "com.cdxcanary", "com.cdxcanaryx"],
      ["pkg:maven/com.cdxcanary.**", "com.cdxcanary.a", "com.cdxcanary"],
      ["pkg:maven/com.cdxcanary:lib", "com.cdxcanary", "com.cdxcanaryx"],
      ["com.cdxcanary", "com.cdxcanaryx", "org.cdxcanary"],
    ];
    for (const [pattern, inside, outside] of table) {
      const regexes = internalGroupRegexes(
        policyFor([pattern]).internalPatternsFor("maven"),
      );
      assert.ok(excludes(regexes, inside), pattern);
      assert.ok(!excludes(regexes, outside), pattern);
    }
  });
});
