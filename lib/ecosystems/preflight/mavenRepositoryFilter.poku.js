import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { createPackagePolicy } from "../../core/packagePolicy.js";
import { mavenPreflight } from "./maven.js";
import {
  filterFiles,
  internalGroupRules,
  isSupportedMaven,
} from "./mavenRepositoryFilter.js";

const TRUSTED = "https://repo.corp.invalid/maven/";
const PUBLIC = "https://repo1.maven.org/maven2/";
const CENTRAL = "https://repo.maven.apache.org/maven2";
const policyFor = (...internalPackagePrefix) =>
  createPackagePolicy({
    options: {
      internalPackagePrefix,
      internalRegistry: ["repo.corp.invalid"],
    },
    env: {},
  });
const anchored = policyFor("pkg:maven/com.cdxcanary.");

const repository = (id, url) =>
  `<repository><id>${id}</id><url>${url}</url></repository>`;
const profile = (inner) =>
  `<settings><profiles><profile><id>p</id>${inner}</profile></profiles></settings>`;
const defaults = profile(
  `<repositories>${repository("corp", TRUSTED)}</repositories>`,
);
const skipCentral =
  "-Daether.remoteRepositoryFilter.groupId.skipped.central=true";

/** A run of a Maven installation that holds only the files a check reads. */
function check({
  version = "3.10.2",
  policy = anchored,
  user = defaults,
  files = {},
  home = {},
  env = {},
  args = [],
  command = "mvn",
} = {}) {
  const root = mkdtempSync(join(tmpdir(), "cdx-pre-mvnrrf-"));
  const put = (base, entries) => {
    for (const [name, content] of Object.entries(entries)) {
      mkdirSync(dirname(join(root, base, name)), { recursive: true });
      writeFileSync(join(root, base, name), content);
    }
  };
  put("maven", { "bin/mvn": "", [`lib/maven-core-${version}.jar`]: "" });
  put("home", { ".m2/settings.xml": user, ...home });
  put("project", { "pom.xml": "<project/>", ...files });
  const toolArgs = ["dependency:tree", ...args];
  const result = mavenPreflight({
    command,
    args: toolArgs,
    toolArgs,
    cwd: join(root, "project"),
    policy,
    options: {
      env: {
        HOME: join(root, "home"),
        PATH: join(root, "maven", "bin"),
        MAVEN_SKIP_RC: "1",
        ...env,
        MAVEN_OPTS: `-Duser.home=${join(root, "home")} ${env.MAVEN_OPTS || ""}`,
      },
    },
  });
  const directory = result.args
    ?.find((arg) => arg.includes("groupId.basedir="))
    ?.split("basedir=")[1];
  const rules = {};
  for (const name of directory ? readdirSync(directory) : []) {
    rules[name] = readFileSync(join(directory, name), "utf-8");
  }
  result.cleanup?.();
  rmSync(root, { recursive: true, force: true });
  return { ...result, directory, rules, toolArgs };
}

const ruleFor = (rules, id) =>
  Object.entries(rules).filter(([name]) => name.startsWith(`groupId-${id}-`));

await describe("internalGroupRules()", async () => {
  const rulesFor = (...patterns) =>
    internalGroupRules(policyFor(...patterns).internalPatternsFor("maven"));

  await it("lists every spelling of an anchored group", () => {
    assert.deepStrictEqual(rulesFor("pkg:maven/ab."), [
      "!ab",
      "!aB",
      "!Ab",
      "!AB",
    ]);
    assert.deepStrictEqual(rulesFor("pkg:maven/a.b/core"), [
      "!=a.b",
      "!=a.B",
      "!=A.b",
      "!=A.B",
    ]);
  });

  await it("keeps the wider rule of two that name one group", () => {
    for (const patterns of [
      ["pkg:maven/x1.", "pkg:maven/x1/"],
      ["pkg:maven/x1/", "pkg:maven/x1."],
    ]) {
      assert.deepStrictEqual(rulesFor(...patterns), ["!x1", "!X1"]);
    }
  });

  await it("gives up where a pattern does not end at a segment", () => {
    for (const pattern of [
      "pkg:maven/com.cdxcanary",
      "pkg:maven/com.cdxcanary*",
      "cdxcanary-",
      "*cdxcanary*",
      "pkg:maven/org.cdxcanaryorganisation.",
    ]) {
      assert.strictEqual(rulesFor(pattern), undefined, pattern);
    }
  });

  await it("ignores npm scopes", () => {
    assert.deepStrictEqual(rulesFor("@cdxcanary/"), []);
  });
});

await describe("filterFiles()", async () => {
  await it("keys each file by id and URL and skips what it cannot name", () => {
    const files = filterFiles({
      repositories: [
        { id: "corp", url: TRUSTED },
        { id: "corp", url: PUBLIC },
        { id: "../x", url: PUBLIC },
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a Maven placeholder
        { id: "env", url: "${env.REPO}" },
      ],
      rules: ["!a"],
      isTrusted: (url) => url === TRUSTED,
    });
    assert.deepStrictEqual([...files.values()].sort(), ["*\n", "*\n!a\n"]);
    assert.strictEqual(files.size, 2);
  });
});

await describe("mavenPreflight() with repository filtering", {
  skip: process.platform === "win32",
}, async () => {
  await it("accepts only versions the filter was seen to hold in", () => {
    for (const version of ["3.10.0", "3.10.2", "4.0.0-rc-7"]) {
      assert.ok(isSupportedMaven(version), version);
      assert.strictEqual(check({ version }).verdict, "made-safe", version);
    }
    for (const version of [
      "3.8.8",
      "3.9.0",
      "3.9.16",
      "3.10.0-rc-1",
      "3.11.0",
      "4.0.0-rc-6",
      "4.0.0",
    ]) {
      assert.strictEqual(check({ version }).verdict, "unsafe", version);
    }
  });

  await it("denies internal groups to Central and allows the trusted", () => {
    const result = check({
      files: {
        "pom.xml": `<project><repositories>${repository("corp", PUBLIC)}</repositories></project>`,
      },
    });
    assert.deepStrictEqual(
      result.args.slice(0, result.toolArgs.length),
      result.toolArgs,
    );
    assert.ok(
      result.args.includes(
        "-Daether.remoteRepositoryFilter.groupId.noInputOutcome=false",
      ),
    );
    const [[, central]] = ruleFor(result.rules, "central");
    assert.ok(central.startsWith("*\n!com.cdxcanary\n"));
    // A borrowed id gets the rules of its own URL.
    assert.deepStrictEqual(
      ruleFor(result.rules, "corp")
        .map(([, content]) => content === "*\n")
        .sort(),
      [false, true],
    );
    assert.ok(!existsSync(result.directory), "removed with the run");
  });

  await it("writes rules for mirrors and Maven 4's own central", () => {
    const user = `<settings><mirrors><mirror><id>pub</id><url>${PUBLIC}</url><mirrorOf>central</mirrorOf></mirror></mirrors></settings>`;
    const result = check({
      user,
      version: "4.0.0-rc-7",
      env: { MAVEN_REPO_CENTRAL: TRUSTED },
    });
    assert.ok(ruleFor(result.rules, "pub")[0][1].includes("!com.cdxcanary"));
    assert.strictEqual(ruleFor(result.rules, "central")[0][1], "*\n");
    assert.notStrictEqual(CENTRAL, TRUSTED);
  });

  const refused = [
    ["a pattern that ends inside a segment", { policy: policyFor("cdx-") }],
    ["the wrapper", { command: "./mvnw" }],
    ["the daemon", { command: "mvnd" }],
    [
      "a settings property",
      {
        user: profile(
          "<properties><aether.remoteRepositoryFilter.groupId.central>false</aether.remoteRepositoryFilter.groupId.central></properties>",
        ),
      },
    ],
    ["an argument", { args: [skipCentral] }],
    ["MAVEN_OPTS", { env: { MAVEN_OPTS: skipCentral } }],
    ["MAVEN_ARGS", { env: { MAVEN_ARGS: skipCentral } }],
    ["JAVA_TOOL_OPTIONS", { env: { JAVA_TOOL_OPTIONS: skipCentral } }],
    ["an argument file", { env: { MAVEN_OPTS: "@jvm.args" } }],
    ["maven.config", { files: { ".mvn/maven.config": skipCentral } }],
    [
      "a jvm.config that hides the name in quotes",
      {
        files: {
          ".mvn/jvm.config": skipCentral.replace("Repository", 'Repository""'),
        },
      },
    ],
    ["maven.properties", { files: { ".mvn/maven.properties": "a=b" } }],
    [
      "the user's Maven 4 properties",
      { home: { ".m2/maven.properties": `${skipCentral.slice(2)}\n` } },
    ],
    [
      "filter files of the user's own",
      {
        home: {
          ".m2/repository/.remoteRepositoryFilters/groupId-central.txt": "a",
        },
      },
    ],
    [
      "filter files in the local repository the settings name",
      {
        user: "<settings><localRepository>../repo</localRepository></settings>",
        files: {
          "../repo/.remoteRepositoryFilters/groupId-central.txt": "a",
        },
      },
    ],
  ];
  for (const [name, input] of refused) {
    await it(`leaves the run unsafe for ${name}`, () => {
      const result = check(input);
      assert.strictEqual(result.verdict, "unsafe");
      assert.ok(!/cdxcanary|corp/i.test(result.reason));
    });
  }
});
