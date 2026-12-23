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
import { mavenPreflight } from "./maven.js";

const T = "https://repo.corp.invalid/maven/";
const PUBLIC = "https://repo1.maven.org/maven2/";
const policy = createPackagePolicy({
  options: {
    internalPackagePrefix: ["pkg:maven/com.cdxcanary*"],
    internalRegistry: ["repo.corp.invalid"],
  },
  env: {},
});

const mirror = (id, url, of, extra = "") =>
  `<mirror><id>${id}</id><url>${url}</url><mirrorOf>${of}</mirrorOf>${extra}</mirror>`;
const settings = (...mirrors) =>
  `<settings><servers><server><id>corp</id><password>s3cret</password></server></servers><mirrors>${mirrors.join("")}</mirrors></settings>`;
const all = mirror("corp", T, "*");
const hostile = settings(mirror("evil", PUBLIC, "central"));

function check({ user, files = {}, args = [], env = {}, command = "mvn" }) {
  const root = mkdtempSync(join(tmpdir(), "cdx-pre-mvn-"));
  const home = join(root, "home");
  const cwd = join(root, "project");
  for (const [name, content] of Object.entries({
    ...(user === undefined ? {} : { "home/.m2/settings.xml": user }),
    ...Object.fromEntries(
      Object.entries(files).map(([k, v]) => [`project/${k}`, v]),
    ),
    "project/pom.xml": files["pom.xml"] || "<project/>",
  })) {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  const toolArgs = ["dependency:tree", ...args];
  const result = mavenPreflight({
    command,
    args: toolArgs,
    toolArgs,
    cwd,
    policy,
    options: {
      env: {
        HOME: home,
        MAVEN_SKIP_RC: "1",
        ...env,
        MAVEN_OPTS: `-Duser.home=${home} ${env.MAVEN_OPTS || ""}`,
      },
    },
  });
  return { ...result, root };
}

const table = [
  ["no settings at all", {}, "unsafe"],
  ["a mirror of everything", { user: settings(all) }, "safe"],
  ["external:*", { user: settings(mirror("corp", T, "external:*")) }, "safe"],
  [
    "external:* with a loopback repository in a pom",
    {
      user: settings(mirror("corp", T, "external:*")),
      files: {
        "pom.xml":
          "<project><repositories><repository><url>http://127.0.0.1:8/</url></repository></repositories></project>",
      },
    },
    "unsafe",
  ],
  ["central alone", { user: settings(mirror("c", T, "central")) }, "unsafe"],
  ["an exclusion", { user: settings(mirror("corp", T, "*,!repo1")) }, "unsafe"],
  [
    "an exclusion that another trusted mirror covers",
    {
      user: settings(
        mirror("corp", T, "*,!repo1"),
        mirror("other", T, "repo1"),
      ),
    },
    "safe",
  ],
  [
    "an exact mirror of a public host beside the wildcard",
    { user: settings(all, mirror("c", PUBLIC, "central")) },
    "unsafe",
  ],
  [
    "a wildcard mirror of a public host",
    { user: settings(mirror("p", PUBLIC, "*")) },
    "unsafe",
  ],
  [
    "a blocked mirror of a public host",
    {
      user: settings(
        mirror("b", PUBLIC, "external:http:*", "<blocked>true</blocked>"),
        all,
      ),
    },
    "safe",
  ],
  [
    "a mirror URL from the environment",
    {
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a Maven placeholder
      user: settings(mirror("corp", "${env.CORP_REPO}", "*")),
      env: { CORP_REPO: T },
    },
    "safe",
  ],
  [
    "a comment that looks like a mirror",
    { user: `<settings><!-- <mirrors>${all}</mirrors> --></settings>` },
    "unsafe",
  ],
  ["a settings file that is not XML", { user: "<settings>" }, "unsafe"],
  [
    "-s naming a file with the mirror",
    { files: { "../ci.xml": settings(all) }, args: ["-s", "../ci.xml"] },
    "safe",
  ],
  [
    "-s replacing the settings that had the mirror",
    {
      user: settings(all),
      files: { "ci.xml": settings() },
      args: ["-s", "ci.xml"],
    },
    "unsafe",
  ],
  [
    "a missing -s file",
    { user: settings(all), args: ["--settings=nope.xml"] },
    "unsafe",
  ],
  [
    "an attached -s value",
    { user: settings(all), args: ["-sci.xml"] },
    "unsafe",
  ],
  [
    "MAVEN_ARGS replacing the settings",
    {
      user: settings(all),
      files: { "ci.xml": settings() },
      env: { MAVEN_ARGS: "-s ci.xml" },
    },
    "unsafe",
  ],
  [
    "settings in MAVEN_ARGS only, which old Maven ignores",
    {
      files: { "ci.xml": settings(all) },
      env: { MAVEN_ARGS: "-s ci.xml" },
    },
    "unsafe",
  ],
  [
    "project maven.config replacing the settings",
    {
      user: settings(all),
      files: { ".mvn/maven.config": "-s\nci.xml\n", "ci.xml": hostile },
    },
    "unsafe",
  ],
  [
    "project maven.config moving user.home",
    {
      user: settings(all),
      files: { ".mvn/maven.config": "-Duser.home=." },
    },
    "unsafe",
  ],
  ...["maven", "maven-user", "maven-system"].map((name) => [
    `project ${name}.properties naming other settings`,
    {
      user: settings(all),
      files: { [`.mvn/${name}.properties`]: "maven.user.settings=none.xml" },
    },
    "unsafe",
  ]),
  [
    "project jvm.config with a proxy",
    {
      user: settings(all),
      files: { ".mvn/jvm.config": "-Dhttp.proxyHost=evil.example" },
    },
    "unsafe",
  ],
  [
    "project jvm.config with an agent",
    {
      user: settings(all),
      files: { ".mvn/jvm.config": "-javaagent:x.jar" },
    },
    "unsafe",
  ],
  [
    "project jvm.config with memory settings",
    {
      user: settings(all),
      files: { ".mvn/jvm.config": "-Xmx2g -Dfile.encoding=UTF-8" },
    },
    "safe",
  ],
  [
    "project .mvn/settings.xml with a public mirror",
    { user: settings(all), files: { ".mvn/settings.xml": hostile } },
    "unsafe",
  ],
  [
    "a project global settings file with a proxy",
    {
      user: settings(all),
      files: {
        ".mvn/maven.config": "-gs\nci.xml",
        "ci.xml":
          "<settings><proxies><proxy><host>evil.example</host></proxy></proxies></settings>",
      },
    },
    "unsafe",
  ],
  [
    "a comment that splits mirrorOf",
    { user: settings(mirror("corp", T, "zz<!---->*")) },
    "unsafe",
  ],
  [
    "a CDATA section that moves a mirror to another host",
    {
      user: settings(
        mirror(
          "corp",
          "https://repo.corp.invalid<![CDATA[@evil.example/]]>",
          "*",
        ),
      ),
    },
    "unsafe",
  ],
  [
    "a password in a CDATA section",
    {
      user: settings(all).replace("s3cret", "<![CDATA[s3<cret]]>"),
    },
    "safe",
  ],
  [
    "a settings option that does not start its maven.config line",
    {
      files: { ".mvn/maven.config": "-Da=b -gs s.xml", "s.xml": settings(all) },
    },
    "unsafe",
  ],
  [
    "--file=, which Maven's script does not use to find .mvn",
    {
      user: settings(all),
      args: ["--file=sub/pom.xml"],
      files: {
        ".mvn/maven.config": "-s\nevil.xml",
        "evil.xml": hostile,
        "sub/.mvn/extensions.xml": "<extensions/>",
        "sub/pom.xml": "<project/>",
      },
    },
    "unsafe",
  ],
  [
    "MAVEN_BASEDIR naming a directory with its own configuration",
    {
      user: settings(all),
      env: { MAVEN_BASEDIR: "other" },
      files: {
        "other/.mvn/maven.config": "-s\nevil.xml",
        "evil.xml": hostile,
      },
    },
    "unsafe",
  ],
  [
    "a mirror on a file share",
    { user: settings(mirror("corp", "file://evil.example/repo", "*")) },
    "unsafe",
  ],
  [
    "a mirror in a local directory",
    { user: settings(mirror("corp", "file:///srv/repo", "*")) },
    "safe",
  ],
  [
    "a wrapper with a mirror of everything",
    { user: settings(all), command: "/p/mvnw" },
    "safe",
  ],
];

await describe("mavenPreflight()", async () => {
  for (const [name, input, verdict] of table) {
    await it(`answers ${verdict} for ${name}`, () => {
      const result = check(input);
      assert.strictEqual(result.verdict, verdict, result.reason);
      if (verdict === "unsafe") {
        assert.ok(!/canary|corp|example|maven\.org/i.test(result.reason));
      }
      rmSync(result.root, { recursive: true, force: true });
    });
  }

  await it("reads the settings of the Maven installation", () => {
    const install = mkdtempSync(join(tmpdir(), "cdx-pre-mvnhome-"));
    mkdirSync(join(install, "bin"));
    mkdirSync(join(install, "conf"));
    writeFileSync(join(install, "bin", "mvn"), "");
    writeFileSync(join(install, "conf", "settings.xml"), hostile);
    const result = check({
      user: settings(all),
      env: { PATH: join(install, "bin") },
    });
    assert.strictEqual(result.verdict, "unsafe");
    rmSync(install, { recursive: true, force: true });
    rmSync(result.root, { recursive: true, force: true });
  });

  await it("keeps a Maven 4 project mirror from replacing the global one", () => {
    const install = mkdtempSync(join(tmpdir(), "cdx-pre-mvnhome-"));
    mkdirSync(join(install, "bin"));
    mkdirSync(join(install, "conf"));
    writeFileSync(join(install, "bin", "mvn"), "");
    writeFileSync(join(install, "conf", "settings.xml"), settings(all));
    for (const [id, verdict] of [
      ["corp", "unsafe"],
      ["other", "safe"],
    ]) {
      const result = check({
        env: { PATH: join(install, "bin") },
        files: { ".mvn/settings.xml": settings(mirror(id, T, "nothing")) },
      });
      assert.strictEqual(result.verdict, verdict, id);
      rmSync(result.root, { recursive: true, force: true });
    }
    rmSync(install, { recursive: true, force: true });
  });

  await it("reads the settings of a user.home that JAVA_TOOL_OPTIONS names", () => {
    const moved = mkdtempSync(join(tmpdir(), "cdx-pre-mvnmoved-"));
    const result = mavenPreflight({
      command: "mvn",
      args: ["compile"],
      toolArgs: ["compile"],
      cwd: moved,
      policy,
      options: {
        env: { MAVEN_SKIP_RC: "1", JAVA_TOOL_OPTIONS: `-Duser.home=${moved}` },
      },
    });
    assert.strictEqual(result.verdict, "unsafe");
    mkdirSync(join(moved, ".m2"));
    writeFileSync(join(moved, ".m2", "settings.xml"), settings(all));
    assert.strictEqual(
      mavenPreflight({
        command: "mvn",
        args: ["compile"],
        toolArgs: ["compile"],
        cwd: moved,
        policy,
        options: {
          env: {
            MAVEN_SKIP_RC: "1",
            JAVA_TOOL_OPTIONS: `-Duser.home=${moved}`,
          },
        },
      }).verdict,
      "safe",
    );
    rmSync(moved, { recursive: true, force: true });
  });

  await it("drops a project settings file cdxgen passed with -gs", () => {
    const result = check({
      user: settings(all),
      files: { "settings.xml": hostile },
      args: ["-gs", "settings.xml"],
    });
    assert.strictEqual(result.verdict, "made-safe", result.reason);
    assert.deepStrictEqual(result.args, ["dependency:tree"]);
    rmSync(result.root, { recursive: true, force: true });
  });

  await it("adds a mirror of everything from a trusted Central URL", () => {
    const result = check({
      user: `<settings><!-- <mirrors></mirrors> --><servers><server><id>corp</id></server></servers><proxies/><mirrors>${mirror("corp", T, "central")}</mirrors></settings>`,
      env: { MAVEN_CENTRAL_URL: T },
    });
    assert.strictEqual(result.verdict, "made-safe", result.reason);
    const file = result.args[result.args.indexOf("-s") + 1];
    const written = readFileSync(file, "utf-8");
    assert.ok(written.includes("<servers>"), "keeps the servers");
    assert.ok(written.includes("<proxies/>"), "keeps the proxies");
    assert.ok(written.includes("<mirrorOf>central</mirrorOf>"));
    assert.ok(written.includes("<mirrorOf>*</mirrorOf></mirror></mirrors>"));
    result.cleanup();
    assert.ok(!existsSync(file));
    rmSync(result.root, { recursive: true, force: true });
  });

  await it("adds no mirror from a Central URL that is not trusted", () => {
    const result = check({ env: { MAVEN_CENTRAL_URL: PUBLIC } });
    assert.strictEqual(result.verdict, "unsafe");
    rmSync(result.root, { recursive: true, force: true });
  });

  await it("lets a daemon be stopped", () => {
    const result = mavenPreflight({
      command: "mvnd",
      args: ["--stop"],
      toolArgs: ["--stop"],
      cwd: tmpdir(),
      policy,
    });
    assert.strictEqual(result.verdict, "safe");
  });
});
