import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import { assert, it } from "poku";

import { parseScalaArtifact } from "../inventory/scalaCoords.js";
import { completeComponent } from "./parsers-jvm.js";
import {
  collectScalaCliComponents,
  coordinatesFromCoursierPath,
  parseScalaCliDirectives,
  scalaCliComponent,
} from "./scalacliutils.js";

it("parseScalaCliDirectives reads the using directives", () => {
  const directives = parseScalaCliDirectives(
    "./test/data/scala-cli/project.scala",
  );
  assert.strictEqual(directives.scalaVersion, "3.3.7");
  assert.strictEqual(directives.platform, null);
  assert.deepStrictEqual(directives.deps, [
    {
      group: "com.lihaoyi",
      artifact: "requests",
      version: "0.9.3",
      cross: "::",
      test: false,
    },
    {
      group: "org.bouncycastle",
      artifact: "bcprov-jdk18on",
      version: "1.86",
      cross: "none",
      test: false,
    },
    {
      group: "org.scalameta",
      artifact: "munit",
      version: "1.0.0",
      cross: "::",
      test: true,
    },
  ]);
});

it("scala-cli components use the sbt purl form", () => {
  const directives = parseScalaCliDirectives(
    "./test/data/scala-cli/project.scala",
  );
  const requests = scalaCliComponent(
    directives.deps[0],
    directives,
    "project.scala",
  );
  assert.strictEqual(
    requests.purl,
    "pkg:maven/com.lihaoyi/requests@0.9.3?type=jar",
  );
  assert.strictEqual(
    requests.properties.find((p) => p.name === "cdx:scala:compilerVersion")
      ?.value,
    "3",
  );
  // A plain Java artifact keeps its name and gains no property
  const bcprov = scalaCliComponent(
    directives.deps[1],
    directives,
    "project.scala",
  );
  assert.strictEqual(
    bcprov.purl,
    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86?type=jar",
  );
  assert.strictEqual(bcprov.properties, undefined);
  // Test dependencies are scoped optional
  const munit = scalaCliComponent(
    directives.deps[2],
    directives,
    "project.scala",
  );
  assert.strictEqual(munit.scope, "optional");
});

it("scala-cli components carry the platform suffix of the declared platform", () => {
  const directives = parseScalaCliDirectives("./test/data/scala-cli/App.scala");
  assert.strictEqual(directives.platform, "scala-js");
  const laminar = scalaCliComponent(
    directives.deps[0],
    directives,
    "App.scala",
  );
  assert.strictEqual(
    laminar.purl,
    "pkg:maven/com.raquo/laminar_sjs1@17.2.0?type=jar",
  );
  // The platform directive alone does not reveal the compiler version
  assert.strictEqual(laminar.properties, undefined);
});

it("scala-cli components are collected from the source directives", () => {
  const pkgList = collectScalaCliComponents("./test/data/scala-cli", {
    installDeps: false,
  });
  const purls = pkgList.map((c) => c.purl);
  assert.ok(
    purls.includes("pkg:maven/com.lihaoyi/requests@0.9.3?type=jar"),
    `requests missing from ${purls}`,
  );
  assert.ok(
    purls.includes("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86?type=jar"),
    `bcprov missing from ${purls}`,
  );
  assert.ok(
    purls.includes("pkg:maven/com.raquo/laminar_sjs1@17.2.0?type=jar"),
    `laminar missing from ${purls}`,
  );
});

it("scalaCliComponent follows the sbt purl form for every separator", () => {
  const project = { scalaVersion: "3.3.7", platform: "jvm" };
  const explicit = scalaCliComponent(
    {
      group: "com.lihaoyi",
      artifact: "os-lib_3",
      version: "0.11.4",
      cross: "none",
    },
    project,
    "project.scala",
  );
  assert.strictEqual(
    explicit.purl,
    "pkg:maven/com.lihaoyi/os-lib@0.11.4?type=jar",
  );
  assert.deepStrictEqual(explicit.properties, [
    { name: "cdx:scala:compilerVersion", value: "3" },
  ]);
  const fullCross = scalaCliComponent(
    {
      group: "org.typelevel",
      artifact: "kind-projector",
      version: "0.13.3",
      cross: ":::",
    },
    project,
    "project.scala",
  );
  assert.strictEqual(
    fullCross.purl,
    "pkg:maven/org.typelevel/kind-projector_3.3.7@0.13.3?type=jar",
  );
});

it("coordinatesFromCoursierPath reads Windows cache paths", () => {
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "C:\\Users\\u\\AppData\\Local\\Coursier\\cache\\v1\\https\\repo1.maven.org\\maven2\\com\\lihaoyi\\os-lib_3\\0.11.4\\os-lib_3-0.11.4.jar",
    ),
    { group: "com.lihaoyi", name: "os-lib_3", version: "0.11.4" },
  );
});

it("coordinatesFromCoursierPath maps cache jars to coordinates", () => {
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "/home/user/.cache/coursier/v1/https/repo1.maven.org/maven2/org/scala-lang/scala3-compiler_3/3.3.7/scala3-compiler_3-3.3.7.jar",
    ),
    {
      group: "org.scala-lang",
      name: "scala3-compiler_3",
      version: "3.3.7",
    },
  );
  // Unknown repository layouts are skipped rather than guessed
  assert.strictEqual(
    coordinatesFromCoursierPath("/some/unknown/place/lib.jar"),
    null,
  );
});

it("coordinatesFromCoursierPath keeps host directories out of the group", () => {
  const jar = "org/typelevel/cats-kernel_3/2.10.0/cats-kernel_3-2.10.0.jar";
  // A directory of the machine with a repository name, above the cache
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `/builds/releases/alice/app/.cache/coursier/v1/https/repo1.maven.org/maven2/${jar}`,
    ),
    { group: "org.typelevel", name: "cats-kernel_3", version: "2.10.0" },
  );
  // The login name Coursier keeps in the host directory is not a group
  assert.strictEqual(
    coordinatesFromCoursierPath(
      "/c/v1/https/jp_token%40jitpack.io/com/github/acme/privlib/1.4.2/privlib-1.4.2.jar",
    ),
    null,
  );
  // A host that is named like a repository path segment
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "/c/v1/http/maven/releases/com/acme/ledger/1.0/ledger-1.0.jar",
    ),
    { group: "com.acme", name: "ledger", version: "1.0" },
  );
  // A jar outside the cache is skipped, whatever its directories are called
  assert.strictEqual(
    coordinatesFromCoursierPath(
      "/builds/releases/alice/app/lib/acme/ledger/1.0/ledger-1.0.jar",
    ),
    null,
  );
});

it("coordinatesFromCoursierPath reads corporate repositories below the host", () => {
  const cache = "/home/dev/.cache/coursier/v1/https";
  // Artifactory
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/artifactory.corp.internal/artifactory/libs-prod-local/org/apache/maven/resolver/maven-resolver-api/1.9.22/maven-resolver-api-1.9.22.jar`,
    ),
    {
      group: "org.apache.maven.resolver",
      name: "maven-resolver-api",
      version: "1.9.22",
    },
  );
  // Nexus 3
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/nexus.corp/repository/maven-public/com/google/guava/guava/33.0.0-jre/guava-33.0.0-jre.jar`,
    ),
    { group: "com.google.guava", name: "guava", version: "33.0.0-jre" },
  );
  // Nexus 3 with a repository word inside the group path is not a marker
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/nexus.corp/repository/maven-public/com/acme/central/lib/1.0/lib-1.0.jar`,
    ),
    { group: "com.acme.central", name: "lib", version: "1.0" },
  );
  // Nexus 2, with and without the web application path
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/nexus.corp/content/repositories/libs-prod/com/acme/tools/2.0/tools-2.0.jar`,
    ),
    { group: "com.acme", name: "tools", version: "2.0" },
  );
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/nexus.corp/nexus/content/groups/public/com/acme/tools/2.0/tools-2.0.jar`,
    ),
    { group: "com.acme", name: "tools", version: "2.0" },
  );
  // GitHub Packages takes <owner>/<repo> below the host
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      `${cache}/maven.pkg.github.com/acme/repo/com/acme/core/1.0/core-1.0.jar`,
    ),
    { group: "com.acme", name: "core", version: "1.0" },
  );
  // An unknown layout still returns null instead of guessing a group
  assert.strictEqual(
    coordinatesFromCoursierPath(
      `${cache}/downloads.corp.internal/mirror/org/acme/thing/1.0/thing-1.0.jar`,
    ),
    null,
  );
  // The same with Windows separators
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "C:\\Users\\dev\\.cache\\coursier\\v1\\https\\nexus.corp\\repository\\maven-public\\com\\google\\guava\\guava\\33.0.0-jre\\guava-33.0.0-jre.jar",
    ),
    { group: "com.google.guava", name: "guava", version: "33.0.0-jre" },
  );
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "C:\\Users\\dev\\.cache\\coursier\\v1\\https\\maven.pkg.github.com\\acme\\repo\\com\\acme\\core\\1.0\\core-1.0.jar",
    ),
    { group: "com.acme", name: "core", version: "1.0" },
  );
});

it("coordinatesFromCoursierPath keeps the classifier of a classified jar", () => {
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "/home/dev/.cache/coursier/v1/https/repo1.maven.org/maven2/io/netty/netty-transport-native-epoll/4.1.100.Final/netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar",
    ),
    {
      group: "io.netty",
      name: "netty-transport-native-epoll",
      version: "4.1.100.Final",
      classifier: "linux-x86_64",
    },
  );
  // A classified jar of a corporate mirror keeps it as well
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "/home/dev/.cache/coursier/v1/https/artifactory.corp.internal/artifactory/libs-prod-local/com/acme/native/2.0/native-2.0-windows-x86_64.jar",
    ),
    {
      group: "com.acme",
      name: "native",
      version: "2.0",
      classifier: "windows-x86_64",
    },
  );
});

it("coordinatesFromCoursierPath reads the group of a mirror jar from its POM", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-scala-cli-pom-"));
  const previousCache = process.env.COURSIER_CACHE;
  // The POM beside a jar is read only inside the Coursier cache.
  process.env.COURSIER_CACHE = join(root, "v1");
  try {
    // A jar in a cache directory of the given layout, with a POM beside it.
    const cachedJar = (hostPath, pomXml) => {
      const versionDir = join(root, "v1", "https", ...hostPath);
      mkdirSync(versionDir, { recursive: true });
      const name = basename(dirname(versionDir));
      const version = basename(versionDir);
      writeFileSync(join(versionDir, `${name}-${version}.pom`), pomXml);
      return join(versionDir, `${name}-${version}.jar`);
    };
    // A repository of an unknown layout is settled by the POM beside the jar
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(
        cachedJar(
          ["downloads.corp.internal", "mirror", "corp", "acme", "mock", "1.0"],
          "<project><groupId>corp.acme</groupId><artifactId>mock</artifactId><version>1.0</version></project>",
        ),
      ),
      { group: "corp.acme", name: "mock", version: "1.0" },
    );
    // An Artifactory path gives the same coordinates with and without a POM
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(
        cachedJar(
          [
            "artifactory.corp.internal",
            "artifactory",
            "libs-prod-local",
            "org",
            "apache",
            "maven",
            "resolver",
            "maven-resolver-api",
            "1.9.22",
          ],
          "<project><groupId>org.apache.maven.resolver</groupId><artifactId>maven-resolver-api</artifactId><version>1.9.22</version></project>",
        ),
      ),
      {
        group: "org.apache.maven.resolver",
        name: "maven-resolver-api",
        version: "1.9.22",
      },
    );
    // A POM that inherits the group of its parent still settles the jar
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(
        cachedJar(
          ["maven.corp.internal", "repo", "org", "acme", "child", "3.0"],
          "<project><parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>3.0</version></parent><artifactId>child</artifactId></project>",
        ),
      ),
      { group: "org.acme", name: "child", version: "3.0" },
    );
    // A POM that names another artifact is ignored, so the path decides
    const mismatchDir = join(
      root,
      "v1",
      "https",
      "nexus.corp",
      "repository",
      "maven-public",
      "com",
      "acme",
      "renamed",
      "4.0",
    );
    mkdirSync(mismatchDir, { recursive: true });
    writeFileSync(
      join(mismatchDir, "renamed-4.0.pom"),
      "<project><groupId>other.acme</groupId><artifactId>unrelated</artifactId><version>4.0</version></project>",
    );
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(join(mismatchDir, "renamed-4.0.jar")),
      { group: "com.acme", name: "renamed", version: "4.0" },
    );
    // A classified jar takes the classifier from the POM directory layout
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(
        cachedJar(
          [
            "artifactory.corp.internal",
            "artifactory",
            "libs-prod-local",
            "io",
            "netty",
            "netty-transport-native-epoll",
            "4.1.100.Final",
          ],
          "<project><groupId>io.netty</groupId><artifactId>netty-transport-native-epoll</artifactId><version>4.1.100.Final</version></project>",
        ).replace(/\.jar$/, "-linux-x86_64.jar"),
      ),
      {
        group: "io.netty",
        name: "netty-transport-native-epoll",
        version: "4.1.100.Final",
        classifier: "linux-x86_64",
      },
    );
  } finally {
    if (previousCache === undefined) {
      delete process.env.COURSIER_CACHE;
    } else {
      process.env.COURSIER_CACHE = previousCache;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("a declared dependency and its class path jar share one purl", () => {
  // //> using dep org.apache.maven.resolver:maven-resolver-util:1.9.22
  const declared = scalaCliComponent(
    {
      group: "org.apache.maven.resolver",
      artifact: "maven-resolver-util",
      version: "1.9.22",
      cross: "none",
    },
    { scalaVersion: "3.3.7", platform: null, nativeVersion: null },
    "project.scala",
  );
  // The same artifact seen as a class path jar of an Artifactory mirror
  const jar = coordinatesFromCoursierPath(
    "/home/dev/.cache/coursier/v1/https/artifactory.corp.internal/artifactory/libs-prod-local/org/apache/maven/resolver/maven-resolver-util/1.9.22/maven-resolver-util-1.9.22.jar",
  );
  const fromClassPath = completeComponent({
    group: jar.group,
    name: parseScalaArtifact(jar.name).purlName,
    version: jar.version,
  });
  assert.strictEqual(fromClassPath.purl, declared.purl);
  assert.strictEqual(
    declared.purl,
    "pkg:maven/org.apache.maven.resolver/maven-resolver-util@1.9.22?type=jar",
  );
});

it("parseScalaCliDirectives rejects a long unterminated directive line", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-scala-cli-"));
  try {
    const sourceFile = join(dir, "project.scala");
    writeFileSync(
      sourceFile,
      `//> using dep g::a:1.0\n//> using x${" ".repeat(100000)}\r`,
    );
    const directives = parseScalaCliDirectives(sourceFile);
    assert.strictEqual(directives.deps.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parseScalaCliDirectives ignores version directives that are not versions", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-scala-cli-"));
  try {
    const sourceFile = join(dir, "project.scala");
    writeFileSync(
      sourceFile,
      `//> using scala 3.${"1".repeat(100)}\n//> using platform scala-native\n//> using nativeVersion 0.${"1".repeat(100)}\n//> using dep g:::a:1.0\n`,
    );
    const directives = parseScalaCliDirectives(sourceFile);
    assert.strictEqual(directives.scalaVersion, null);
    assert.strictEqual(directives.nativeVersion, null);
    assert.strictEqual(directives.deps.length, 1);
    // Without a version to copy, the full cross dependency keeps its name
    const component = scalaCliComponent(
      directives.deps[0],
      directives,
      sourceFile,
    );
    assert.strictEqual(component.purl, "pkg:maven/g/a@1.0?type=jar");
    assert.strictEqual(component.properties, undefined);
    // A nightly version is still a version
    writeFileSync(
      sourceFile,
      "//> using scala 3.7.3-RC1-bin-20250708-9b1a6b0-NIGHTLY\n//> using nativeVersion 0.5.8\n",
    );
    const nightly = parseScalaCliDirectives(sourceFile);
    assert.strictEqual(
      nightly.scalaVersion,
      "3.7.3-RC1-bin-20250708-9b1a6b0-NIGHTLY",
    );
    assert.strictEqual(nightly.nativeVersion, "0.5.8");
    // The first of an unquoted list loses the comma that separates it
    writeFileSync(sourceFile, "//> using scala 3.3.1, 2.13.12\n");
    assert.strictEqual(
      parseScalaCliDirectives(sourceFile).scalaVersion,
      "3.3.1",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("parseScalaCliDirectives drops the dependency parameters from the version", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-scala-cli-poku-"));
  try {
    const sourceFile = join(dir, "project.scala");
    writeFileSync(
      sourceFile,
      [
        "//> using dep com.acme::billing:1.4.2,url=https://user:secret@host.example/billing.jar",
        '//> using dep "com.acme:ledger:0.9.0,url=https://host.example/l.jar?sig=secret"',
        "//> using dep org.lwjgl:lwjgl:3.3.3,classifier=natives-linux,intransitive",
        "//> using dep com.lihaoyi::pprint:0.8.1,exclude=com.lihaoyi%%fansi",
        "//> using dep org.example:ranged:[1.0,2.0)",
        "",
      ].join("\n"),
    );
    const directives = parseScalaCliDirectives(sourceFile);
    assert.deepStrictEqual(
      directives.deps.map((d) => d.version),
      ["1.4.2", "0.9.0", "3.3.3", "0.8.1", "[1.0,2.0)"],
    );
    const billing = scalaCliComponent(
      directives.deps[0],
      { scalaVersion: "3.3.7", platform: null, nativeVersion: null },
      sourceFile,
    );
    assert.strictEqual(
      billing.purl,
      "pkg:maven/com.acme/billing@1.4.2?type=jar",
    );
    assert.strictEqual(
      billing["bom-ref"],
      "pkg:maven/com.acme/billing@1.4.2?type=jar",
    );
    assert.ok(!JSON.stringify(directives).includes("secret"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("coordinatesFromCoursierPath trusts a POM only when its group is the directory path", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-scala-cli-pomgroup-"));
  const previousCache = process.env.COURSIER_CACHE;
  // The POM beside a jar is read only inside the Coursier cache.
  process.env.COURSIER_CACHE = join(root, "v1");
  try {
    const versionDir = join(
      root,
      "v1",
      "https",
      "nexus.corp",
      "repository",
      "maven-public",
      "com",
      "acme",
      "core",
      "1.0",
    );
    mkdirSync(versionDir, { recursive: true });
    // The POM claims a group the jar is not stored under, so the repository
    // path decides.
    writeFileSync(
      join(versionDir, "core-1.0.pom"),
      "<project><groupId>org.elsewhere</groupId><artifactId>core</artifactId><version>1.0</version></project>",
    );
    assert.deepStrictEqual(
      coordinatesFromCoursierPath(join(versionDir, "core-1.0.jar")),
      { group: "com.acme", name: "core", version: "1.0" },
    );
  } finally {
    if (previousCache === undefined) {
      delete process.env.COURSIER_CACHE;
    } else {
      process.env.COURSIER_CACHE = previousCache;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("coordinatesFromCoursierPath reads a GitHub Packages download made with credentials", () => {
  assert.deepStrictEqual(
    coordinatesFromCoursierPath(
      "/home/dev/.cache/coursier/v1/https/dev@maven.pkg.github.com/acme/repo/com/acme/core/1.0/core-1.0.jar",
    ),
    { group: "com.acme", name: "core", version: "1.0" },
  );
});
