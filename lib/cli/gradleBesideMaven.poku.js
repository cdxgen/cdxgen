// A Gradle build at the root of a tree that also holds an unrelated Maven
// project: the static Gradle sources are used whatever Maven found.

import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { createJavaBom } from "./jvmBom.js";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const actualFs = await import("../core/fs.js");

const POM = `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>sample</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example.dep</groupId>
      <artifactId>shared</artifactId>
      <version>1.0.0</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.example.dep</groupId>
      <artifactId>maven-only</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`;

const CATALOG = `[libraries]
shared = { module = "org.example.dep:shared", version = "1.0.0" }
gradle-only = { module = "org.example.dep:gradle-only", version = "1.0.0" }
`;

const LOCKFILE = `org.example.dep:locked:1.0.0=runtimeClasspath
org.example.dep:shared:1.0.0=runtimeClasspath
empty=
`;

// The main component of the last scan
let mainComponent;

async function scan(files, options = {}, createBom = createJavaBom) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-gradle-maven-"));
  try {
    for (const [name, content] of Object.entries({
      "build.gradle": "plugins { id 'java' }\n",
      "sample/pom.xml": POM,
      ...files,
    })) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), content);
    }
    const { bomJson } = await createBom(root, {
      installDeps: false,
      multiProject: true,
      projectType: ["java"],
      specVersion: 1.6,
      ...options,
    });
    mainComponent = bomJson.metadata.component;
    return bomJson.components;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const names = (components) => components.map((pkg) => pkg.name).sort();

const evidenceFiles = (component) =>
  JSON.stringify([component.properties, component.evidence]);

function assertSharedComponent(components, gradleFile) {
  const shared = components.filter((pkg) => pkg.name === "shared");
  assert.strictEqual(shared.length, 1);
  assert.strictEqual(
    shared[0].purl,
    "pkg:maven/org.example.dep/shared@1.0.0?type=jar",
  );
  assert.ok(evidenceFiles(shared[0]).includes("pom.xml"));
  assert.ok(evidenceFiles(shared[0]).includes(gradleFile));
  return shared[0];
}

await describe("Gradle build beside a Maven project", async () => {
  await it("reads the version catalog without an install", async () => {
    const mavenOnly = await scan({});
    const components = await scan({ "gradle/libs.versions.toml": CATALOG });
    assert.deepStrictEqual(names(components), [
      "gradle-only",
      "maven-only",
      "shared",
    ]);
    const shared = assertSharedComponent(components, "libs.versions.toml");
    assert.strictEqual(
      shared.scope,
      mavenOnly.find((pkg) => pkg.name === "shared").scope,
    );
  });

  await it("names the main component after the root build", async () => {
    const parts = () => (mainComponent.components || []).map((c) => c.name);
    const settings = { "settings.gradle": 'rootProject.name = "shop"\n' };
    const catalog = { "gradle/libs.versions.toml": CATALOG };
    const lockfile = { "gradle.lockfile": LOCKFILE };
    for (const source of [catalog, lockfile, {}]) {
      await scan({ ...settings, ...source });
      assert.strictEqual(mainComponent.name, "shop");
      assert.deepStrictEqual(parts(), ["sample"]);
    }
    await scan({ ...settings, "other/pom.xml": POM.replace("sample", "b") });
    assert.deepStrictEqual(parts().sort(), ["b", "sample"]);
  });

  await it("keeps the Maven project as main component where it is the root or Gradle is not used", async () => {
    await scan({ "pom.xml": POM.replace("sample", "root") });
    assert.strictEqual(mainComponent.name, "root");
    await scan({}, { projectType: ["maven"] });
    assert.strictEqual(mainComponent.name, "sample");
  });

  await it("reads the version catalog when the Gradle run fails", async () => {
    const { createJavaBom: createBom } = await esmock("./jvmBom.js", {
      "../core/fs.js": {
        ...actualFs,
        safeSpawnSync: () => ({ status: 1, stdout: "", stderr: "" }),
      },
    });
    const components = await scan(
      { "gradle/libs.versions.toml": CATALOG },
      { installDeps: true },
      createBom,
    );
    assert.deepStrictEqual(names(components), [
      "gradle-only",
      "maven-only",
      "shared",
    ]);
  });

  await it("prefers the lockfile to the version catalog", async () => {
    const components = await scan({
      "gradle.lockfile": LOCKFILE,
      "gradle/libs.versions.toml": CATALOG,
    });
    assert.deepStrictEqual(names(components), [
      "locked",
      "maven-only",
      "shared",
    ]);
    assertSharedComponent(components, "gradle.lockfile");
  });

  await it("reads the verification metadata when asked to", async () => {
    const components = await scan(
      {
        "gradle/verification-metadata.xml": readFileSync(
          join(
            repoRoot,
            "test/data/gradle-verification/generated/gradle/verification-metadata.xml",
          ),
        ),
      },
      { featureFlags: ["gradle-verification-fallback"] },
    );
    assert.ok(names(components).includes("jackson-databind"));
    assert.ok(names(components).includes("maven-only"));
  });
});
