// biome-ignore-all lint/suspicious/noTemplateCurlyInString: Maven expands ${name} in the output path
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

const actualFs = await import("../core/fs.js");
const actualLedger = await import("../core/buildLedger.js");

const POM =
  "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>app</artifactId><version>1.0.0</version></project>";

const TREE = JSON.stringify({
  groupId: "org.example",
  artifactId: "app",
  version: "1.0.0",
  type: "jar",
  children: [
    {
      groupId: "org.springframework",
      artifactId: "spring-web",
      version: "5.3.0",
      type: "jar",
      scope: "compile",
    },
  ],
});

/**
 * Scan a Maven project with a stand-in for Maven that succeeds.
 *
 * @param {string} stdout What Maven prints
 * @returns {Promise<{degradations: Object[], names: string[]}>}
 */
async function scan(stdout) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-partial-tree-"));
  const degradations = [];
  try {
    writeFileSync(join(root, "pom.xml"), POM);
    const { createJavaBom } = await esmock("./jvmBom.js", {
      "../core/fs.js": {
        ...actualFs,
        safeSpawnSync: (_command, args) => {
          const output = args.find((arg) => arg.startsWith("-DoutputFile="));
          if (output) {
            writeFileSync(
              output
                .slice("-DoutputFile=".length)
                .replaceAll("${project.groupId}", "org.example")
                .replaceAll("${project.artifactId}", "app"),
              TREE,
            );
          }
          return { status: 0, stdout, stderr: "" };
        },
      },
      "../core/buildLedger.js": {
        ...actualLedger,
        recordDegradation: (id, fields) => degradations.push({ id, ...fields }),
      },
    });
    const { bomJson } = await createJavaBom(root, {
      installDeps: true,
      multiProject: true,
      projectType: ["java"],
      specVersion: 1.6,
    });
    return { degradations, names: bomJson.components.map((c) => c.name) };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

await describe("Maven tree with unusable POMs", async () => {
  await it("records what is missing although Maven succeeds", async () => {
    const { degradations, names } = await scan(
      "[WARNING] The POM for org.springframework:spring-web:jar:5.3.0 is missing, no dependency information available\n",
    );
    assert.deepStrictEqual(names, ["spring-web"]);
    assert.deepStrictEqual(
      degradations.map((d) => d.id),
      ["jvm.maven.partial-tree"],
    );
    assert.strictEqual(degradations[0].impact, "transitive-deps");
    assert.ok(
      degradations[0].detail.includes("org.springframework:spring-web:5.3.0"),
    );
  });

  await it("records nothing for a complete tree or the POM of a plugin", async () => {
    for (const stdout of [
      "[INFO] BUILD SUCCESS\n",
      "[WARNING] The POM for org.apache.maven.plugins:maven-clean-plugin:jar:3.5.0 is missing, no dependency information available\n",
    ]) {
      const { degradations } = await scan(stdout);
      assert.deepStrictEqual(degradations, []);
    }
  });
});
