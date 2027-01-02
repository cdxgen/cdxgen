import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, it } from "poku";

import { buildZip } from "../../test/helpers/bundledFixtures.js";
import { openHostCircuit, resetHostCircuits } from "../inventory/fetchBatch.js";
import { extractJarArchive } from "./ecosystems.js";

const root = mkdtempSync(join(tmpdir(), "cdxgen-nested-archives-"));
// No jar here is on Maven Central, and the search is not to be asked.
openHostCircuit("central.sonatype.com", { quiet: true, cause: "is not used" });

const pom = (artifactId) => ({
  [`META-INF/maven/org.ex/${artifactId}/pom.properties`]: `groupId=org.ex\nartifactId=${artifactId}\nversion=1.0\n`,
});
const jar = (artifactId, files = {}) =>
  buildZip({ ...pom(artifactId), "org/ex/Thing.class": "x", ...files });
const manifest = (text = "") => ({
  "META-INF/MANIFEST.MF": `Manifest-Version: 1.0\n${text}`,
});

/** List what is found in an archive, as `name location`. */
async function scan(fileName, content) {
  const file = join(root, fileName);
  writeFileSync(file, content);
  const tempDir = mkdtempSync(join(root, "extract-"));
  try {
    const packages = await extractJarArchive(file, tempDir);
    return packages
      .map(({ purl, properties }) => {
        const location = properties.find((p) => p.name === "internal:SrcFile");
        return `${purl} ${location.value.replace(file, "")}`;
      })
      .sort();
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
}

await it("a war names itself and every jar in it", async () => {
  const launcher = jar("launcher", pom("shaded"));
  assert.deepStrictEqual(
    await scan(
      "app.war",
      buildZip({
        ...pom("app"),
        ...manifest("Implementation-Title: App\n"),
        "WEB-INF/lib/library-1.0.jar": jar("library"),
        "executable/launcher.jar": launcher,
        "META-INF/plugins/plugin.hpi": jar("plugin", {
          "WEB-INF/lib/of-plugin.jar": jar("of-plugin"),
        }),
      }),
    ),
    [
      "pkg:maven/org.ex/app@1.0?type=war ",
      "pkg:maven/org.ex/launcher@1.0?type=jar !/executable/launcher.jar",
      "pkg:maven/org.ex/library@1.0?type=jar !/WEB-INF/lib/library-1.0.jar",
      "pkg:maven/org.ex/of-plugin@1.0?type=jar !/META-INF/plugins/plugin.hpi!/WEB-INF/lib/of-plugin.jar",
      "pkg:maven/org.ex/plugin@1.0?type=jar !/META-INF/plugins/plugin.hpi",
      "pkg:maven/org.ex/shaded@1.0?type=jar !/executable/launcher.jar",
    ],
  );
});

await it("the bundles of NiFi and Karaf and an ear name what they hold", async () => {
  const bundled = "META-INF/bundled-dependencies/library-1.0.jar";
  const nar = {
    ...manifest("Nar-Group: org.ex\nNar-Id: a-nar\nNar-Version: 1.0\n"),
    [bundled]: jar("library"),
  };
  const library = "pkg:maven/org.ex/library@1.0?type=jar";
  assert.deepStrictEqual(await scan("a-nar-1.0.nar", buildZip(nar)), [
    "pkg:maven/org.ex/a-nar@1.0?type=nar ",
    `${library} !/${bundled}`,
  ]);
  assert.deepStrictEqual(
    await scan("b.nar", buildZip({ [bundled]: jar("library") })),
    [`${library} !/${bundled}`],
  );
  const inner = "repository/org/ex/library/1.0/library-1.0.jar";
  for (const type of ["kar", "ear"]) {
    assert.deepStrictEqual(
      await scan(
        `b.${type}`,
        buildZip({
          ...pom("b"),
          [inner]: jar("library"),
          "web.war": buildZip(pom("web")),
        }),
      ),
      [
        `pkg:maven/org.ex/b@1.0?type=${type} `,
        `${library} !/${inner}`,
        "pkg:maven/org.ex/web@1.0?type=war !/web.war",
      ],
    );
  }
});

await it("an application without a descriptor is not named by its file", async () => {
  const files = {
    ...manifest("Implementation-Title: App\nImplementation-Version: 2.0\n"),
    "BOOT-INF/lib/library-1.0.jar": jar("library"),
  };
  const expected =
    "pkg:maven/org.ex/library@1.0?type=jar !/BOOT-INF/lib/library-1.0.jar";
  assert.deepStrictEqual(await scan("app-2.0.jar", buildZip(files)), [
    expected,
  ]);
  assert.deepStrictEqual(
    await scan("boot-1.0.jar", buildZip({ ...files, ...pom("boot") })),
    ["pkg:maven/org.ex/boot@1.0?type=jar ", expected],
  );
});

await it("a jar with other jars is still a library of its own", async () => {
  assert.deepStrictEqual(
    await scan(
      "a-bundle-1.0.jar",
      buildZip({
        ...manifest("Bundle-SymbolicName: io.micrometer.a-bundle\n"),
        "lib/other-lib-3.0.jar": buildZip({
          ...manifest("Bundle-SymbolicName: io.opentelemetry.other-lib\n"),
          "org/other/Thing.class": "x",
        }),
        "fixtures/sample.jar": buildZip(
          manifest("Implementation-Version: 1.0\n"),
        ),
      }),
    ),
    [
      // Only the file is known.
      "pkg:generic/sample.jar !/fixtures/sample.jar",
      "pkg:maven/io.micrometer/a-bundle@1.0?type=jar ",
      "pkg:maven/io.opentelemetry/other-lib@3.0?type=jar !/lib/other-lib-3.0.jar",
    ],
  );
});

await it("archives are read three levels deep", async () => {
  let content = jar("level5");
  for (let level = 4; level > 0; level--) {
    content = jar(`level${level}`, { [`level${level + 1}.jar`]: content });
  }
  const found = await scan("level0.war", jar("level0", { "l1.jar": content }));
  assert.deepStrictEqual(
    found.map((line) => line.split(" ")[0]),
    [0, 1, 2, 3].map(
      (level) =>
        `pkg:maven/org.ex/level${level}@1.0?type=${level ? "jar" : "war"}`,
    ),
  );
});

await it("an entry that leads out of the archive is not written", async () => {
  const found = await scan(
    "evil.war",
    jar("evil", {
      "good.jar": jar("good"),
      "bad.jar": jar("bad", { "../../escaped.jar": jar("escaped") }),
    }),
  );
  assert.deepStrictEqual(
    found.map((line) => line.split(" ")[0]),
    [
      "pkg:maven/org.ex/evil@1.0?type=war",
      "pkg:maven/org.ex/good@1.0?type=jar",
    ],
  );
  assert.ok(!existsSync(join(root, "escaped.jar")));
});

await it("nested archives share the size limit of the outer one", async () => {
  // The last entry of large.jar declares 2 GB, more than a small archive may
  // unpack to.
  const large = jar("large", { "META-INF/a.txt": "" });
  const at = large.lastIndexOf(Buffer.from("PK\u0001\u0002", "latin1"));
  large.writeUInt32LE(0x7fffffff, at + 24);
  const found = await scan(
    "limit.war",
    jar("limit", { "large.jar": large, "small.jar": jar("small") }),
  );
  assert.deepStrictEqual(
    found.map((line) => line.split(" ")[0]),
    [
      "pkg:maven/org.ex/limit@1.0?type=war",
      "pkg:maven/org.ex/small@1.0?type=jar",
    ],
  );
});

resetHostCircuits();
rmSync(root, { force: true, recursive: true });
