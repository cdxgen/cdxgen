import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, it } from "poku";

import { buildZip } from "../../test/helpers/bundledFixtures.js";
import { createJarBom } from "../cli/jvmBom.js";
import {
  isHostCircuitOpen,
  resetHostCircuits,
} from "../inventory/fetchBatch.js";
import {
  inferJarCoordinates,
  statedJarCoordinates,
  versionOfFileName,
} from "./ecosystems.js";

// The manifests and file names are those of the libraries in Keycloak 26, which
// carry no Maven descriptor.

const root = mkdtempSync(join(tmpdir(), "cdxgen-jar-stated-"));
const app = join(root, "app");
const main = join(app, "lib", "main");
mkdirSync(main, { recursive: true });
mkdirSync(join(app, "quarkus"));
writeFileSync(join(app, "quarkus", "quarkus-application.dat"), "");

const purlOf = (found) =>
  found &&
  `${found.group}/${found.name}@${found.version}${found.classifier ? `:${found.classifier}` : ""}`;

function writeJar(path, manifest = {}) {
  const lines = Object.entries({ "Manifest-Version": "1.0", ...manifest });
  writeFileSync(
    path,
    buildZip({
      "META-INF/MANIFEST.MF": lines
        .map((line) => `${line.join(": ")}\n`)
        .join(""),
      "org/ex/Thing.class": "x",
    }),
  );
  return path;
}

async function scan(jar, get) {
  const { extractJarArchive } = await esmock(
    "./ecosystems.js",
    {},
    {
      "../core/activity.js": {
        ...(await import("../core/activity.js")),
        cdxgenAgent: { get },
      },
      "../inventory/fetchBatch.js": {
        ...(await import("../inventory/fetchBatch.js")),
      },
    },
  );
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-stated-x-"));
  try {
    return await extractJarArchive(jar, tempDir);
  } finally {
    rmSync(tempDir, { force: true, recursive: true });
  }
}

const srcFile = (component) =>
  component.properties.find((p) => p.name === "internal:SrcFile").value;

await it("a library of a Quarkus application is named by its file", () => {
  for (const [file, expected, manifest] of [
    ["com.h2database.h2-2.5.252", "com.h2database/h2@2.5.252"],
    [
      "com.webauthn4j.webauthn4j-core-0.30.3.RELEASE",
      "com.webauthn4j/webauthn4j-core@0.30.3.RELEASE",
    ],
    [
      "io.opentelemetry.instrumentation.opentelemetry-apache-httpclient-4.3-2.28.1-alpha",
      "io.opentelemetry.instrumentation/opentelemetry-apache-httpclient-4.3@2.28.1-alpha",
    ],
    [
      "org.osgi.org.osgi.util.function-1.0.0",
      "org.osgi/org.osgi.util.function@1.0.0",
    ],
    ["org.osgi.osgi.annotation-8.1.0", "org.osgi/osgi.annotation@8.1.0"],
    ["org.apache.kafka.kafka_2.13-4.0.0", "org.apache.kafka/kafka_2.13@4.0.0"],
    [
      "org.wildfly.common.wildfly-common-1.5.4.Final-format-001",
      "org.wildfly.common/wildfly-common@1.5.4.Final-format-001",
      { "Implementation-Version": "1.5.4.Final-format-001" },
    ],
    ["org.wildfly.common.wildfly-common-1.5.4.Final-format-001", undefined],
    [
      "io.netty.netty-epoll-4.1.137.Final-linux-x86_64",
      "io.netty/netty-epoll@4.1.137.Final:linux-x86_64",
      { "Implementation-Version": "4.1.137.Final" },
    ],
    ["generated-bytecode", undefined],
  ]) {
    assert.strictEqual(
      purlOf(statedJarCoordinates(manifest || {}, join(main, `${file}.jar`))),
      expected,
      file,
    );
  }
  // Elsewhere the name can be that of the artifact org.osgi.util.function.
  assert.strictEqual(
    statedJarCoordinates({}, join(root, "org.osgi.util.function-1.0.0.jar")),
    undefined,
  );
  assert.strictEqual(
    purlOf(
      statedJarCoordinates(
        {
          "Implementation-Title": "io.micrometer#micrometer-core;1.17.1",
        },
        join(root, "micrometer-core-1.17.1.jar"),
      ),
    ),
    "io.micrometer/micrometer-core@1.17.1",
  );
});

await it("a title with the name of a Gradle project gives way to the file name", () => {
  for (const [file, title, expected] of [
    // The titles of the jars that Elasticsearch publishes
    [
      "elasticsearch-9.6.0",
      "org.elasticsearch#server;9.6.0",
      "org.elasticsearch/elasticsearch@9.6.0",
    ],
    [
      "elasticsearch-rest-client-9.6.0",
      "org.elasticsearch.client#rest;9.6.0",
      "org.elasticsearch.client/elasticsearch-rest-client@9.6.0",
    ],
    [
      "x-pack-core-9.6.0",
      "org.elasticsearch.plugin#core;9.6.0",
      "org.elasticsearch.plugin/x-pack-core@9.6.0",
    ],
    // Quarkus puts the group before the name.
    ["org.ex.published-1.0", "org.ex#project;1.0", "org.ex/published@1.0"],
    ["org.ex.project-1.0", "org.ex#project;1.0", "org.ex/project@1.0"],
    // A published name holds for a renamed file, another one does not.
    [
      "metrics-1.17.1",
      "io.micrometer#micrometer-core;1.17.1",
      "io.micrometer/micrometer-core@1.17.1",
    ],
    [
      "metrics",
      "io.micrometer#micrometer-core;1.17.1",
      "io.micrometer/micrometer-core@1.17.1",
    ],
    ["project", "org.ex#project;1.0", "org.ex/project@1.0"],
    ["renamed", "org.ex#project;1.0", undefined],
  ]) {
    assert.strictEqual(
      purlOf(
        statedJarCoordinates(
          { "Implementation-Title": title },
          join(root, `${file}.jar`),
        ),
      ),
      expected,
      file,
    );
  }
});

await it("the version in a file name keeps its qualifiers", () => {
  for (const [file, name, version, manifest] of [
    ["guava-33.0.0-jre", "guava", "33.0.0-jre"],
    ["thing-1.0-rc1", "thing", "1.0-rc1"],
    ["thing-1.0-beta-2", "thing", "1.0-beta-2"],
    ["thing-1.0-20240102.030405-6", "thing", "1.0-20240102.030405-6"],
    ["api-1.62.0-alpha", "api", "1.62.0-alpha", "1.62.0.alpha"],
    ["epoll-4.1.137-linux-x86_64", "epoll", "4.1.137", "4.1.137"],
  ]) {
    const found = inferJarCoordinates(
      manifest ? { "Bundle-Version": manifest } : {},
      `${file}.jar`,
    );
    assert.deepStrictEqual([found.name, found.version], [name, version]);
  }
});

await it("a file name made to look like a version is read quickly", () => {
  const started = performance.now();
  for (const name of [
    `a-0-m${"0".repeat(200)}!`,
    `a${"-0-m0".repeat(50)}!`,
    `a-0-m${"-20240102.030405-1".repeat(12)}!`,
  ]) {
    assert.strictEqual(versionOfFileName(name), undefined);
  }
  assert.ok(performance.now() - started < 1000);
  assert.strictEqual(versionOfFileName("a-1.0-rc-1.2"), "1.0-rc-1.2");
  assert.strictEqual(
    versionOfFileName("a-1.0-20240102.030405-6"),
    "1.0-20240102.030405-6",
  );
});

await it("what an archive states needs no lookup, and other answers are checked", async () => {
  const savedHome = [process.env.HOME, process.env.USERPROFILE];
  process.env.HOME = join(root, "home");
  process.env.USERPROFILE = process.env.HOME;
  resetHostCircuits();
  try {
    const asked = [];
    const answer = (url) => {
      asked.push(url);
      return Promise.resolve({
        body: {
          response: {
            numFound: 1,
            docs: [{ g: "org.copy", a: "copy", v: "1.0.copied" }],
          },
        },
      });
    };
    const stated = writeJar(join(main, "com.h2database.h2-2.5.252.jar"));
    const [h2] = await scan(stated, answer);
    assert.strictEqual(h2.purl, "pkg:maven/com.h2database/h2@2.5.252?type=jar");
    assert.strictEqual(h2.evidence.identity.confidence, 0.5);
    assert.strictEqual(srcFile(h2), stated);
    assert.deepStrictEqual(asked, []);

    // The same bytes published again with another version are another package.
    const [plain] = await scan(
      writeJar(join(root, "unknown-1.0.jar"), { "X-Case": "copied" }),
      answer,
    );
    assert.strictEqual(asked.length, 1);
    assert.strictEqual(plain.type, "file");
    assert.strictEqual(plain.purl, "pkg:generic/unknown-1.0.jar");
    assert.strictEqual(plain.hashes.length, 3);

    // A search that does not answer in time pauses the host with a warning.
    const [late] = await scan(
      writeJar(join(root, "late-thing-1.0.jar"), {
        "Bundle-SymbolicName": "io.opentelemetry.late-thing",
      }),
      () =>
        Promise.reject(
          Object.assign(new Error("Timeout awaiting 'response' for 1000ms"), {
            name: "TimeoutError",
          }),
        ),
    );
    assert.strictEqual(
      late.purl,
      "pkg:maven/io.opentelemetry/late-thing@1.0?type=jar",
    );
    assert.strictEqual(late.evidence.identity.confidence, 0.3);
    assert.ok(isHostCircuitOpen("central.sonatype.com"));
  } finally {
    resetHostCircuits();
    [process.env.HOME, process.env.USERPROFILE] = savedHome;
  }
});

await it("the answer that agrees with the file name is chosen among several", async () => {
  const savedHome = [process.env.HOME, process.env.USERPROFILE];
  process.env.HOME = join(root, "home");
  process.env.USERPROFILE = process.env.HOME;
  resetHostCircuits();
  const doc = (coordinates) => {
    const [g, a, v] = coordinates.split(":");
    return { g, a, v };
  };
  // The answers for these files in January 2027.
  const groovy = [
    "org.codehaus.groovy:groovy-all:2.4.21",
    "org.codehaus.groovy:groovy-all:2.4.2",
  ];
  const ecjManifest = {
    "Bundle-SymbolicName": "org.eclipse.jdt.core.compiler.batch",
    "Bundle-Version": "3.46.100.v20260826-1225",
  };
  try {
    for (const [file, docs, expected, manifest, numFound] of [
      ["groovy-all-2.4.21", groovy, "org.codehaus.groovy/groovy-all@2.4.21"],
      [
        "relaxngDatatype-20020414",
        [
          "activesoap:relaxngDatatype:20050407",
          "relaxngDatatype:relaxngDatatype:20020414",
          "activemq:relaxngDatatype:20050407",
        ],
        "relaxngDatatype/relaxngDatatype@20020414",
      ],
      [
        "ecj-4.41",
        ["org.eclipse.jdt:ecj:3.46.100"],
        "org.eclipse.jdt/ecj@3.46.100",
        ecjManifest,
      ],
      // Nothing tells which of two publishers the file came from, and an answer
      // that was cut off may miss the right one.
      ["same-1.0", ["org.one:same:1.0", "org.two:same:1.0"], undefined],
      ["groovy-all-2.4.21", groovy, undefined, undefined, 30],
      ["unversioned", groovy, undefined],
    ]) {
      const [found] = await scan(
        writeJar(join(root, `${file}.jar`), {
          "X-Case": `${file} ${numFound}`,
          ...manifest,
        }),
        async () => ({
          body: {
            response: {
              numFound: numFound ?? docs.length,
              docs: docs.map(doc),
            },
          },
        }),
      );
      const isFromSearch =
        found.evidence.identity.methods?.[0].technique === "hash-comparison";
      assert.strictEqual(
        isFromSearch ? found.purl : undefined,
        expected && `pkg:maven/${expected}?type=jar`,
        file,
      );
    }
  } finally {
    resetHostCircuits();
    [process.env.HOME, process.env.USERPROFILE] = savedHome;
  }
});

await it("Groovy has the group of its version without a lookup", () => {
  for (const [version, group] of [
    ["2.4.21", "org.codehaus.groovy"],
    ["3.0.25", "org.codehaus.groovy"],
    ["4.0.28", "org.apache.groovy"],
  ]) {
    const found = inferJarCoordinates(
      { "Implementation-Version": version },
      `groovy-all-${version}.jar`,
    );
    assert.strictEqual(purlOf(found), `${group}/groovy-all@${version}`);
  }
});

await it("an archive below two scanned paths is read for the inner one", async () => {
  const top = join(root, "top");
  const inner = join(top, "usr", "share");
  mkdirSync(inner, { recursive: true });
  const title = (name) => ({
    "Implementation-Title": `org.ex#${name};1.0`,
  });
  writeJar(join(top, "outer-1.0.jar"), title("outer"));
  writeJar(join(inner, "inner-1.0.jar"), title("inner"));
  const names = async (path) => {
    const { bomJson } = await createJarBom(path, {
      multiProject: true,
      projectType: ["jar"],
      scanPaths: [top, inner],
    });
    return bomJson.components.map((component) => component.name);
  };
  assert.deepStrictEqual(await names(top), ["outer"]);
  assert.deepStrictEqual(await names(inner), ["inner"]);
});

rmSync(root, { force: true, recursive: true });
