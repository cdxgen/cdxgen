import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { buildZip } from "../../test/helpers/bundledFixtures.js";
import {
  clearHttpCache,
  clearHttpInterceptor,
  setHttpInterceptor,
} from "../core/httpClient.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../core/packagePolicy.js";
import { resetRunState } from "../core/runState.js";
import { resetHostCircuits } from "../inventory/fetchBatch.js";
import {
  extractJarArchive,
  inferJarCoordinates,
  reportUnconfirmedJars,
  searchUnansweredJars,
} from "./ecosystems.js";
import { inferJarGroup, jarCoordinatesFromLayout } from "./jarGroup.js";

const withParents = (name) =>
  name.split(".").map((_, i, labels) => labels.slice(0, i + 1).join("."));

await it("the group comes from the published list, and the jar has to agree", () => {
  for (const [name, manifest, packageName, expected] of [
    // A module name is not a group.
    [
      "jna",
      { "Automatic-Module-Name": "com.sun.jna" },
      "com.sun.jna",
      "net.java.dev.jna",
    ],
    [
      "opentelemetry-sdk-trace",
      {
        "Bundle-SymbolicName": "opentelemetry-sdk-trace",
        "Automatic-Module-Name": "io.opentelemetry.sdk.trace",
      },
      "io.opentelemetry.sdk.trace",
      "io.opentelemetry",
    ],
    ["hppc", {}, "com.carrotsearch.hppc", "com.carrotsearch"],
    // Two publishers of one name
    ["jackson-databind", {}, "tools.jackson.databind", "tools.jackson.core"],
    [
      "jackson-databind",
      {},
      "com.fasterxml.jackson.databind",
      "com.fasterxml.jackson.core",
    ],
    ["jackson-databind", {}, "", undefined],
    // The name of a public artifact on a jar of somebody else
    ["api-common", {}, "com.example.api", undefined],
    ["hppc", {}, "com.example.hppcopy.tool", undefined],
    ["hppc", {}, "", undefined],
    // All of its family have one publisher.
    [
      "tomcat-i18n-pt-BR",
      { "Implementation-Title": "Apache Tomcat" },
      "",
      "org.apache.tomcat",
    ],
    // <groupId>.<artifactId>, unless many share what is left or nothing is
    // published with such a group
    [
      "a-library",
      { "Bundle-SymbolicName": "io.opentelemetry.a-library;singleton:=true" },
      "",
      "io.opentelemetry",
    ],
    [
      "ws-client",
      { "Bundle-SymbolicName": "com.ibm.ws.appclient.boot.ws-client" },
      "com.ibm.ws.appclient.boot",
      undefined,
    ],
    [
      "a-library",
      { "Bundle-SymbolicName": "io.github.a-library" },
      "",
      undefined,
    ],
    // A new artifact of a group that the manifest states
    [
      "solr-not-listed",
      { "Implementation-Title": "org.apache.solr" },
      "org.apache.solr.client",
      "org.apache.solr",
    ],
    [
      "other-not-listed",
      { "Implementation-Title": "org.apache.solr" },
      "org.apache.solr.client",
      undefined,
    ],
    [
      "solr-not-listed",
      { "Implementation-Title": "org.apache.solr" },
      "com.example.solr",
      undefined,
    ],
    ["__proto__", {}, "a", undefined],
    ["constructor", {}, "a", undefined],
  ]) {
    assert.strictEqual(
      inferJarGroup(name, manifest, packageName ? withParents(packageName) : [])
        .group,
      expected,
      `${name} ${packageName}`,
    );
  }
});

await it("a jar does not take the name of a library copied into it", async () => {
  const jar = buildZip({
    "org/apache/kafka/clients/Client.class": "x",
    "META-INF/maven/commons-net/commons-net/pom.properties":
      "groupId=commons-net\nartifactId=commons-net\nversion=3.13.0\n",
  });
  const { components } = await scan({ "kafka-clients-4.4.0.jar": jar }, () => ({
    status: 404,
  }));
  assert.deepStrictEqual(
    components.map(({ purl, properties }) => [
      purl,
      properties.find(({ name }) => name === "cdx:maven:shadedInto")?.value,
    ]),
    [
      ["pkg:maven/org.apache.kafka/kafka-clients@4.4.0?type=jar", undefined],
      [
        "pkg:maven/commons-net/commons-net@3.13.0?type=jar",
        "kafka-clients-4.4.0.jar",
      ],
    ],
  );
});

await it("the classifier in a file name is kept and tells two answers apart", async () => {
  const jar = buildZip({ "example/Thing.class": "x" });
  const { purls } = await scan({ "thing-1.2-tools.jar": jar }, (url) =>
    url.includes("solrsearch")
      ? {
          body: {
            response: {
              numFound: 2,
              docs: [
                { g: "other.org", a: "thing", v: "2003" },
                { g: "com.example", a: "thing", v: "1.2" },
              ],
            },
          },
        }
      : { status: 404 },
  );
  assert.deepStrictEqual(purls, [
    "pkg:maven/com.example/thing@1.2?classifier=tools&type=jar",
  ]);
});

await it("deps.dev is asked while the search is paused", async () => {
  const jar = buildZip({ "example/Thing.class": "x" });
  const digest = createHash("sha1").update(jar).digest("base64");
  const answerWith =
    (body, status = 200) =>
    (url) =>
      url.includes("api.deps.dev")
        ? { status, body }
        : url.includes("solrsearch")
          ? { status: 429 }
          : { status: 404 };
  const of = (name, version, system = "MAVEN") => ({
    version: { versionKey: { system, name, version } },
  });
  const found = await scan(
    { "thing-1.2-tools.jar": jar },
    answerWith({
      results: [
        of("other.org:thing", "2003"),
        of("com.example:thing", "1.2"),
        of("thing", "1.2", "NPM"),
        of(["com.example"], "1.2"),
        null,
      ],
    }),
    true,
  );
  assert.deepStrictEqual(found.purls, [
    "pkg:maven/com.example/thing@1.2?classifier=tools&type=jar",
  ]);
  assert.strictEqual(
    found.components[0].evidence.identity.methods[0].technique,
    "hash-comparison",
  );
  assert.ok(
    found.asked.includes(
      `https://api.deps.dev/v3/query?hash.type=SHA1&hash.value=${encodeURIComponent(digest)}`,
    ),
  );
  assert.strictEqual(found.notes.length, 0);
  // Two equally good answers, no answer, and a service that is down
  for (const answer of [
    answerWith({
      results: [of("a.org:thing", "1.2"), of("b.org:thing", "1.2")],
    }),
    answerWith({}),
    answerWith({ results: "none" }),
    answerWith({}, 404),
    answerWith({}, 500),
  ]) {
    assert.deepStrictEqual(
      (await scan({ "thing-1.2.jar": jar }, answer, true)).purls,
      ["pkg:generic/thing-1.2.jar"],
    );
  }
});

await it("deps.dev is not asked about jars that may not leave, nor with the lookups off", async () => {
  const internal = buildZip({ "com/acme/Secret.class": "x" });
  const open = buildZip({ "example/Thing.class": "x" });
  const files = { "secret.jar": internal, "thing-1.2.jar": open };
  const toDepsDev = async (options) => {
    const { asked } = await withPackagePolicy(
      createPackagePolicy({ options, env: {} }),
      () =>
        scan(
          files,
          (url) => ({ status: url.includes("solrsearch") ? 429 : 404 }),
          true,
        ),
    );
    return asked
      .filter((url) => url.includes("api.deps.dev"))
      .map((url) => new URL(url).searchParams.get("hash.value"));
  };
  const sha = (jar) => createHash("sha1").update(jar).digest("base64");
  const prefix = { internalPackagePrefix: ["com.acme"] };
  assert.deepStrictEqual(
    (await toDepsDev({})).sort(),
    [sha(internal), sha(open)].sort(),
  );
  assert.deepStrictEqual(await toDepsDev(prefix), [sha(open)]);
  // Trust in the search is not trust in deps.dev.
  assert.deepStrictEqual(
    await toDepsDev({ ...prefix, internalRegistry: "central.sonatype.com" }),
    [sha(open)],
  );
  assert.deepStrictEqual(
    await toDepsDev({ ...prefix, internalPackagePolicy: "strict" }),
    [],
  );
});

await it("a file without a version is named by its product", () => {
  const tomcat = {
    "Implementation-Title": "Apache Tomcat",
    "Implementation-Version": "11.0.30",
  };
  for (const [file, expected] of [
    ["tomcat-jdbc.jar", "org.apache.tomcat/tomcat-jdbc@11.0.30"],
    ["catalina-ant.jar", "org.apache.tomcat/tomcat-catalina-ant@11.0.30"],
    ["bootstrap.jar", undefined],
  ]) {
    const { group, name, version } = inferJarCoordinates(tomcat, file);
    assert.strictEqual(group && `${group}/${name}@${version}`, expected, file);
  }
});

await it("a product that is in the file name is not added to it", () => {
  const { group, name } = inferJarCoordinates(
    {
      "Implementation-Title": "javaagent",
      "Implementation-Version": "2.34.0",
      "Automatic-Module-Name": "io.opentelemetry.javaagent",
    },
    "opentelemetry-javaagent.jar",
    {},
    ["io.opentelemetry.javaagent"],
  );
  assert.strictEqual(
    `${group}/${name}`,
    "io.opentelemetry.javaagent/opentelemetry-javaagent",
  );
});

await it("a version that the manifest contradicts is not trusted", () => {
  const found = (manifest) =>
    inferJarCoordinates(manifest, "ecj-4.41.jar", {}, [
      "org",
      "org.eclipse",
      "org.eclipse.jdt",
    ]);
  const unsure = found({ "Bundle-Version": "3.46.100.v20260826-1225" });
  assert.strictEqual(unsure.group, undefined);
  assert.deepStrictEqual(unsure.listed, ["org.eclipse.jdt"]);
  assert.strictEqual(found({ "Bundle-Version": "4.41.0.v1" }).version, "4.41");
  assert.strictEqual(found({}).group, "org.eclipse.jdt");
});

const SEARCH = "https://central.sonatype.com/";

/** Scan jars with the given answers, and return what was found and asked. */
async function scan(files, respond, again = false, env = {}) {
  const names = [
    "HOME",
    "USERPROFILE",
    "MAVEN_CENTRAL_URL",
    "MAVEN_CENTRAL_MIRROR",
    "FETCH_LICENSE",
    "CDXGEN_RS_DISABLE",
    "CDXGEN_CACHE_DIR",
  ];
  const saved = names.map((name) => process.env[name]);
  const root = mkdtempSync(join(tmpdir(), "cdxgen-jar-online-"));
  const asked = [];
  const notes = [];
  const warn = console.warn;
  console.warn = (text) => notes.push(text);
  try {
    for (const name of names) {
      delete process.env[name];
    }
    process.env.HOME = root;
    process.env.USERPROFILE = root;
    // Bun keeps the home directory it started with.
    process.env.CDXGEN_CACHE_DIR = join(root, "cache");
    // cdxrs opens connections of its own, which no test double answers.
    process.env.CDXGEN_RS_DISABLE = "fetch";
    Object.assign(process.env, env);
    resetRunState();
    resetHostCircuits();
    clearHttpCache();
    setHttpInterceptor(async ({ url }) => {
      asked.push(`${url}`);
      const {
        status = 200,
        headers = {},
        body = "",
      } = respond(`${url}`, asked.length);
      if (status !== 200) {
        throw Object.assign(new Error(`Response code ${status}`), {
          response: { statusCode: status, headers },
          statusCode: status,
        });
      }
      return { statusCode: status, headers, body };
    });
    const read = async () => {
      const found = [];
      for (const [name, content] of Object.entries(files)) {
        const jar = join(root, name);
        mkdirSync(dirname(jar), { recursive: true });
        writeFileSync(jar, content);
        found.push(
          ...(await extractJarArchive(
            jar,
            mkdtempSync(join(root, "extracted-")),
          )),
        );
      }
      return found;
    };
    let found = await read();
    const archives = again ? (await searchUnansweredJars()).size : 0;
    if (archives) {
      found = await read();
    }
    reportUnconfirmedJars();
    return {
      purls: found.map(({ purl }) => purl),
      components: found,
      archives,
      asked,
      notes: notes.filter((text) => text.startsWith("The search of Maven")),
    };
  } finally {
    console.warn = warn;
    clearHttpInterceptor();
    clearHttpCache();
    names.forEach((name, i) => {
      if (saved[i] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = saved[i];
      }
    });
    resetRunState();
    resetHostCircuits();
    rmSync(root, { recursive: true, force: true });
  }
}

const jnaJar = buildZip({ "com/sun/jna/Native.class": "x" });
const jnaSha = createHash("sha1").update(jnaJar).digest("hex");

await it("a likely name is checked in the repository before the search", async () => {
  const confirmed = await scan({ "jna-5.19.1.jar": jnaJar }, () => ({
    body: jnaSha,
  }));
  assert.deepStrictEqual(confirmed.asked, [
    "https://repo1.maven.org/maven2/net/java/dev/jna/jna/5.19.1/jna-5.19.1.jar.sha1",
  ]);
  assert.deepStrictEqual(confirmed.purls, [
    "pkg:maven/net.java.dev.jna/jna@5.19.1?type=jar",
  ]);
  assert.strictEqual(
    confirmed.components[0].evidence.identity.methods[0].technique,
    "hash-comparison",
  );
});

await it("a file published under two versions has the one in its name", async () => {
  const jar = buildZip({ "okio/Okio.class": "x" });
  const sha = createHash("sha1").update(jar).digest("hex");
  const known = {
    numFound: 1,
    docs: [{ g: "com.squareup.okio", a: "okio", v: "3.18.1" }],
  };
  const respond = (published) => (url) => {
    if (url.startsWith(SEARCH)) {
      return { body: { response: known } };
    }
    return published && url.endsWith("/okio/3.18.2/okio-3.18.2.jar.sha1")
      ? { body: published }
      : { status: 404 };
  };
  const scanWith = async (published) =>
    (await scan({ "okio-3.18.2.jar": jar }, respond(published))).purls;
  assert.deepStrictEqual(await scanWith(sha), [
    "pkg:maven/com.squareup.okio/okio@3.18.2?type=jar",
  ]);
  // A file that was renamed keeps the version that its content has.
  for (const other of [undefined, "0".repeat(40)]) {
    assert.deepStrictEqual(await scanWith(other), [
      "pkg:maven/com.squareup.okio/okio@3.18.1?type=jar",
    ]);
  }
});

await it("a file in many archives is asked about once", async () => {
  const jar = buildZip({ "com/example/ledger/core/Main.class": "x" });
  const bundle = buildZip({ "lib/ledger-core-1.0.jar": jar });
  const files = { "a.nar": bundle, "b.nar": bundle, "c.nar": bundle };
  const unknown = await scan(files, () => ({ status: 404 }));
  assert.strictEqual(unknown.asked.length, 1, unknown.asked.join());
  // All the archives with the jar are read again once there is an answer.
  const late = await scan(
    files,
    (url) =>
      url.includes("api.deps.dev")
        ? {
            body: {
              results: [
                {
                  version: {
                    versionKey: {
                      system: "MAVEN",
                      name: "com.example:ledger-core",
                      version: "1.0",
                    },
                  },
                },
              ],
            },
          }
        : { status: 429 },
    true,
  );
  assert.deepStrictEqual(
    late.purls,
    Array(3).fill("pkg:maven/com.example/ledger-core@1.0?type=jar"),
  );
  assert.strictEqual(late.archives, 3);
});

await it("names that only the jar suggests are not sent to the repository", async () => {
  const jar = buildZip({ "com/example/ledger/core/Main.class": "x" });
  const { purls, asked } = await scan({ "ledger-core-1.0.jar": jar }, () => ({
    status: 404,
  }));
  assert.ok(
    asked.every((url) => url.startsWith(SEARCH)),
    asked.join(),
  );
  assert.deepStrictEqual(purls, ["pkg:generic/ledger-core-1.0.jar"]);
});

await it("a jar that was built again keeps a low confidence in every copy", async () => {
  const jar = buildZip({ "com/example/ledger/core/Main.class": "x" });
  const { components } = await scan(
    { "a/ledger-core-1.0.jar": jar, "b/ledger-core-1.0.jar": jar },
    (url) =>
      url.includes("/com/example/ledger-core/1.0/")
        ? { body: "0".repeat(40) }
        : { status: 404 },
    false,
    { FETCH_LICENSE: "true" },
  );
  assert.deepStrictEqual(
    components.map(({ purl, evidence }) => [
      purl,
      evidence.identity.confidence,
      evidence.identity.methods[0].technique,
    ]),
    Array(2).fill([
      "pkg:maven/com.example/ledger-core@1.0?type=jar",
      0.3,
      "filename",
    ]),
  );
});

await it("a throttled search is not asked again, and the reader is told once", async () => {
  const files = {
    "jna-5.19.1.jar": jnaJar,
    "first-1.0.jar": buildZip({ "a/First.class": "1" }),
    "second-1.0.jar": buildZip({ "b/Second.class": "2" }),
  };
  const { purls, asked, notes } = await scan(
    files,
    (url) =>
      url.startsWith(SEARCH)
        ? { status: 404, headers: { "retry-after": "2684" } }
        : { status: 404 },
    true,
  );
  assert.strictEqual(asked.filter((url) => url.startsWith(SEARCH)).length, 1);
  assert.deepStrictEqual(purls, [
    "pkg:maven/net.java.dev.jna/jna@5.19.1?type=jar",
    "pkg:generic/first-1.0.jar",
    "pkg:generic/second-1.0.jar",
  ]);
  assert.strictEqual(notes.length, 1);
  assert.match(
    notes[0],
    /3 archives: 1 have a likely name, and 2 are listed as files/,
  );
});

await it("a short pause is waited for, and the open jars are asked again once", async () => {
  let searches = 0;
  const started = Date.now();
  const { purls, notes } = await scan(
    { "first-1.0.jar": buildZip({ "a/First.class": "1" }) },
    (url) => {
      if (!url.startsWith(SEARCH)) {
        return { status: 404 };
      }
      searches++;
      return searches === 1
        ? { status: 404, headers: { "retry-after": "1" } }
        : {
            headers: { "content-type": "application/json" },
            body: {
              response: {
                numFound: 1,
                docs: [{ g: "org.one", a: "first", v: "1.0" }],
              },
            },
          };
    },
    true,
  );
  assert.strictEqual(searches, 2);
  assert.ok(Date.now() - started >= 900);
  assert.deepStrictEqual(purls, ["pkg:maven/org.one/first@1.0?type=jar"]);
  assert.deepStrictEqual(notes, []);
});

await it("a directory with the layout of a Maven repository names a jar", () => {
  const JARS = "/tmp/x/usr/share/logstash/vendor/jar-dependencies";
  for (const [path, manifest, packageName, expected] of [
    // Published by this group
    [
      `${JARS}/org/apache/derby/derby/10.15.2.1/derby-10.15.2.1.jar`,
      {},
      undefined,
      "org.apache.derby/derby@10.15.2.1",
    ],
    // The classes of the jar show where the group begins.
    [
      `${JARS}/org/logstash/beats/logstash-input-beats/7.0.15/logstash-input-beats-7.0.15.jar`,
      {},
      "org.logstash.beats",
      "org.logstash.beats/logstash-input-beats@7.0.15",
    ],
    [
      `${JARS}/org/acme/tool/2.0/tool-2.0-data.jar`,
      { "Automatic-Module-Name": "org.acme.tool" },
      undefined,
      "org.acme/tool@2.0",
    ],
    // The group begins right below this directory.
    [
      `${JARS}/co/elastic/logstash/input/logstash-input-x/2.0.2/logstash-input-x-2.0.2.jar`,
      {},
      "org.logstash.input",
      "co.elastic.logstash.input/logstash-input-x@2.0.2",
    ],
    // Nothing shows it, or the folders and the file do not agree.
    ["/opt/jars/nu/foo/jing2/1.0/jing2-1.0.jar", {}, "com.other", undefined],
    ["/opt/jars/foo/foo/1.0/foo-1.0.jar", {}, "org.foo", undefined],
    [`${JARS}/org/acme/tool/2.0/tool-2.1.jar`, {}, "org.acme", undefined],
    [`${JARS}/org/acme/tool/2.0/other-2.0.jar`, {}, "org.acme", undefined],
    ["/org/acme/tool/lib/tool-lib.jar", {}, "org.acme", undefined],
    ["tool-2.0.jar", {}, "org.acme", undefined],
  ]) {
    const found = jarCoordinatesFromLayout(
      path,
      manifest,
      packageName ? withParents(packageName) : [],
    );
    assert.strictEqual(
      found && `${found.group}/${found.name}@${found.version}`,
      expected,
      path,
    );
  }
});
