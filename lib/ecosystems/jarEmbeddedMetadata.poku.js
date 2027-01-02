import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { renderCycloneDx20 } from "../inventory/cyclonedx20.js";
import { extractJarArchive } from "./ecosystems.js";

// The jars are built in the test from small files, as stored zip archives,
// and carry their own Maven descriptor and manifest: the data the jar scan
// is expected to read locally. Jar identification reads HOME, which is
// process-wide, so this file holds sequential tests.

/** CRC-32 for zip entries. */
const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = -1;
  for (const byte of buf) {
    c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  }
  return (c ^ -1) >>> 0;
}

/**
 * Build a stored zip archive from the given entries. `repeated` names entries
 * that get that many further central directory records pointing at their data.
 */
function buildZip(out, files, repeated = {}) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBuf = Buffer.from(name, "utf-8");
    const data = Buffer.from(content, "utf-8");
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    chunks.push(local, nameBuf, data);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(data.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBuf.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(Buffer.concat([entry, nameBuf]));
    for (let i = 0; i < (repeated[name] ?? 0); i++) {
      const copyName = Buffer.from(`${i}/${name}`, "utf-8");
      const copy = Buffer.from(entry);
      copy.writeUInt16LE(copyName.length, 28);
      central.push(Buffer.concat([copy, copyName]));
    }
    offset += 30 + nameBuf.length + data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length, 8);
  end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  writeFileSync(out, Buffer.concat([...chunks, centralBuf, end]));
}

const POM = (artifactId, { licence = true, description = true } = {}) =>
  `<project><modelVersion>4.0.0</modelVersion><groupId>com.ex</groupId><artifactId>${artifactId}</artifactId><version>1.2.3</version>${
    description ? `<description>The ${artifactId} library</description>` : ""
  }<organization><name>Acme Ltd</name></organization>${
    licence
      ? "<licenses><license><name>Apache License, Version 2.0</name></license></licenses>"
      : ""
  }</project>`;

const PROPERTIES = (artifactId, group = "com.ex", version = "1.2.3") =>
  `groupId=${group}\nartifactId=${artifactId}\nversion=${version}\n`;

function writeJar(
  jarPath,
  {
    artifactId = "acme-embedded",
    pom,
    bundleLicense,
    shaded = [],
    extra = {},
    repeated = {},
    embeddedSbom,
    withoutDescriptor = false,
  } = {},
) {
  const files = {
    "org/ex/Lib.class": "not really a class",
    [`META-INF/maven/com.ex/${artifactId}/pom.properties`]:
      PROPERTIES(artifactId),
    [`META-INF/maven/com.ex/${artifactId}/pom.xml`]: pom ?? POM(artifactId),
  };
  if (withoutDescriptor) {
    delete files[`META-INF/maven/com.ex/${artifactId}/pom.properties`];
    delete files[`META-INF/maven/com.ex/${artifactId}/pom.xml`];
  }
  for (const dep of shaded) {
    files[`META-INF/maven/${dep.groupPath}/${dep.artifactId}/pom.properties`] =
      PROPERTIES(dep.artifactId, dep.group, dep.version);
    files[`META-INF/maven/${dep.groupPath}/${dep.artifactId}/pom.xml`] =
      dep.pom;
  }
  Object.assign(files, extra);
  if (embeddedSbom) {
    files["META-INF/sbom/dependency.cdx.json"] = JSON.stringify(embeddedSbom);
  }
  const manifest = ["Manifest-Version: 1.0"];
  if (bundleLicense) {
    manifest.push(`Bundle-License: ${bundleLicense}`);
  }
  files["META-INF/MANIFEST.MF"] = `${manifest.join("\n")}\n`;
  for (const name of Object.keys(repeated)) {
    files[name] = "0".repeat(1024 * 1024);
  }
  buildZip(jarPath, files, repeated);
}

const ENV_NAMES = ["HOME", "USERPROFILE", "FETCH_LICENSE", "MAVEN_CACHE_DIR"];

// Notes of the last scan, kept because each scan resets the state of the run.
let scanNotes = [];

async function scanJar(options) {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  const root = mkdtempSync(join(tmpdir(), "cdxgen-jar-embedded-"));
  try {
    for (const name of ENV_NAMES) {
      delete process.env[name];
    }
    process.env.HOME = join(root, "home");
    process.env.USERPROFILE = process.env.HOME;
    mkdirSync(process.env.HOME, { recursive: true });
    resetRunState();
    const jarFile = join(root, options.fileName ?? "acme-embedded-1.2.3.jar");
    writeJar(jarFile, options);
    const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-jar-extract-"));
    try {
      return await extractJarArchive(jarFile, tempDir);
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
    scanNotes = getNotes();
    resetRunState();
    rmSync(root, { force: true, recursive: true });
  }
}

await it("the jar scan reads the metadata and licence the jar carries", async () => {
  const pkgList = await scanJar({});
  // Positive control: the jar produced a component.
  assert.equal(pkgList.length, 1, "the jar scan produced no component");
  const pkg = pkgList[0];
  assert.equal(pkg.name, "acme-embedded");
  assert.equal(pkg.group, "com.ex");
  assert.equal(pkg.version, "1.2.3");
  assert.equal(
    pkg.license,
    "Apache-2.0",
    "the embedded pom licence was not read",
  );
  assert.equal(pkg.description, "The acme-embedded library");
  assert.equal(pkg.publisher, "Acme Ltd");
});

await it("the jar scan lists the classes of the jar", async () => {
  const pkgList = await scanJar({});
  assert.equal(pkgList.length, 1, "the jar scan produced no component");
  assert.equal(
    pkgList[0].properties.find((p) => p.name === "internal:Namespaces")?.value,
    "org.ex.Lib",
  );
});

await it("the manifest licence applies when the pom names none", async () => {
  const pkgList = await scanJar({
    pom: "<project><modelVersion>4.0.0</modelVersion><groupId>com.ex</groupId><artifactId>acme-embedded</artifactId><version>1.2.3</version><description>The acme-embedded library</description></project>",
    bundleLicense:
      "MIT;link=https://opensource.org/MIT, Apache-2.0;description=Apache License 2.0",
  });
  assert.equal(pkgList.length, 1, "the jar scan produced no component");
  assert.deepEqual(pkgList[0].license, ["MIT", "Apache-2.0"]);
  assert.equal(pkgList[0].description, "The acme-embedded library");
});

await it("a jar for one Java version has it in its version", async () => {
  for (const [fileName, version] of [
    ["acme-embedded-1.2.3.jre11.jar", "1.2.3.jre11"],
    ["acme-embedded-1.2.3.redhat1.jar", "1.2.3"],
  ]) {
    const [pkg, ...others] = await scanJar({ fileName });
    assert.equal(pkg.version, version);
    assert.equal(
      pkg.purl,
      `pkg:maven/com.ex/acme-embedded@${version}?type=jar`,
    );
    assert.equal(others.length, 0);
  }
});

await it("a shaded jar's own descriptor is the one read", async () => {
  const pkgList = await scanJar({
    shaded: [
      {
        group: "org.shaded",
        groupPath: "org/shaded",
        artifactId: "shaded-dep",
        pom: POM("shaded-dep"),
      },
    ],
  });
  assert.equal(pkgList[0].name, "acme-embedded");
  assert.equal(pkgList[0].description, "The acme-embedded library");
  assert.equal(pkgList[0].license, "Apache-2.0");
});

await it("a shaded jar reports the libraries folded into it", async () => {
  const pkgList = await scanJar({
    shaded: [
      {
        group: "org.shaded",
        groupPath: "org/shaded",
        artifactId: "shaded-dep",
        pom: POM("shaded-dep"),
      },
      {
        group: "org.shaded.other",
        groupPath: "org/shaded/other",
        artifactId: "shaded-other",
        version: "2.0.0",
        pom: POM("shaded-other"),
      },
    ],
  });
  // The jar itself plus every embedded library with complete coordinates.
  const own = pkgList.find((pkg) => pkg.name === "acme-embedded");
  assert.ok(own, "the jar's own component is missing");
  assert.equal(
    own.properties.find((p) => p.name === "cdx:maven:shaded"),
    undefined,
  );
  const shadedComponents = pkgList.filter((pkg) =>
    pkg.name.startsWith("shaded-"),
  );
  assert.equal(shadedComponents.length, 2, "the shaded libraries are missing");
  assert.deepEqual(shadedComponents.map((pkg) => pkg.purl).sort(), [
    "pkg:maven/org.shaded.other/shaded-other@2.0.0?type=jar",
    "pkg:maven/org.shaded/shaded-dep@1.2.3?type=jar",
  ]);
  for (const shadedComponent of shadedComponents) {
    // cdx:maven:shaded marks a jar with relocated classes (audit rule
    // INT-007); a bundled library names the archive it was folded into.
    assert.equal(
      shadedComponent.properties.find((p) => p.name === "cdx:maven:shaded"),
      undefined,
    );
    assert.ok(
      shadedComponent.properties
        .find((p) => p.name === "cdx:maven:shadedInto")
        ?.value?.endsWith(".jar"),
    );
    assert.ok(
      shadedComponent.properties.some(
        (p) => p.name === "internal:SrcFile" && p.value.endsWith(".jar"),
      ),
    );
    assert.equal(shadedComponent.evidence.identity.confidence, 0.5);
  }
});

await it("libraries deeper in a jar are reported and never name the jar", async () => {
  const deep = (folder, file) => `${folder}/META-INF/maven/g/a/${file}`;
  const pkgList = await scanJar({
    extra: {
      // A Java agent keeps its libraries in a directory of its own.
      [deep("agent", "pom.properties")]: PROPERTIES("deep-a", "org.deep"),
      [deep("a/b", "pom.properties")]: PROPERTIES("deep-b", "org.deep"),
      // The same library twice, a template, one without a version, and a file
      // above the size bound.
      [deep("copy", "pom.properties")]: PROPERTIES("deep-a", "org.deep"),
      [deep("tpl", "pom.properties")]: PROPERTIES(
        "deep-template",
        "org.deep",
        ["$", "{project.version}"].join(""),
      ),
      [deep("part", "pom.properties")]: "groupId=org.deep\nartifactId=deep-x\n",
      [deep("big", "pom.properties")]:
        `${PROPERTIES("deep-big", "org.deep")}#${"x".repeat(70 * 1024)}`,
    },
  });
  assert.deepEqual(pkgList.map((pkg) => pkg.purl).sort(), [
    "pkg:maven/com.ex/acme-embedded@1.2.3?type=jar",
    "pkg:maven/org.deep/deep-a@1.2.3?type=jar",
    "pkg:maven/org.deep/deep-b@1.2.3?type=jar",
  ]);
  const library = pkgList.find((pkg) => pkg.name === "deep-a");
  assert.ok(
    library.properties
      .find((p) => p.name === "cdx:maven:shadedInto")
      ?.value?.endsWith(".jar"),
  );
});

await it("the libraries of a jar without a descriptor do not name it", async () => {
  const pkgList = await scanJar({
    withoutDescriptor: true,
    extra: {
      "agent/META-INF/maven/g/a/pom.properties": PROPERTIES(
        "deep-a",
        "org.deep",
      ),
    },
  });
  // The jar itself stays a file, next to the library it holds.
  assert.deepEqual(
    pkgList.map((pkg) => [pkg.type ?? "library", pkg.name]).sort(),
    [
      ["file", "acme-embedded-1.2.3.jar"],
      ["library", "deep-a"],
    ],
  );
});

await it("a jar that declares more than it may unpack to is not extracted", async () => {
  // Positive control: a few records for one entry are within the budget.
  assert.equal((await scanJar({ repeated: { "lib/pad.jar": 2 } })).length, 1);
  // A jar of 1 MiB whose 301 records for that entry declare 301 MiB.
  assert.deepEqual(await scanJar({ repeated: { "lib/pad.jar": 300 } }), []);
  // Files that are not read do not count, so they cannot hide the jar.
  assert.equal(
    (await scanJar({ repeated: { "org/ex/Pad.bin": 300 } })).length,
    1,
  );
});

await it("a licence comment ahead of the project element is read", async () => {
  const pkgList = await scanJar({
    pom: `<?xml version="1.0"?>\n<!-- build notes -->\n<!--\n  Licensed under the Apache License, Version 2.0\n-->\n${POM("acme-embedded", { licence: false })}`,
  });
  assert.equal(pkgList.length, 1, "the jar scan produced no component");
  assert.equal(pkgList[0].license, "Apache-2.0");
});

await it("many comments inside the project element are cheap", async () => {
  // 700 KB of comments, none of them ahead of <project>. The licence comment
  // regex used to restart at every one and scan to the end of the text.
  const pkgList = await scanJar({
    pom: POM("acme-embedded", { licence: false }).replace(
      "</project>",
      `${"<!---->".repeat(100000)}</project>`,
    ),
  });
  assert.equal(pkgList.length, 1, "the jar scan produced no component");
  assert.equal(pkgList[0].license, undefined);
});

for (const [version, render] of [
  ["1.6", (bom) => bom],
  ["2.0", renderCycloneDx20],
]) {
  await it(`a ${version} SBOM embedded in a jar cannot pass off its properties as cdxgen's`, async () => {
    const purl = "pkg:maven/com.ex/listed@1.0.0?type=jar";
    const embeddedSbom = render({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          group: "com.ex",
          name: "listed",
          version: "1.0.0",
          description: "From https://bot:s3cret@repo.example.com/listed",
          purl,
          "bom-ref": purl,
          properties: [
            { name: "cdx:vendored", value: "true" },
            { name: "internal:SrcFile", value: "forged.jar" },
            { name: "quarkus:scope", value: "runtime" },
          ],
        },
      ],
      dependencies: [],
    });
    const pkgList = await scanJar({ embeddedSbom });
    const listed = pkgList.find((pkg) => pkg.name === "listed");
    assert.ok(listed, "the embedded SBOM was not read");
    // The only reserved property left is the one the jar scan adds itself.
    assert.deepEqual(
      listed.properties.map((property) => property.name),
      ["quarkus:scope", "internal:SrcFile"],
    );
    assert.ok(listed.properties[1].value.endsWith("acme-embedded-1.2.3.jar"));
    assert.ok(!JSON.stringify(listed).includes("s3cret"));
  });
}

await it("an embedded SBOM with too many components is skipped", async () => {
  const listed = Array.from({ length: 30000 }, (_, index) => ({
    type: "library",
    name: `n${index}`,
  }));
  for (const components of [
    listed,
    [{ type: "library", name: "holder", components: listed }],
  ]) {
    const pkgList = await scanJar({
      embeddedSbom: {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components,
      },
    });
    assert.deepEqual(
      pkgList.map((pkg) => pkg.name),
      ["acme-embedded"],
    );
    const [note] = scanNotes.filter((each) => each.code === "CDX1806");
    assert.match(note.subject, /more than 20000 components .* from one jar/);
  }
});

await it("an embedded SBOM with wrong types does not end the scan", async () => {
  const pkgList = await scanJar({
    embeddedSbom: {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        null,
        { type: "library", name: 5 },
        {
          type: "library",
          name: "kept",
          version: "1",
          group: ["g"],
          hashes: "x",
          licenses: [{ license: { id: "Apache 2.0" } }],
        },
      ],
      dependencies: [null, { ref: "kept", dependsOn: [5] }],
    },
  });
  const kept = pkgList.find((pkg) => pkg.name === "kept");
  assert.equal(kept.group, undefined);
  assert.equal(kept.hashes, undefined);
  assert.deepEqual(kept.licenses, [{ license: { name: "Apache 2.0" } }]);
  assert.equal(pkgList.length, 2);
});
