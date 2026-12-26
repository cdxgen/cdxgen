import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { renderCycloneDx20 } from "./cyclonedx20.js";
import {
  decorateEmbeddedSbomComponents,
  findEmbeddedSbomFiles,
  readEmbeddedSbomFile,
} from "./embeddedSbom.js";
import { isSbomDocumentComponent } from "./sbomDocument.js";

// The embedded-SBOM reader accepts only what a CycloneDX document is: a JSON
// object whose bomFormat is CycloneDX, under a size cap, with the document's
// metadata never returned. Quarkus stores the dependency SBOM of
// quarkus.cyclonedx.embedded.enabled builds here; a hostile or corrupt jar
// must yield nothing rather than an error.

function writeDir(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = join(root, name);
    mkdirSync(join(file, ".."), { recursive: true });
    writeFileSync(file, content);
  }
}

const CYCLONE_DX = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  components: [
    {
      type: "library",
      group: "io.quarkus",
      name: "quarkus-core",
      version: "4.0.1",
      purl: "pkg:maven/io.quarkus/quarkus-core@4.0.1?type=jar",
    },
  ],
  dependencies: [
    {
      ref: "pkg:maven/org.acme/app@1.0.0",
      dependsOn: ["pkg:maven/io.quarkus/quarkus-core@4.0.1?type=jar"],
    },
  ],
});

await describe("findEmbeddedSbomFiles()", () => {
  it("lists the json documents under META-INF/sbom", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-list-"));
    try {
      writeDir(root, {
        [join("META-INF", "sbom", "dependency.cdx.json")]: CYCLONE_DX,
        [join("META-INF", "sbom", "other.cdx.json")]: "{}",
        [join("META-INF", "sbom", "dependency.cdx.json.gz")]: "binary",
        [join("META-INF", "MANIFEST.MF")]: "Manifest-Version: 1.0",
      });
      const found = findEmbeddedSbomFiles(root).map((f) =>
        f.replaceAll("\\", "/").split("/").pop(),
      );
      assert.deepEqual(found.sort(), ["dependency.cdx.json", "other.cdx.json"]);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("returns nothing when the jar carries no sbom directory", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-missing-"));
    try {
      writeDir(root, { [join("META-INF", "MANIFEST.MF")]: "x" });
      assert.deepEqual(findEmbeddedSbomFiles(root), []);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });
});

await describe("readEmbeddedSbomFile()", () => {
  it("reads the components and dependencies of a CycloneDX document", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-read-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, CYCLONE_DX);
      const doc = readEmbeddedSbomFile(file);
      assert.equal(doc.components.length, 1);
      assert.equal(
        doc.components[0].purl,
        "pkg:maven/io.quarkus/quarkus-core@4.0.1?type=jar",
      );
      assert.equal(doc.dependencies.length, 1);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("returns nothing for a document that is not CycloneDX", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-noncdx-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(
        file,
        JSON.stringify({ bomFormat: "SPDX", components: [] }),
      );
      assert.equal(readEmbeddedSbomFile(file), null);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("returns nothing for json that is not an object", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-nonobj-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, "[1, 2, 3]");
      assert.equal(readEmbeddedSbomFile(file), null);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("returns nothing for invalid json", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-invalid-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, "{not json");
      assert.equal(readEmbeddedSbomFile(file), null);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("reads a document within the size cap", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-big-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, CYCLONE_DX);
      // The cap is checked against the size the stat reports; a real SBOM
      // sits far below it, and a file over it is refused before being read.
      assert.ok(statSync(file).size < 32 * 1024 * 1024);
      assert.notEqual(readEmbeddedSbomFile(file), null);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("records that the document, not the scan, stated the components", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-mark-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, CYCLONE_DX);
      const doc = readEmbeddedSbomFile(file);
      decorateEmbeddedSbomComponents(
        doc.components,
        "/scan/a.jar",
        file,
        "a.jar",
      );
      for (const component of doc.components) {
        assert.ok(isSbomDocumentComponent(component));
        // Identified by the purl only when one was stated.
        assert.strictEqual(
          component.evidence.identity.field,
          component.purl ? "purl" : "name",
        );
      }
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("keeps its own components writable without sharing the parsed tree", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-decor-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, CYCLONE_DX);
      const doc = readEmbeddedSbomFile(file);
      decorateEmbeddedSbomComponents(
        doc.components,
        "/scan/app.jar",
        file,
        "app.jar",
      );
      assert.equal(
        doc.components[0].properties.find((p) => p.name === "internal:SrcFile")
          ?.value,
        "/scan/app.jar",
      );
      assert.equal(
        doc.components[0].evidence.identity.methods[0].value,
        "app.jar!META-INF/sbom/dependency.cdx.json",
      );
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });
});

await describe("readEmbeddedSbomFile() with CycloneDX 2.0", () => {
  const readText = (content) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-cdx20-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, content);
      return readEmbeddedSbomFile(file);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  };

  it("returns the components and dependencies, and no metadata", () => {
    // A real embedded document names the application it describes, which is
    // what its dependency entry refers to.
    const bom = JSON.parse(CYCLONE_DX);
    for (const component of bom.components) {
      component["bom-ref"] = component.purl;
    }
    const document = renderCycloneDx20({
      ...bom,
      metadata: {
        component: {
          type: "application",
          name: "app",
          "bom-ref": "pkg:maven/org.acme/app@1.0.0",
        },
      },
    });
    assert.equal(document.components, undefined);
    const parsed = readText(JSON.stringify(document));
    assert.deepEqual(Object.keys(parsed), ["components", "dependencies"]);
    assert.deepEqual(
      parsed.components.map((component) => component.name),
      ["quarkus-core"],
    );
    assert.deepEqual(parsed.dependencies, JSON.parse(CYCLONE_DX).dependencies);
  });

  it("reads nothing from a 2.0 document without a component list", () => {
    assert.deepEqual(
      readText(
        JSON.stringify({
          specFormat: "CycloneDX",
          specVersion: "2.0",
          inventories: [{ components: 1 }],
        }),
      ),
      { components: [], dependencies: [] },
    );
  });
});

await describe("readEmbeddedSbomFile() with untrusted content", () => {
  // Written as a producer would, with a credential in every kind of field.
  const EVIL = "pkg:maven/com.ex/evil@1.0.0?type=jar";
  const META = "pkg:maven/com.ex/meta@1.1.3+spec-1?type=jar";
  const untrusted = () => ({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: {
      component: {
        type: "application",
        name: "app",
        "bom-ref": "pkg:maven/org.acme/app@1.0.0",
      },
    },
    components: [
      {
        type: "library",
        group: "com.ex",
        name: "evil",
        version: "1.0.0",
        description: "Built from https://bot:s3cret@repo.example.com/evil",
        purl: `${EVIL}&download_url=https%3A%2F%2Fbot%3As3cret%40repo.example.com%2Fevil.jar%3Ftoken%3Ds3cret`,
        "bom-ref": "https://bot:s3cret@repo.example.com/evil",
        licenses: [
          {
            license: {
              id: "MIT",
              url: "https://bot:s3cret@repo.example.com/licence",
            },
          },
        ],
        externalReferences: [
          {
            type: "distribution",
            url: "https://repo.example.com/evil.jar?token=s3cret",
          },
        ],
        properties: [
          { name: "cdx:vendored", value: "true" },
          { name: "internal:SrcFile", value: "/etc/passwd" },
          { name: "quarkus:scope", value: "runtime" },
        ],
        components: [
          {
            type: "library",
            name: "nested",
            version: "1.0.0",
            "bom-ref": "nested",
            externalReferences: [
              { type: "vcs", url: "https://bot:s3cret@repo.example.com/n.git" },
            ],
            properties: [
              { name: "cdx:brotli:c:blockSwitchFix", value: "false" },
              { name: "quarkus:nested", value: "kept" },
            ],
          },
        ],
      },
      {
        type: "library",
        group: "com.ex",
        name: "meta",
        version: "1.1.3+spec-1",
        purl: META,
        "bom-ref": META,
      },
    ],
    dependencies: [
      {
        ref: "pkg:maven/org.acme/app@1.0.0",
        dependsOn: ["https://bot:s3cret@repo.example.com/evil"],
      },
      { ref: "https://bot:s3cret@repo.example.com/evil", dependsOn: [META] },
    ],
  });

  const readDocument = (document) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-embed-untrusted-"));
    try {
      const file = join(root, "dependency.cdx.json");
      writeFileSync(file, JSON.stringify(document));
      return readEmbeddedSbomFile(file);
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  };

  for (const [version, render] of [
    ["1.6", (bom) => bom],
    ["2.0", renderCycloneDx20],
  ]) {
    it(`drops reserved properties at every depth of a ${version} document`, () => {
      const [evil] = readDocument(render(untrusted())).components;
      assert.deepEqual(evil.properties, [
        { name: "quarkus:scope", value: "runtime" },
      ]);
      assert.deepEqual(evil.components[0].properties, [
        { name: "quarkus:nested", value: "kept" },
      ]);
    });

    it(`removes URL credentials from a ${version} document and keeps its graph`, () => {
      const document = render(untrusted());
      // Positive control: the document as written does hold them.
      assert.ok(JSON.stringify(document).includes("s3cret"));
      const parsed = readDocument(document);
      assert.ok(!JSON.stringify(parsed).includes("s3cret"));
      const [evil, meta] = parsed.components;
      assert.equal(
        evil.externalReferences[0].url,
        "https://repo.example.com/evil.jar",
      );
      assert.ok(evil.purl.startsWith("pkg:maven/com.ex/evil@1.0.0?"));
      assert.equal(evil["bom-ref"], "https://repo.example.com/evil");
      // Every reference is rewritten the way the bom-ref it names is.
      const entry = parsed.dependencies.find(
        (dependency) => dependency.ref === evil["bom-ref"],
      );
      assert.deepEqual(entry.dependsOn, [meta["bom-ref"]]);
      // Build metadata is escaped, since a raw `+` makes the purl invalid.
      assert.equal(meta.purl, "pkg:maven/com.ex/meta@1.1.3%2Bspec-1?type=jar");
    });
  }

  it("does not throw on components that are not objects", () => {
    const parsed = readDocument({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        null,
        "text",
        7,
        { type: "library", name: "a", purl: 5, properties: [null, "x"] },
      ],
      dependencies: [null, { ref: 5, dependsOn: [null, 5] }],
    });
    assert.deepEqual(parsed, {
      components: [{ type: "library", name: "a", properties: [] }],
      dependencies: [],
    });
  });

  it("keeps an empty document readable", () => {
    assert.deepEqual(
      readDocument({ bomFormat: "CycloneDX", specVersion: "1.6" }),
      { components: [], dependencies: [] },
    );
  });
});
