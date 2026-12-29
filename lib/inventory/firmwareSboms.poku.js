import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import { validateBom } from "../validator/bomValidator.js";
import { flattenComponents } from "./componentTree.js";
import { renderCycloneDx20WithReport } from "./cyclonedx20Render.js";
import { claimedProse, claimedUrl, readCoswidTag } from "./firmwareCoswid.js";
import { firmwarePropertyValue } from "./firmwareModel.js";
import { firmwareComponentsFromReport } from "./firmwareReport.js";
import { importFirmwareSboms } from "./firmwareSboms.js";
import { isSbomDocumentComponent } from "./sbomDocument.js";

// The reports are reduced output of romi for a volume and a coreboot image
// that were built from files written by python-uswid. python-uswid.cdx.json
// is what python-uswid itself makes of the same tags.
const DATA = join(import.meta.dirname, "../../test/data/firmware/sboms");
const EXTRACTED = join(DATA, "extracted");
const COLORHUG = "acbd84ff-9898-4922-8ade-dd4bbe2e40ba";
const GCC = "077b4576-92f7-52fd-94eb-af9fc3d52c58";

const fixture = (name) => JSON.parse(readFileSync(join(DATA, name), "utf-8"));

function importReport(report, { extractedDir = EXTRACTED, prepare } = {}) {
  const bom = firmwareComponentsFromReport(report);
  prepare?.(bom.byPath);
  const result = importFirmwareSboms(report, {
    imageSha256: report.input.sha256,
    byPath: bom.byPath,
    extractedDir,
  });
  return { ...bom, ...result };
}

/** A report with one plain module and one uSWID container with the tags. */
function reportWithTags(documents) {
  const report = fixture("volume.json");
  const [first] = report.sboms.filter(({ node }) => node.startsWith("0.2"));
  report.sboms = documents.map((document, index) => {
    const id = `0.2.0.0.0.${index}`;
    if (index > 1) {
      report.nodes.push({
        ...report.nodes.find((node) => node.id === "0.2.0.0.0.1"),
        id,
      });
    }
    return { ...first, node: id, document };
  });
  return report;
}

/** A report whose CycloneDX document is the given one. */
function reportWithDocument(document) {
  const report = fixture("volume.json");
  report.sboms = [
    { ...report.sboms.find((s) => s.format === "cyclonedx"), document },
  ];
  return report;
}

const refsOf = (bom) =>
  flattenComponents([bom.image, ...bom.components]).map(
    (component) => component["bom-ref"],
  );

async function assertValid(bom) {
  const document = (specVersion) => ({
    bomFormat: "CycloneDX",
    specVersion,
    serialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
    version: 1,
    metadata: {
      timestamp: "2026-01-01T00:00:00Z",
      component: structuredClone(bom.image),
    },
    components: structuredClone(bom.components),
    dependencies: structuredClone(bom.dependencies),
  });
  const documents = {
    1.6: applySpecVersionCompatibility(document("1.6"), { specVersion: 1.6 }),
    1.7: document("1.7"),
    "2.0": renderCycloneDx20WithReport(document("1.7")).bomJson,
  };
  for (const [version, bomJson] of Object.entries(documents)) {
    assert.ok(await validateBom(bomJson), `CycloneDX ${version}`);
  }
}

describe("importFirmwareSboms()", () => {
  it("gives a module the identity of its own tag", () => {
    const { byPath, sbomCount } = importReport(fixture("volume.json"));
    const module = byPath.get("0.0.0.0");
    assert.strictEqual(sbomCount, 6);
    assert.strictEqual(module.type, "device-driver");
    assert.strictEqual(module.name, "HughskiColorHug");
    assert.strictEqual(module.version, "1.2.3");
    assert.ok(module["bom-ref"].endsWith("#0.0"));
    assert.strictEqual(
      module.purl,
      `pkg:swid/Richard%20Hughes/hughsie.com/HughskiColorHug@1.2.3?tag_id=${COLORHUG}&tag_version=2`,
    );
    assert.strictEqual(firmwarePropertyValue(module, "kind"), "module");
    assert.strictEqual(
      firmwarePropertyValue(module, "sbomSource"),
      "coswid-pe",
    );
    assert.strictEqual(firmwarePropertyValue(module, "sbomSigned"), "false");
    // The hash of the module stays that of its content.
    assert.strictEqual(module.hashes.length, 1);
    assert.ok(module.hashes[0].content.startsWith("98362cec"));
    const [vendor, own] = module.evidence.identity;
    assert.strictEqual(vendor.concludedValue, module.purl);
    assert.ok(vendor.methods[0].value.startsWith(`coswid-pe: ${COLORHUG}`));
    assert.ok(
      vendor.methods.some(({ value }) => value === "ui-section: ColorHugDxe"),
    );
    assert.strictEqual(own.field, "name");
    assert.strictEqual(own.concludedValue, "ColorHugDxe");
    assert.strictEqual(byPath.get("0.1").name, "PlainDxe");
  });

  it("keeps the CPE of EDK II, and the purl as evidence, when the vendor disagrees", async () => {
    const purl = "pkg:github/tianocore/edk2@edk2-stable202402#MdePkg/Hug";
    const cpe = "cpe:2.3:a:tianocore:edk2:202402:*:*:*:*:*:*:*";
    const bom = importReport(fixture("volume.json"), {
      prepare: (components) =>
        Object.assign(components.get("0.0"), {
          purl,
          cpe,
          version: "edk2-stable202402",
          group: "tianocore",
        }),
    });
    const module = bom.byPath.get("0.0");
    assert.ok(module.purl.startsWith("pkg:swid/"));
    assert.strictEqual(module.cpe, cpe);
    const concluded = Object.fromEntries(
      module.evidence.identity
        .slice(1)
        .map(({ field, concludedValue }) => [field, concludedValue]),
    );
    assert.deepStrictEqual(concluded, {
      name: "ColorHugDxe",
      version: "edk2-stable202402",
      group: "tianocore",
      purl,
    });
    await assertValid(bom);
  });

  it("states the version scheme of a tag", () => {
    const { byPath } = importReport(fixture("volume.json"));
    const module = byPath.get("0.0");
    assert.deepStrictEqual(
      [module, module.components[0]].map((component) =>
        firmwarePropertyValue(component, "sbom:versionScheme"),
      ),
      ["multipartnumeric", "semver"],
    );
  });

  it("names the source of a tag that is in no known container", () => {
    const report = fixture("volume.json");
    report.nodes.find(({ format }) => format === "uswid").format = "unknown";
    const { byPath } = importReport(report);
    assert.deepStrictEqual(
      byPath
        .get("0.2")
        .components.map((component) =>
          firmwarePropertyValue(component, "sbomSource"),
        ),
      ["coswid", "coswid"],
    );
  });

  it("nests the tags of other software and names their source", () => {
    const bom = importReport(fixture("volume.json"));
    const [gcc] = bom.byPath.get("0.0").components;
    assert.strictEqual(gcc.name, "gcc");
    assert.strictEqual(gcc.type, "library");
    assert.strictEqual(gcc.purl, `pkg:swid/gcc@12.1.1?tag_id=${GCC}`);
    assert.strictEqual(firmwarePropertyValue(gcc, "kind"), "sbom-component");
    assert.strictEqual(
      firmwarePropertyValue(gcc, "container"),
      bom.byPath.get("0.0")["bom-ref"],
    );
    const uswid = bom.byPath.get("0.2").components;
    assert.deepStrictEqual(
      uswid.map((component) => firmwarePropertyValue(component, "sbomSource")),
      ["uswid", "uswid"],
    );
    assert.strictEqual(
      firmwarePropertyValue(uswid[0], "sbomSigned"),
      undefined,
    );
    const coreboot = importReport(fixture("coreboot.json"));
    const imported = flattenComponents(coreboot.components).filter(
      (component) =>
        firmwarePropertyValue(component, "sbomSource") === "coreboot-cbfs",
    );
    assert.deepStrictEqual(
      imported.map(({ name }) => name),
      ["HughskiColorHug", "gcc"],
    );
  });

  it("says when the module that carried a tag is signed", () => {
    const report = fixture("volume.json");
    report.nodes.find(({ format }) => format === "pe").attributes.signatures = [
      { certificateType: "pkcs-signed-data" },
    ];
    const { byPath } = importReport(report);
    const module = byPath.get("0.0");
    assert.strictEqual(firmwarePropertyValue(module, "sbomSigned"), "true");
  });

  it("imports the components of CycloneDX and SPDX documents", () => {
    const { byPath } = importReport(fixture("volume.json"));
    const [colorhug, , gcc] = byPath.get("0.3").components;
    assert.strictEqual(
      firmwarePropertyValue(colorhug, "sbomSource"),
      "cyclonedx",
    );
    assert.strictEqual(colorhug.swid.tagId, COLORHUG);
    assert.strictEqual(colorhug.licenses[0].license.id, "GPL-2.0-or-later");
    assert.ok(colorhug["bom-ref"].endsWith("#0.3.0.0.0/0"));
    assert.strictEqual(gcc.name, "gcc");
    assert.ok(isSbomDocumentComponent(gcc));
    const [spdx] = byPath.get("0.4").components;
    assert.strictEqual(spdx.name, "ColorHug");
    assert.strictEqual(firmwarePropertyValue(spdx, "sbomSource"), "spdx");
  });

  it("makes components that are valid at 1.6, 1.7 and 2.0", async () => {
    for (const name of ["volume.json", "coreboot.json"]) {
      const bom = importReport(fixture(name));
      const refs = refsOf(bom);
      assert.strictEqual(new Set(refs).size, refs.length);
      await assertValid(bom);
    }
  });

  it("says that a document was not read", () => {
    const report = fixture("volume.json");
    const check = (options, reason) => {
      const { byPath, image } = importReport(report, options);
      const carrier = byPath.get("0.3");
      assert.strictEqual(carrier.components, undefined);
      assert.match(firmwarePropertyValue(carrier, "diagnostic"), reason);
      assert.strictEqual(firmwarePropertyValue(image, "complete"), "false");
    };
    check(
      { extractedDir: null },
      /^sbom-not-read: the cyclonedx document at 0\.3\.0\.0\.0: .*not extracted/,
    );
    const entry = report.sboms.find(({ format }) => format === "cyclonedx");
    const node = report.nodes.find(({ id }) => id === entry.node);
    const { extractedTo } = node;
    node.extractedTo = "../sboms/python-uswid.cdx.json";
    check({}, /cannot be used/);
    node.extractedTo = extractedTo;
    entry.sha256 = "0".repeat(64);
    check({}, /has changed/);
  });

  it("does not follow a link out of the extracted directory", () => {
    const report = fixture("volume.json");
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-firmware-sboms-"));
    try {
      const outside = join(dir, "outside.json");
      writeFileSync(outside, "{}");
      mkdirSync(join(dir, "extracted", "sboms"), { recursive: true });
      try {
        symlinkSync(outside, join(dir, "extracted", "sboms", "0.3.0.0.0.json"));
      } catch {
        // Windows allows links to privileged users only.
        return;
      }
      const { byPath } = importReport(report, {
        extractedDir: join(dir, "extracted"),
      });
      assert.match(
        firmwarePropertyValue(byPath.get("0.3"), "diagnostic"),
        /cannot be used/,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not let a document speak for cdxgen", async () => {
    const report = reportWithDocument({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      components: [
        {
          type: "library",
          name: "openssl\u202e\u0000",
          version: "3.0.1",
          "bom-ref": `firmware:${fixture("volume.json").input.sha256}#0.1`,
          purl: "pkg:generic/openssl@3.0.1?download_url=https://u:p@example.com/a",
          author: "Someone <someone@example.com>",
          authors: [
            { name: "Someone <someone@example.com>", email: "a@b.org" },
          ],
          evidence: {
            identity: { field: "purl", confidence: 1 },
            occurrences: [{ location: "forged" }],
          },
          properties: [
            { name: "cdx:firmware:signature:status", value: "signed" },
            { name: "internal:SrcFile", value: "/etc/passwd" },
            { name: "\u200bcdx:firmware:kind", value: "module" },
            { name: "vendor:note", value: "kept" },
          ],
          externalReferences: [
            { type: "website", url: "https://user:pw@example.com/?token=x" },
            { type: "website", url: "javascript:alert(1)" },
          ],
          components: [
            { type: "library", name: "legacy provider", "bom-ref": "inner" },
          ],
        },
        {
          type: "cryptographic-asset",
          name: "key",
          "bom-ref": "key",
          cryptoProperties: { assetType: "algorithm" },
        },
      ],
      dependencies: [
        { ref: "inner", dependsOn: ["key", "missing", "0.0"] },
        {
          ref: `firmware:${fixture("volume.json").input.sha256}#0.1`,
          dependsOn: ["inner"],
        },
      ],
    });
    const bom = importReport(report);
    const [openssl] = bom.byPath.get("0.3").components;
    const text = JSON.stringify(bom.components);
    for (const forged of [
      "u:p@",
      "user:pw",
      "token=",
      "javascript:",
      "someone@",
      "a@b.org",
      "/etc/passwd",
      "forged",
      '"signed"',
      "\u202e",
    ]) {
      assert.ok(!text.includes(forged), forged);
    }
    assert.strictEqual(openssl.name, "openssl");
    assert.deepStrictEqual(openssl.authors, [{ name: "Someone" }]);
    assert.strictEqual(openssl.evidence.identity[0].confidence, 0.9);
    assert.strictEqual(
      firmwarePropertyValue(openssl, "kind"),
      "sbom-component",
    );
    assert.strictEqual(openssl.properties[0].name, "vendor:note");
    assert.ok(openssl["bom-ref"].endsWith("#0.3.0.0.0/0"));
    assert.deepStrictEqual(bom.dependencies, [
      {
        ref: openssl["bom-ref"],
        dependsOn: [openssl.components[0]["bom-ref"]],
      },
    ]);
    assert.match(
      firmwarePropertyValue(bom.byPath.get("0.3"), "diagnostic"),
      /1 components were left out/,
    );
    await assertValid(bom);
  });

  it("merges a claim with the module whose hash it names", async () => {
    const report = fixture("volume.json");
    const plain = report.nodes.find(({ id }) => id === "0.1.0.0").sha256;
    const file = (sha256) => ({
      fsName: "PlainDxe.efi",
      hash: { algorithm: "sha-256", value: sha256 },
    });
    const bom = importReport(
      reportWithTags([
        {
          tagId: "11111111-AAAA-4bbb-8ccc-000000000001",
          softwareName: "Vendor Driver",
          payload: { directory: [{ pathElements: { file: [file(plain)] } }] },
          link: [{ rel: "requires", href: "swid:lib-1" }],
        },
        { tagId: "lib-1", softwareName: "zlib", softwareVersion: "1.3.1" },
        {
          tagId: "bundle",
          softwareName: "Bundle",
          payload: {
            file: [
              file(plain),
              file(report.nodes.find(({ id }) => id === "0.0.0.0").sha256),
            ],
          },
        },
        {
          tagId: "second",
          softwareName: "Another Name",
          payload: { file: [file(plain)] },
        },
      ]),
    );
    const module = bom.byPath.get("0.1");
    assert.strictEqual(module.name, "Vendor Driver");
    assert.strictEqual(
      module.swid.tagId,
      "11111111-aaaa-4bbb-8ccc-000000000001",
    );
    assert.strictEqual(module.version, undefined);
    assert.ok(
      module.evidence.identity[0].methods.some(({ value }) =>
        value.startsWith("uswid: second"),
      ),
    );
    const nested = bom.byPath.get("0.2").components;
    assert.deepStrictEqual(
      nested.map(({ name }) => name),
      ["zlib", "Bundle"],
    );
    // A bundle names the places of the modules it consists of.
    assert.deepStrictEqual(
      nested[1].evidence.occurrences.slice(1).map(({ location }) => location),
      ["0.1.0.0", "0.0.0.0"],
    );
    assert.deepStrictEqual(bom.dependencies, [
      { ref: module["bom-ref"], dependsOn: [nested[0]["bom-ref"]] },
    ]);
    await assertValid(bom);
  });

  it("leaves a module alone when its tags do not say which is its own", () => {
    const report = fixture("volume.json");
    delete report.sboms[0].document.link;
    const { byPath } = importReport(report);
    const module = byPath.get("0.0");
    assert.strictEqual(module.name, "ColorHugDxe");
    assert.deepStrictEqual(
      module.components.map(({ name }) => name),
      ["HughskiColorHug", "gcc"],
    );
  });

  it("agrees with python-uswid on the same tag", () => {
    const { byPath } = importReport(fixture("volume.json"));
    const [ours] = byPath.get("0.2").components;
    const [theirs] = fixture("python-uswid.cdx.json").components;
    for (const field of ["name", "version", "group", "description", "swid"]) {
      assert.deepStrictEqual(ours[field], theirs[field], field);
    }
    assert.deepStrictEqual(ours.hashes, theirs.hashes);
    assert.strictEqual(ours.supplier.name, theirs.supplier.name);
    assert.strictEqual(ours.publisher, theirs.publisher.name);
    assert.strictEqual(ours.authors[0].name, theirs.authors[0].name);
    assert.strictEqual(
      ours.licenses[0].license.id,
      theirs.licenses[0].license.id,
    );
    assert.strictEqual(
      ours.externalReferences[0].url,
      theirs.externalReferences[0].url,
    );
  });

  it("does nothing without SBOMs", () => {
    const report = { ...fixture("volume.json"), sboms: [] };
    const { sbomCount, dependencies } = importReport(report);
    assert.strictEqual(sbomCount, 0);
    assert.deepStrictEqual(dependencies, []);
  });
});

describe("readCoswidTag()", () => {
  it("needs a tag id and a name", () => {
    assert.strictEqual(readCoswidTag(undefined), undefined);
    assert.strictEqual(readCoswidTag({ softwareName: "a" }), undefined);
    assert.strictEqual(
      readCoswidTag({ softwareName: { a: 1 }, tagId: "x" }),
      undefined,
    );
  });

  it("takes only licences and links that can be checked", () => {
    const { fields, links } = readCoswidTag({
      tagId: "a",
      softwareName: "b",
      patch: true,
      tagVersion: "7",
      entity: [
        { entityName: "A/B", role: ["software-creator"], regId: "ftp://x" },
        { entityName: "Rick <rick@example.com>", role: ["maintainer", 99] },
        "broken",
      ],
      link: [
        { rel: "license", href: "https://spdx.org/licenses/mit.html" },
        { rel: "license", href: "https://spdx.org/licenses/Made-Up.html" },
        { rel: "license", href: "Apache-2.0" },
        { rel: "see-also", href: "file:///etc/passwd" },
        { rel: "see-also", href: `swid:${GCC.toUpperCase()}` },
        { rel: "see-also", href: "https://example.com/a?key=1#b" },
      ],
    });
    assert.deepStrictEqual(
      fields.licenses.map(({ license }) => license.id),
      ["MIT", "Apache-2.0"],
    );
    assert.deepStrictEqual(fields.externalReferences, [
      { type: "license", url: "https://spdx.org/licenses/Made-Up.html" },
      { type: "website", url: "https://example.com/a" },
    ]);
    assert.strictEqual(links[0].tagId, GCC);
    assert.deepStrictEqual(fields.supplier, { name: "A/B" });
    assert.deepStrictEqual(fields.authors, [{ name: "Rick" }]);
    assert.strictEqual(fields.purl, "pkg:swid/b?patch=true&tag_id=a");
    assert.deepStrictEqual(fields.swid, { tagId: "a", name: "b", patch: true });
  });

  it("bounds texts and lists", () => {
    const { fields, files } = readCoswidTag({
      tagId: "a",
      softwareName: "n".repeat(100000),
      softwareMeta: [{ summary: "s".repeat(100000) }],
      payload: { file: Array.from({ length: 5000 }, () => ({ fsName: "f" })) },
      link: Array.from({ length: 5000 }, (_, index) => ({
        rel: "see-also",
        href: `https://example.com/${index}`,
      })),
    });
    assert.strictEqual(fields.name.length, 256);
    assert.strictEqual(fields.description.length, 1024);
    assert.strictEqual(files.length, 1024);
    assert.strictEqual(fields.externalReferences.length, 128);
  });
});

describe("claimed values", () => {
  it("cleans URLs and prose", () => {
    assert.strictEqual(
      claimedUrl("https://u:p@example.com/x"),
      "https://example.com/x",
    );
    assert.strictEqual(claimedUrl("data:text/html,x"), undefined);
    assert.strictEqual(
      claimedUrl(`https://example.com/${"a".repeat(3000)}`),
      undefined,
    );
    assert.strictEqual(claimedProse("Ask me@example.com now"), "Ask now");
  });
});
