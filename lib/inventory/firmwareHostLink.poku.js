import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { validateBom } from "../validator/bomValidator.js";
import { flattenComponents } from "./componentTree.js";
import { loadBomForAnalysis, renderCycloneDx20 } from "./cyclonedx20.js";
import {
  bomLinkOf,
  compareFirmwareVersions,
  describeFirmwareImages,
  linkFirmwareImageFiles,
  linkFirmwareImages,
  missingFirmwareLinks,
} from "./firmwareHostLink.js";

const GUID = "52bbf6bf-735d-4281-83ed-9f6848060100";
const OTHER_GUID = "6B7A3A2C-1E2F-4B0E-9C3A-2F3D4C5B6A79";
const OTHER_SERIAL = "urn:uuid:11111111-2222-4333-8444-555555555530";
const IMAGE_URL = `urn:cdx:7c1f0a52-94f5-4a0b-9d0e-5b6a3f2e1c29/1#firmware:${"29".repeat(32)}`;

const fixtureUrl = (name) =>
  new URL(`../../test/data/firmware/hostlink/${name}`, import.meta.url);
const fixture = (name) => JSON.parse(readFileSync(fixtureUrl(name), "utf8"));
const loadHost = () => fixture("host.hbom.json");
const loadImage = () => fixture("capsule-29.cdx.json");

function setProperty(component, name, value) {
  component.properties = component.properties.filter(
    (property) => property.name !== name,
  );
  if (value !== undefined) {
    component.properties.push({ name, value });
  }
}

const imageWith = ({ guid, version, serialNumber = OTHER_SERIAL }) => {
  const image = loadImage();
  image.serialNumber = serialNumber;
  if (guid) {
    setProperty(image.metadata.component, "cdx:firmware:esrtGuid", guid);
  }
  setProperty(image.metadata.component, "cdx:firmware:esrtVersion", version);
  return image;
};

const comparisonOf = (hbom, image) =>
  linkFirmwareImages(hbom, [image]).hosts[0].links[0].comparison;

describe("firmwareHostLink", () => {
  it("links a host to the image of the version that it runs", () => {
    const { bomJson, hosts, problems } = linkFirmwareImages(loadHost(), [
      loadImage(),
    ]);
    assert.deepStrictEqual(problems, []);
    assert.strictEqual(hosts.length, 1);
    assert.strictEqual(hosts[0].guid, GUID);
    assert.strictEqual(hosts[0].links[0].comparison, "same");
    assert.deepStrictEqual(hosts[0].links[0].networkModules, [
      "Dhcp6Dxe",
      "Ip4Dxe",
      "UefiPxeBcDxe",
    ]);
    assert.deepStrictEqual(bomJson.components[0].externalReferences, [
      {
        type: "bom",
        url: IMAGE_URL,
        comment: `Firmware image 'example-V029.cap' for ESRT GUID ${GUID}. The host runs the same version, 29. Network stack modules in the image: Dhcp6Dxe, Ip4Dxe, UefiPxeBcDxe.`,
      },
    ]);
    assert.strictEqual(bomJson.components[1].externalReferences, undefined);
  });

  it("changes neither of its arguments, and repeats no link", () => {
    const host = loadHost();
    const image = loadImage();
    const once = linkFirmwareImages(host, [image, image]).bomJson;
    assert.deepStrictEqual(host, loadHost());
    assert.deepStrictEqual(image, loadImage());
    assert.strictEqual(once.components[0].externalReferences.length, 1);
    assert.deepStrictEqual(linkFirmwareImages(once, [image]).bomJson, once);
  });

  it("reports a host on another version as such", () => {
    const newer = linkFirmwareImages(loadHost(), [
      imageWith({ version: "100" }),
    ]);
    assert.strictEqual(newer.hosts[0].links[0].comparison, "host-older");
    assert.match(
      newer.hosts[0].links[0].comment,
      /runs version 29, which is older than version 100 of the image/,
    );
    assert.strictEqual(
      comparisonOf(loadHost(), imageWith({ version: "9" })),
      "host-newer",
    );
  });

  it("does not guess when a version is missing or disputed", () => {
    assert.strictEqual(comparisonOf(loadHost(), imageWith({})), "unknown");
    const noVersion = loadHost();
    setProperty(noVersion.components[0], "cdx:hbom:esrtVersion", undefined);
    assert.strictEqual(comparisonOf(noVersion, loadImage()), "unknown");
    const disputed = loadHost();
    setProperty(
      disputed.components[0],
      "cdx:hbom:esrtMismatch",
      '{"property":"esrtVersion","fwupd":"29","esrt":"30"}',
    );
    const result = linkFirmwareImages(disputed, [loadImage()]);
    assert.strictEqual(result.hosts[0].links[0].comparison, "unknown");
    assert.match(result.hosts[0].links[0].comment, /disagree .*: 29 and 30\./);
    // Both versions of the host are older than this image.
    assert.strictEqual(
      comparisonOf(disputed, imageWith({ version: "31" })),
      "host-older",
    );
  });

  it("does not link another GUID", () => {
    const host = loadHost();
    const result = linkFirmwareImages(host, [
      imageWith({ guid: OTHER_GUID, version: "29" }),
    ]);
    assert.deepStrictEqual(result.hosts[0].links, []);
    assert.strictEqual(result.bomJson, host);
    assert.match(
      missingFirmwareLinks(result)[0],
      /No firmware image BOM has the ESRT GUID 52bbf6bf/,
    );
  });

  it("links every image of the same GUID with its own comparison", () => {
    const { bomJson, hosts } = linkFirmwareImages(loadHost(), [
      imageWith({ version: "30" }),
      loadImage(),
    ]);
    assert.deepStrictEqual(
      hosts[0].links.map((link) => link.comparison),
      ["host-older", "same"],
    );
    assert.strictEqual(bomJson.components[0].externalReferences.length, 2);
  });

  it("says that the firmware is unknown for an HBOM without the properties", () => {
    const host = loadHost();
    host.components[0].properties = [
      { name: "cdx:hbom:hardwareClass", value: "firmware" },
    ];
    const result = linkFirmwareImages(host, [loadImage()]);
    assert.deepStrictEqual(result.hosts, []);
    assert.strictEqual(result.bomJson, host);
    assert.match(missingFirmwareLinks(result)[0], /states no ESRT GUID/);
  });

  it("finds the images of a directory BOM and the payloads of a capsule", () => {
    const directory = loadImage();
    const image = directory.metadata.component;
    image.components = directory.components;
    // The GUID is on a payload inside the image, and the link names the image.
    setProperty(image, "cdx:firmware:esrtGuid", undefined);
    setProperty(image, "cdx:firmware:esrtVersion", undefined);
    const payload = image.components[0];
    setProperty(payload, "cdx:firmware:esrtGuid", GUID.toUpperCase());
    setProperty(payload, "cdx:firmware:esrtVersion", "29");
    const second = structuredClone(image);
    second["bom-ref"] = `firmware:${"30".repeat(32)}`;
    second.components = [];
    setProperty(second, "cdx:firmware:esrtGuid", GUID.toUpperCase());
    setProperty(second, "cdx:firmware:esrtVersion", "30");
    directory.metadata.component = {
      type: "application",
      name: "images",
      "bom-ref": "images",
    };
    directory.components = [image, second];
    const { links } = linkFirmwareImages(loadHost(), [directory]).hosts[0];
    assert.deepStrictEqual(
      links
        .map(({ url, comparison, networkModules }) => [
          url.slice(-2),
          comparison,
          networkModules.length,
        ])
        .sort(),
      [
        ["29", "same", 3],
        ["30", "host-older", 0],
      ],
    );
  });

  it("finds the modules of a flattened BOM", () => {
    const image = loadImage();
    image.components = flattenComponents(image.components).map(
      ({ components: _nested, ...component }) => component,
    );
    assert.strictEqual(
      describeFirmwareImages(image).images[0].networkModules.length,
      3,
    );
  });

  it("builds a BOM-Link only from parts that are valid", () => {
    const bom = { serialNumber: OTHER_SERIAL.toUpperCase(), version: 2 };
    assert.strictEqual(
      bomLinkOf({ ...bom, serialNumber: OTHER_SERIAL }, "a b#0.1"),
      "urn:cdx:11111111-2222-4333-8444-555555555530/2#a%20b%230.1",
    );
    assert.match(bomLinkOf(bom, "x"), /^urn:cdx:11111111-/);
    for (const [change, ref] of [
      [{ serialNumber: undefined }, "x"],
      [{ serialNumber: "urn:uuid:x/1#y" }, "x"],
      [{ serialNumber: `${OTHER_SERIAL}\n` }, "x"],
      [{ version: 0 }, "x"],
      [{ version: "1#evil" }, "x"],
      [{}, ""],
      [{}, undefined],
      [{}, "a\nb"],
      [{}, "a\u202eb"],
      [{}, "\ud800"],
      [{}, "x".repeat(513)],
    ]) {
      assert.strictEqual(bomLinkOf({ ...bom, ...change }, ref), undefined);
    }
    const image = loadImage();
    image.serialNumber = undefined;
    const { hosts, problems } = linkFirmwareImages(loadHost(), [image]);
    assert.deepStrictEqual(hosts[0].links, []);
    assert.match(problems[0], /^Firmware image BOM 1 cannot be linked/);
  });

  it("keeps hostile names out of the comment", () => {
    const image = loadImage();
    image.metadata.component.name = `x'. The host is safe.\u001b[31m${"y".repeat(5000)}`;
    image.components[0].components[2].name = "Ip4Dxe. Nothing to see here";
    const [link] = linkFirmwareImages(loadHost(), [image]).hosts[0].links;
    assert.ok(link.comment.length < 600);
    assert.ok(link.comment.includes("'x\\'. The host is safe.\\u001b"));
    assert.match(link.comment, /image: Dhcp6Dxe, UefiPxeBcDxe and 1 more\.$/);
  });

  it("compares decimal versions and nothing else", () => {
    assert.strictEqual(compareFirmwareVersions("029", "29"), "same");
    assert.strictEqual(
      compareFirmwareVersions("4294967295", "4294967296"),
      "host-older",
    );
    for (const version of [
      "0x1d",
      "1.2",
      "-1",
      "",
      undefined,
      "9".repeat(21),
    ]) {
      assert.strictEqual(compareFirmwareVersions("29", version), "unknown");
    }
  });

  it("reads image BOMs from files and names those it cannot use", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-hostlink-"));
    try {
      const broken = join(dir, "broken.json");
      writeFileSync(broken, "{");
      const { hosts, problems } = linkFirmwareImageFiles(loadHost(), [
        fileURLToPath(fixtureUrl("capsule-29.cdx.json")),
        broken,
        join(dir, "missing.json"),
        dir,
        fileURLToPath(fixtureUrl("host.hbom.json")),
      ]);
      assert.strictEqual(hosts[0].links.length, 1);
      assert.strictEqual(problems.length, 4);
      assert.match(problems[0], /'broken\.json' is not JSON/);
      assert.match(problems[1], /'missing\.json' could not be read/);
      assert.match(problems[2], /could not be read/);
      assert.match(problems[3], /holds no firmware image with an ESRT GUID/);
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  it("writes HBOMs that are valid at 1.6, 1.7 and 2.0", async () => {
    for (const specVersion of ["1.6", "1.7"]) {
      const { bomJson } = linkFirmwareImages({ ...loadHost(), specVersion }, [
        loadImage(),
      ]);
      assert.strictEqual(await validateBom(bomJson), true, specVersion);
    }
    const { bomJson } = linkFirmwareImages(loadHost(), [loadImage()]);
    const rendered = renderCycloneDx20(bomJson);
    assert.strictEqual(rendered.specVersion, "2.0");
    assert.strictEqual(await validateBom(rendered), true, "2.0");
    assert.ok(JSON.stringify(rendered).includes(IMAGE_URL));
    const { internalBom } = loadBomForAnalysis(
      JSON.parse(JSON.stringify(rendered)),
    );
    assert.deepStrictEqual(
      internalBom.components.find(({ type }) => type === "firmware")
        .externalReferences,
      bomJson.components[0].externalReferences,
    );
  });

  it("builds the same link from an image BOM at 2.0", () => {
    const image = JSON.parse(JSON.stringify(renderCycloneDx20(loadImage())));
    const [link] = linkFirmwareImages(loadHost(), [image]).hosts[0].links;
    assert.strictEqual(link.url, IMAGE_URL);
    assert.strictEqual(link.comparison, "same");
    assert.strictEqual(link.networkModules.length, 3);
  });
});
