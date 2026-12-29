/**
 * Tests for the firmware views of cdxi. The expected text of the fixtures is
 * in test/data/firmware/rules/*.view.txt.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { flattenComponents } from "./componentTree.js";
import {
  firmwareEmbeddedSboms,
  firmwareKeys,
  firmwareModules,
  firmwareTree,
  firmwareTreeLines,
  formatFirmwareSize,
  isFirmwareBom,
} from "./firmwareView.js";

const fixtures = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../test/data/firmware/rules",
);
const read = (name) => readFileSync(join(fixtures, name), "utf-8");
const readBom = (name) => JSON.parse(read(`${name}.bom.json`));

const SHA = "a".repeat(64);
const property = (name, value) => ({ name: `cdx:firmware:${name}`, value });
const component = (path, container, name = path) => ({
  type: "firmware",
  name,
  "bom-ref": `firmware:${SHA}#${path}`,
  properties: [
    property("kind", "volume"),
    property("path", path),
    property("container", container),
  ],
});

const rowsText = (rows) => rows.map((row) => row.join(" | "));

function allViews(bom) {
  const keys = firmwareKeys(bom);
  return `${[
    ".firmware",
    ...firmwareTreeLines(bom),
    "",
    ".firmwaremodules",
    ...rowsText(firmwareModules(bom).rows),
    "",
    ".firmwaresboms",
    ...rowsText(firmwareEmbeddedSboms(bom).rows),
    "",
    ".firmwarekeys",
    ...rowsText(keys.variables),
    ...rowsText(keys.certificates),
  ].join("\n")}\n`;
}

describe("firmware views of the fixtures", () => {
  for (const name of ["uefi", "embedded-linux"]) {
    const expected = read(`${name}.view.txt`).replace(/\r\n/g, "\n");

    it(`shows ${name} as recorded`, () => {
      assert.strictEqual(allViews(readBom(name)), expected);
    });

    it(`shows ${name} the same after another tool flattened it`, () => {
      const bom = readBom(name);
      bom.components = flattenComponents(bom.components).map(
        ({ components, ...rest }) => rest,
      );
      assert.strictEqual(allViews(bom), expected);
    });

    it(`draws ${name} the same with other bom-refs`, () => {
      const bom = readBom(name);
      const parts = flattenComponents(bom.components);
      const tree = firmwareTreeLines(bom);
      bom.components = parts.map(({ components, ...rest }, at) => ({
        ...rest,
        "bom-ref": `ref-${at}`,
      }));
      bom.metadata.component["bom-ref"] = "root";
      assert.deepStrictEqual(firmwareTreeLines(bom), tree);
    });
  }

  it("filters modules by name and by GUID", () => {
    const bom = readBom("uefi");
    const names = (filter) =>
      firmwareModules(bom, filter)
        .rows.slice(1)
        .map(([name]) => name);
    assert.deepStrictEqual(names("pxe"), ["UefiPxeBcDxe"]);
    assert.deepStrictEqual(names("{7c04a583-9E3E-4f1c-ad65-e05268d0b4d1}"), [
      "Shell",
    ]);
    assert.deepStrictEqual(names("absent"), []);
    assert.strictEqual(firmwareModules(bom, "absent").total, 5);
    assert.strictEqual(firmwareModules(bom).complete, false);
    assert.strictEqual(
      firmwareModules(readBom("embedded-linux")).complete,
      true,
    );
  });

  it("knows a firmware BOM from others", () => {
    assert.strictEqual(isFirmwareBom(readBom("uefi")), true);
    assert.strictEqual(isFirmwareBom({ components: [{ name: "a" }] }), false);
    assert.strictEqual(isFirmwareBom(undefined), false);
  });

  it("warns of a test key", () => {
    const key = component(
      "0.1",
      `firmware:${SHA}`,
      "DO NOT TRUST - AMI Test PK",
    );
    key.properties.push(property("variable", "PK"));
    const [, row] = firmwareKeys({ components: [key] }).certificates;
    assert.ok(row.at(-1), "the last column has the reason");
  });
});

describe("firmware views of hostile BOMs", () => {
  it("prints no control or bidirectional characters", () => {
    const bad = "\u001b]0;owned\u0007\u001b[31mred\r\n\u202egnp\u0000\u009b2J";
    const bom = readBom("uefi");
    const parts = [
      bom.metadata.component,
      ...flattenComponents(bom.components),
    ];
    for (const part of parts) {
      part.name = bad;
      part.version = bad;
      part.purl = bad;
      if (part.cryptoProperties) {
        part.cryptoProperties.certificateProperties.subjectName = bad;
      }
      for (const entry of part.properties) {
        if (!/:(?:kind|path|container)$/.test(entry.name)) {
          entry.value = bad;
        }
      }
      part.properties.push(
        property("diagnostic", bad),
        property("sbomSource", bad),
        property(`secureboot:${bad}:sha256`, bad),
      );
    }
    const text = allViews(bom);
    assert.doesNotMatch(
      text.replaceAll("\n", ""),
      /[\p{Cc}\u202a-\u202e\u2066-\u2069]/u,
    );
    assert.match(text, /\\u001b/);
    assert.ok(text.split("\n").length < 400, "a name cannot add lines");
  });

  it("ends for containers that name each other", () => {
    const ref = (path) => `firmware:${SHA}#${path}`;
    const bom = {
      components: [
        component("1", ref("2")),
        component("2", ref("3")),
        component("3", ref("1")),
        component("4", ref("4")),
        component("5", ref("2")),
      ],
    };
    const text = firmwareTreeLines(bom).join("\n");
    for (const name of ["1", "2", "3", "4", "5"]) {
      assert.strictEqual(
        [...text.matchAll(new RegExp(`(?:^|─ )${name} \\[`, "gm"))].length,
        1,
        name,
      );
    }
  });

  it("shows a part whose container is not in the BOM", () => {
    const orphan = component("9.1", `firmware:${SHA}#9`, "orphan");
    assert.strictEqual(firmwareTree({ components: [orphan] }).length, 1);
  });

  it("bounds the depth, the width and the number of lines", () => {
    const image = `firmware:${SHA}`;
    const wide = Array.from({ length: 300 }, (_, at) =>
      component(`${at}`, image),
    );
    const root = {
      ...component("", ""),
      name: "image",
      "bom-ref": image,
      properties: [property("kind", "image")],
    };
    const lines = firmwareTreeLines({
      metadata: { component: root },
      components: wide,
    });
    assert.strictEqual(lines.length, 252);
    assert.match(lines.at(-1), /50 more in image$/);

    const deep = Array.from({ length: 6000 }, (_, at) =>
      component(`${at}`, at ? `firmware:${SHA}#${at - 1}` : image),
    );
    const drawn = firmwareTreeLines({
      metadata: { component: root },
      components: deep,
    });
    assert.strictEqual(drawn.length, 5001);
    assert.ok(drawn.every((line) => line.length < 250));
  });

  it("accepts values of the wrong type", () => {
    const bom = {
      metadata: { component: { name: 5, properties: "none" } },
      components: [
        null,
        { name: null, components: "x", hashes: {}, properties: [null] },
        { properties: [property("kind", 7), property("size", {})] },
      ],
    };
    assert.ok(allViews(bom));
  });

  it("draws in ASCII on request", () => {
    const text = firmwareTreeLines(readBom("uefi"), { unicode: false }).join(
      "",
    );
    assert.doesNotMatch(text, /[^ -~]/);
  });
});

it("formatFirmwareSize() uses the units of the size", () => {
  assert.strictEqual(formatFirmwareSize("16777216"), "16 MiB");
  assert.strictEqual(formatFirmwareSize(512), "512 bytes");
  assert.strictEqual(formatFirmwareSize("1536"), "1.5 KiB");
  assert.strictEqual(formatFirmwareSize("-1"), "");
  assert.strictEqual(formatFirmwareSize(undefined), "");
});
