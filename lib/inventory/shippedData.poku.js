// An unreadable table of data/ used to leave these modules with an empty one,
// which changed the BOM without a word: MIT, a "Permissive" license, was
// reported as "Unstated License".

import { readFileSync } from "node:fs";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { enhanceBom } from "./licenseEnhancer.js";

// Load a module in a tree where one data file is missing or damaged.
const withBrokenFile = (modulePath, fileName, content) =>
  esmock(
    modulePath,
    {},
    {
      "node:fs": {
        readFileSync: (file, ...args) => {
          if (path.basename(String(file)) !== fileName) {
            return readFileSync(file, ...args);
          }
          if (content === undefined) {
            throw Object.assign(new Error("ENOENT: no such file"), {
              code: "ENOENT",
            });
          }
          return content;
        },
      },
    },
  );

const namesFile = (fileName) => (err) =>
  err.name === "DataFileError" && err.message.includes(fileName);

const mitBom = () => ({
  components: [
    { type: "library", name: "a", licenses: [{ license: { id: "MIT" } }] },
  ],
});

describe("shipped data files", () => {
  it("categorise MIT as Permissive", () => {
    const bom = mitBom();
    enhanceBom(bom, { licenseEnrich: true, specVersion: 1.6 });
    const category = bom.components[0].licenses[0].license.properties.find(
      (property) => property.name === "cdx:license:category",
    );
    assert.strictEqual(category?.value, "Permissive");
  });

  for (const fileName of ["license-db.json.gz", "spdx-license-list.json"]) {
    for (const content of [undefined, "not json"]) {
      it(`stop license enhancement when ${fileName} is ${content ? "damaged" : "missing"}`, async () => {
        const module = await withBrokenFile(
          "./licenseEnhancer.js",
          fileName,
          content,
        );
        assert.throws(
          () =>
            module.enhanceBom(mitBom(), {
              licenseEnrich: true,
              specVersion: 1.6,
            }),
          namesFile(fileName),
        );
      });
    }
  }

  it("do not turn a missing table into an invalid expression", async () => {
    for (const fileName of [
      "license-db.json.gz",
      "spdx-license-list.json",
      "license-aliases.json.gz",
    ]) {
      const module = await withBrokenFile("./spdxExpression.js", fileName);
      const use =
        fileName === "license-aliases.json.gz"
          ? () => module.correctLicenseId("apache2")
          : () => module.parseSpdxExpression("Foo-1.0 OR MIT");
      assert.throws(use, namesFile(fileName));
      // and again, rather than carrying on with a half built lookup
      assert.throws(use, namesFile(fileName));
    }
  });

  for (const [modulePath, fileName, use] of [
    [
      "./containerRisk.js",
      "container-knowledge-index.json",
      (module) => module.getContainerRiskMetadata("bash"),
    ],
    [
      "./gtfobins.js",
      "gtfobins-index.json",
      (module) => module.createGtfoBinsProperties("bash"),
    ],
    [
      "./lolbas.js",
      "lolbas-index.json",
      (module) => module.getLolbasMetadata("certutil.exe"),
    ],
  ]) {
    it(`leave ${modulePath} importable, and fail on first use`, async () => {
      for (const content of [undefined, '{"entries":{}}']) {
        const module = await withBrokenFile(modulePath, fileName, content);
        assert.throws(() => use(module), namesFile(fileName));
      }
    });
  }
});
