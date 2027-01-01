import { assert, describe, it } from "poku";

import {
  getContainerFileInventoryStats,
  getPropertyValue,
  getSourceDerivedCryptoComponents,
  getUnpackagedExecutableComponents,
  getUnpackagedSharedLibraryComponents,
} from "./inventoryStats.js";

describe("inventoryStats helpers", () => {
  const components = [
    {
      type: "file",
      name: "demo",
      properties: [{ name: "internal:is_executable", value: "true" }],
    },
    {
      type: "file",
      name: "libdemo.so",
      properties: [{ name: "internal:is_shared_library", value: "true" }],
    },
    {
      type: "file",
      name: "README.md",
      properties: [{ name: "internal:is_executable", value: "false" }],
    },
    {
      type: "cryptographic-asset",
      name: "sha-512",
      properties: [
        { name: "cdx:crypto:sourceType", value: "js-ast:node:crypto" },
      ],
    },
    {
      type: "cryptographic-asset",
      name: "cert.pem",
      properties: [{ name: "cdx:crypto:sourceType", value: "certificate" }],
    },
    {
      type: "cryptographic-asset",
      name: "Ed25519",
      properties: [{ name: "cdx:crypto:sourceType", value: "jwk-file" }],
    },
  ];

  it("getPropertyValue() reads properties from arrays and component objects", () => {
    assert.strictEqual(
      getPropertyValue(components[0], "internal:is_executable"),
      "true",
    );
    assert.strictEqual(
      getPropertyValue(components[0].properties, "internal:is_executable"),
      "true",
    );
    assert.strictEqual(getPropertyValue({}, "missing"), undefined);
  });

  it("filters unpackaged executable and shared-library file components", () => {
    assert.deepStrictEqual(
      getUnpackagedExecutableComponents(components).map(
        (component) => component.name,
      ),
      ["demo"],
    );
    assert.deepStrictEqual(
      getUnpackagedSharedLibraryComponents(components).map(
        (component) => component.name,
      ),
      ["libdemo.so"],
    );
  });

  it("filters source-derived crypto components", () => {
    assert.deepStrictEqual(
      getSourceDerivedCryptoComponents(components).map(
        (component) => component.name,
      ),
      // A JWK key the scan read is source-derived too; its source type
      // names the file kind, not a call (issue 5015).
      ["sha-512", "Ed25519"],
    );
  });

  it("leaves out the files that a package provides", () => {
    const file = (ref, kind) => ({
      type: "file",
      name: ref,
      "bom-ref": ref,
      properties: [{ name: `internal:is_${kind}`, value: "true" }],
    });
    const stats = getContainerFileInventoryStats(
      [
        file("owned", "executable"),
        file("free", "executable"),
        file("libowned", "shared_library"),
        file("libfree", "shared_library"),
      ],
      [
        { ref: "pkg:deb/debian/demo@1", provides: ["owned", "libowned"] },
        // Depending on a file does not package it.
        { ref: "pkg:oci/demo@1", dependsOn: ["owned", "free", "libfree"] },
      ],
    );
    const names = (found) => found.map(({ name }) => name);
    assert.deepStrictEqual(names(stats.unpackagedExecutables), ["free"]);
    assert.deepStrictEqual(names(stats.unpackagedSharedLibraries), ["libfree"]);
    assert.strictEqual(stats.unpackagedExecutableCount, 1);
    assert.strictEqual(stats.unpackagedSharedLibraryCount, 1);
  });

  it("summarizes unpackaged container file inventory counts", () => {
    assert.deepStrictEqual(getContainerFileInventoryStats(components), {
      unpackagedExecutables: [components[0]],
      unpackagedSharedLibraries: [components[1]],
      unpackagedExecutableCount: 1,
      unpackagedSharedLibraryCount: 1,
    });
  });
});
