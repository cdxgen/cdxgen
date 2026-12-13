// Source-tree hygiene of the crypto scan (issue 5032): a call site that
// survives in both src/ and the compiled output is counted once, from the
// source, and a component whose every use sits in a test tree carries the
// cdx:crypto:testOnly property. The committed fixture holds a src/ and a
// dist/ copy of the same WebCrypto call plus a spec-only digest.

import { resolve } from "node:path";

import { assert, describe, it } from "poku";

import { collectSourceCryptoComponents, isTestScopePath } from "./cbomutils.js";

const FIXTURE = resolve("test", "data", "cbom-src-dist-tree");

const componentByRefPrefix = (components, prefix) =>
  components.find((component) => component["bom-ref"].startsWith(prefix));

describe("isTestScopePath()", () => {
  it("matches the test directories and the test file names", () => {
    for (const path of [
      "test/crypto.js",
      "tests/crypto.js",
      "__tests__/crypto.js",
      "tap/t.js",
      "test-d/types.ts",
      "spec/crypto_helpers.js",
      "pkg/spec/helper.js",
      "crypto.test.js",
      "crypto.spec.ts",
      "crypto.tests.js",
      "test_crypto.js",
      "spec_crypto.ts",
    ]) {
      assert.ok(isTestScopePath(path), `${path} is test scope`);
    }
  });

  it("leaves shipped code alone", () => {
    for (const path of [
      "src/crypto.js",
      "src/contest.py",
      "src/test-utils.js",
      "lib/index.js",
      "dist/crypto.js",
      "test-utils.js",
      "attestation.js",
    ]) {
      assert.ok(!isTestScopePath(path), `${path} is not test scope`);
    }
  });

  it("reads Windows separators", () => {
    assert.ok(isTestScopePath("spec\\crypto_helpers.js"));
    assert.ok(!isTestScopePath("src\\crypto.js"));
  });
});

describe("the src/dist call-site dedupe", () => {
  it("keeps the source occurrence and drops the build-output copy", async () => {
    const result = await collectSourceCryptoComponents(FIXTURE, {
      deep: true,
      evidence: true,
      specVersion: 1.7,
    });
    const sha256 = componentByRefPrefix(
      result.components,
      "crypto/algorithm/SHA-256",
    );
    assert.ok(sha256, "the SHA-256 identity was detected");
    const locations = (sha256.evidence?.occurrences || []).map(
      (occurrence) => occurrence.location,
    );
    assert.ok(
      locations.includes("src/crypto.js"),
      `the source occurrence is kept: ${JSON.stringify(locations)}`,
    );
    assert.ok(
      !locations.some((location) => location.startsWith("dist/")),
      `the build-output copy is dropped: ${JSON.stringify(locations)}`,
    );
  });

  it("keeps the build output when the tree has no src directory", async () => {
    const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import(
      "node:fs"
    );
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-dist-only-"));
    try {
      mkdirSync(join(dir, "dist"), { recursive: true });
      writeFileSync(
        join(dir, "dist", "crypto.js"),
        "const crypto = require('node:crypto');\nasync function digest(data) {\n  return crypto.subtle.digest('SHA-256', data);\n}\nmodule.exports = { digest };\n",
      );
      const result = await collectSourceCryptoComponents(dir, {
        deep: true,
        evidence: true,
        specVersion: 1.7,
      });
      const sha256 = componentByRefPrefix(
        result.components,
        "crypto/algorithm/SHA-256",
      );
      assert.ok(sha256, "the dist-only tree still reports the algorithm");
      const locations = (sha256.evidence?.occurrences || []).map(
        (occurrence) => occurrence.location,
      );
      assert.ok(
        locations.some((location) =>
          location.replaceAll("\\", "/").endsWith("dist/crypto.js"),
        ),
        `the dist occurrence is kept: ${JSON.stringify(locations)}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the src/dist dedupe for a TypeScript source tree", () => {
  const scan = async (files) => {
    const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import(
      "node:fs"
    );
    const { tmpdir } = await import("node:os");
    const { dirname, join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-ts-dist-"));
    try {
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, file)), { recursive: true });
        writeFileSync(join(dir, file), text);
      }
      const result = await collectSourceCryptoComponents(dir, {
        deep: true,
        evidence: true,
        specVersion: 1.7,
      });
      const sha256 = componentByRefPrefix(
        result.components,
        "crypto/algorithm/SHA-256",
      );
      return (sha256?.evidence?.occurrences || []).map(
        (occurrence) => occurrence.location,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const call = "crypto.subtle.digest('SHA-256', data);\n";

  it("drops the compiled .js copy of a .ts source", async () => {
    const locations = await scan({
      "src/a.ts": `export const f = (data: Uint8Array) => ${call}`,
      "dist/a.js": `export const f = (data) => ${call}`,
    });
    assert.deepStrictEqual(locations, ["src/a.ts"]);
  });

  it("keeps a build-output file whose source has another name", async () => {
    const locations = await scan({
      "src/a.ts": `export const f = (data: Uint8Array) => ${call}`,
      "dist/b.js": `export const f = (data) => ${call}`,
    });
    assert.deepStrictEqual(locations.sort(), ["dist/b.js", "src/a.ts"]);
  });
});

describe("the cdx:crypto:testOnly property", () => {
  it("marks an algorithm only the specs use and leaves the others alone", async () => {
    const result = await collectSourceCryptoComponents(FIXTURE, {
      deep: true,
      evidence: true,
      specVersion: 1.7,
    });
    const sha512 = componentByRefPrefix(
      result.components,
      "crypto/algorithm/SHA-512",
    );
    assert.ok(sha512, "the spec-only SHA-512 identity was detected");
    assert.ok(
      (sha512.properties || []).some(
        (property) =>
          property.name === "cdx:crypto:testOnly" && property.value === "true",
      ),
      "the spec-only algorithm is marked testOnly",
    );
    const sha256 = componentByRefPrefix(
      result.components,
      "crypto/algorithm/SHA-256",
    );
    assert.ok(
      !(sha256.properties || []).some(
        (property) => property.name === "cdx:crypto:testOnly",
      ),
      "an algorithm with a use in src is not marked",
    );
  });
});
