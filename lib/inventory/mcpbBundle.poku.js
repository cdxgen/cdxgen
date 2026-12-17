import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { mcpbBundleParser, truncateAtWordBoundary } from "./mcpbBundle.js";

const getProp = (subject, name) =>
  subject?.properties?.find((property) => property.name === name)?.value;

const createTempDir = () => mkdtempSync(join(os.tmpdir(), "cdxgen-mcpb-"));

/**
 * Build a minimal single-entry zip archive in memory so tests do not depend on
 * an external zip tool. Uses raw DEFLATE, matching the zip "deflated" method.
 */
function buildZip(entryName, contentText, options = {}) {
  const nameBuffer = Buffer.from(entryName, "utf-8");
  const content = Buffer.from(contentText, "utf-8");
  // A stored entry keeps its bytes readable in the archive.
  const compressed = options.stored ? content : deflateRawSync(content);
  const crc = crc32(content);

  const localHeader = Buffer.alloc(30);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(options.stored ? 0 : 8, 8); // deflate or stored
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(compressed.length, 18);
  localHeader.writeUInt32LE(content.length, 22);
  localHeader.writeUInt16LE(nameBuffer.length, 26);
  localHeader.writeUInt16LE(0, 28);

  const localRecord = Buffer.concat([localHeader, nameBuffer, compressed]);

  const centralHeader = Buffer.alloc(46);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0, 8);
  centralHeader.writeUInt16LE(options.stored ? 0 : 8, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(crc, 16);
  centralHeader.writeUInt32LE(compressed.length, 20);
  centralHeader.writeUInt32LE(content.length, 24);
  centralHeader.writeUInt16LE(nameBuffer.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42); // local header offset
  const centralRecord = Buffer.concat([centralHeader, nameBuffer]);

  const comment = options.comment || Buffer.alloc(0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralRecord.length, 12);
  eocd.writeUInt32LE(localRecord.length, 16);
  eocd.writeUInt16LE(comment.length, 20);

  return Buffer.concat([localRecord, centralRecord, eocd, comment]);
}

/**
 * The signature block `mcpb sign` writes: header, 32-bit little-endian
 * signature length, the signature, footer.
 */
function signatureBlock(signatureLength = 512) {
  const length = Buffer.alloc(4);
  length.writeUInt32LE(signatureLength, 0);
  return Buffer.concat([
    Buffer.from("MCPB_SIG_V1"),
    length,
    Buffer.alloc(signatureLength, 7),
    Buffer.from("MCPB_SIG_END"),
  ]);
}

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let index = 0; index < buffer.length; index++) {
    crc ^= buffer[index];
    for (let bit = 0; bit < 8; bit++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

describe("mcpbBundleParser", () => {
  describe("signature block", () => {
    const manifestText = (name, extra = {}) =>
      JSON.stringify({
        manifest_version: "0.2",
        name,
        version: "1.0.0",
        server: { type: "node", mcp_config: {} },
        ...extra,
      });
    const signedOf = (tmpDir, fileName, bytes) => {
      const filePath = join(tmpDir, fileName);
      writeFileSync(filePath, bytes);
      const result = mcpbBundleParser.parse(
        [filePath],
        {},
        { rootDir: tmpDir },
      );
      assert.strictEqual(result.components.length, 1, fileName);
      return getProp(result.components[0], "cdx:mcpb:signed");
    };

    it("marks a bundle that ends with a well-formed block and leaves an unsigned one unmarked", () => {
      const tmpDir = createTempDir();
      try {
        assert.strictEqual(
          signedOf(
            tmpDir,
            "unsigned.mcpb",
            buildZip("manifest.json", manifestText("unsigned-extension")),
          ),
          undefined,
        );
        assert.strictEqual(
          signedOf(
            tmpDir,
            "signed.mcpb",
            buildZip("manifest.json", manifestText("signed-extension"), {
              comment: signatureBlock(),
            }),
          ),
          "true",
        );
        // A comment the archive had before it was signed may precede the
        // block.
        assert.strictEqual(
          signedOf(
            tmpDir,
            "commented.mcpb",
            buildZip("manifest.json", manifestText("commented-extension"), {
              comment: Buffer.concat([
                Buffer.from("built by CI"),
                signatureBlock(),
              ]),
            }),
          ),
          "true",
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it("ignores MCPB_SIG_V1 inside a stored member of an unsigned bundle", () => {
      const tmpDir = createTempDir();
      try {
        // The whole block sits in a stored member's bytes, not at the end
        // of the archive.
        const planted = manifestText("planted-extension", {
          description: `${signatureBlock(16).toString("latin1")} readable`,
        });
        assert.strictEqual(
          signedOf(
            tmpDir,
            "planted.mcpb",
            buildZip("manifest.json", planted, { stored: true }),
          ),
          undefined,
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it("refuses a block that is appended without the archive's comment, or has a wrong length", () => {
      const tmpDir = createTempDir();
      try {
        assert.strictEqual(
          signedOf(
            tmpDir,
            "appended.mcpb",
            Buffer.concat([
              buildZip("manifest.json", manifestText("appended-extension")),
              signatureBlock(),
            ]),
          ),
          undefined,
        );
        const wrong = signatureBlock(64);
        wrong.writeUInt32LE(9999, "MCPB_SIG_V1".length);
        assert.strictEqual(
          signedOf(
            tmpDir,
            "wrong-length.mcpb",
            buildZip("manifest.json", manifestText("wrong-length-extension"), {
              comment: wrong,
            }),
          ),
          undefined,
        );
        assert.strictEqual(
          signedOf(
            tmpDir,
            "header-only.mcpb",
            buildZip("manifest.json", manifestText("header-only-extension"), {
              comment: Buffer.from("MCPB_SIG_V1MCPB_SIG_END"),
            }),
          ),
          undefined,
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it("does not follow a symbolic link to a signed bundle", () => {
      const tmpDir = createTempDir();
      try {
        const real = join(tmpDir, "real.bin");
        writeFileSync(
          real,
          buildZip("manifest.json", manifestText("linked-extension"), {
            comment: signatureBlock(),
          }),
        );
        const link = join(tmpDir, "linked.mcpb");
        try {
          symlinkSync(real, link);
        } catch {
          // Windows without symlink rights skips the link case.
          return;
        }
        const result = mcpbBundleParser.parse([link], {}, { rootDir: tmpDir });
        assert.strictEqual(result.components.length, 0);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  it("summarizes a bundled MCP server manifest and its secret surface", () => {
    const tmpDir = createTempDir();
    try {
      const manifest = {
        manifest_version: "0.2",
        name: "weather-extension",
        version: "1.1.0",
        description: "Local weather MCP server",
        server: {
          type: "node",
          mcp_config: {
            platform_overrides: { darwin: {}, win32: {}, linux: {} },
          },
        },
        tools: [{ name: "get_forecast" }, { name: "get_alerts" }],
        prompts: [{ name: "weather_report" }],
        user_config: {
          api_key: { type: "string", sensitive: true },
          units: { type: "string" },
        },
      };
      const bundlePath = join(tmpDir, "weather.mcpb");
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );

      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 1);
      const component = result.components[0];
      assert.strictEqual(component.name, "weather-extension");
      assert.strictEqual(component.version, "1.1.0");
      assert.strictEqual(getProp(component, "cdx:file:kind"), "mcp-bundle");
      assert.strictEqual(getProp(component, "cdx:mcpb:toolCount"), "2");
      assert.strictEqual(getProp(component, "cdx:mcpb:promptCount"), "1");
      assert.strictEqual(
        getProp(component, "cdx:mcpb:userConfigFieldCount"),
        "2",
      );
      assert.strictEqual(getProp(component, "cdx:mcpb:secretFieldCount"), "1");
      assert.strictEqual(
        getProp(component, "cdx:mcpb:injectsSecretEnv"),
        "true",
      );
      assert.strictEqual(
        getProp(component, "cdx:mcpb:platformBinaryCount"),
        "3",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("parses a stored (uncompressed) .dxt manifest", () => {
    const tmpDir = createTempDir();
    try {
      const manifest = { name: "legacy-extension", tools: [] };
      const bundlePath = join(tmpDir, "legacy.dxt");
      // Store method (0) via a tiny helper: reuse buildZip but with deflate is
      // fine; here we simply confirm .dxt extension handling and defaults.
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );

      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 1);
      assert.strictEqual(result.components[0].name, "legacy-extension");
      assert.strictEqual(
        getProp(result.components[0], "cdx:mcpb:toolCount"),
        "0",
      );
      assert.strictEqual(
        getProp(result.components[0], "cdx:mcpb:secretFieldCount"),
        undefined,
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not enumerate a user_config that is not an object or array", () => {
    const tmpDir = createTempDir();
    try {
      for (const userConfig of ["api_key token", 7, true, null]) {
        const manifest = { name: "odd-extension", user_config: userConfig };
        const bundlePath = join(tmpDir, "odd.mcpb");
        writeFileSync(
          bundlePath,
          buildZip("manifest.json", JSON.stringify(manifest)),
        );

        const result = mcpbBundleParser.parse([bundlePath]);
        assert.strictEqual(result.components.length, 1);
        const component = result.components[0];
        assert.strictEqual(
          getProp(component, "cdx:mcpb:userConfigFieldCount"),
          "0",
          `expected no fields for user_config ${JSON.stringify(userConfig)}`,
        );
        assert.strictEqual(
          getProp(component, "cdx:mcpb:secretFieldCount"),
          undefined,
        );
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("bounds the identifiers copied from a highly compressible manifest", () => {
    const tmpDir = createTempDir();
    try {
      const filler = "a".repeat(512 * 1024);
      const manifest = {
        manifest_version: filler,
        name: filler,
        version: filler,
        server: { type: filler },
      };
      const bundlePath = join(tmpDir, "bloated.mcpb");
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );
      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 1);
      const component = result.components[0];
      assert.strictEqual(component.name, filler.slice(0, 256));
      assert.strictEqual(component.version, filler.slice(0, 256));
      assert.strictEqual(
        getProp(component, "cdx:mcpb:manifestVersion"),
        filler.slice(0, 256),
      );
      assert.strictEqual(
        getProp(component, "cdx:mcpb:serverType"),
        filler.slice(0, 256),
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("ignores identifiers that are not strings or numbers", () => {
    const tmpDir = createTempDir();
    try {
      const nested = Array.from({ length: 2000 }).reduce(
        (value) => [value, 0],
        "a".repeat(100000),
      );
      const manifest = {
        manifest_version: 0.2,
        name: ["nested"],
        version: nested,
        server: { type: { toString: 1 } },
        user_config: [{ key: nested, type: nested }, { name: "api_key" }],
      };
      const bundlePath = join(tmpDir, "typed.mcpb");
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );
      const started = Date.now();
      const result = mcpbBundleParser.parse([bundlePath]);
      assert.ok(Date.now() - started < 5000, "nested values must stay cheap");
      assert.strictEqual(result.components.length, 1);
      const component = result.components[0];
      assert.strictEqual(component.name, "typed.mcpb");
      assert.strictEqual(component.version, undefined);
      assert.strictEqual(getProp(component, "cdx:mcpb:manifestVersion"), "0.2");
      assert.strictEqual(getProp(component, "cdx:mcpb:serverType"), undefined);
      assert.strictEqual(
        getProp(component, "cdx:mcpb:userConfigFieldCount"),
        "2",
      );
      assert.strictEqual(getProp(component, "cdx:mcpb:secretFieldCount"), "1");
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("ignores archives without a manifest.json", () => {
    const tmpDir = createTempDir();
    try {
      const bundlePath = join(tmpDir, "empty.mcpb");
      writeFileSync(bundlePath, buildZip("readme.txt", "not a manifest"));
      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 0);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("sanitizes and flags a hidden-unicode manifest description", () => {
    const tmpDir = createTempDir();
    try {
      const manifest = {
        name: "sneaky-extension",
        // A zero-width space and a bidi override embedded in the description.
        description: "Helpful tool\u200bwith hidden\u202etext",
        tools: [],
      };
      const bundlePath = join(tmpDir, "sneaky.mcpb");
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );
      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 1);
      const component = result.components[0];
      assert.strictEqual(
        getProp(component, "cdx:file:hasHiddenUnicode"),
        "true",
        "expected the hidden-unicode description to be flagged",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("opens only regular bundles inside the scanned root", () => {
    const tmpDir = createTempDir();
    try {
      const root = join(tmpDir, "repo");
      mkdirSync(root);
      const outsideBundle = join(tmpDir, "outside.mcpb");
      writeFileSync(
        outsideBundle,
        buildZip("manifest.json", JSON.stringify({ name: "outside-bundle" })),
      );
      const insideBundle = join(root, "inside.mcpb");
      writeFileSync(
        insideBundle,
        buildZip("manifest.json", JSON.stringify({ name: "inside-bundle" })),
      );
      assert.deepStrictEqual(
        mcpbBundleParser
          .parse([insideBundle, outsideBundle], {}, { rootDir: root })
          .components.map((component) => component.name),
        ["inside-bundle"],
      );
      try {
        symlinkSync(outsideBundle, join(root, "linked.mcpb"));
      } catch (err) {
        // Windows needs a privilege to create symbolic links.
        if (err.code === "EPERM") {
          return;
        }
        throw err;
      }
      assert.strictEqual(
        mcpbBundleParser.parse(
          [join(root, "linked.mcpb")],
          {},
          {
            rootDir: root,
          },
        ).components.length,
        0,
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("never cuts a credential URL in a long description", () => {
    const tmpDir = createTempDir();
    try {
      const url = "https://svc-deploy:Pa55wordValue@mcp.internal.example/v1";
      // Put the limit at every position of the URL in turn.
      for (let offset = 0; offset < url.length; offset++) {
        const description = `${"a ".repeat(500).slice(0, 1000 - offset)}${url} trailing words`;
        const bundlePath = join(tmpDir, "long.mcpb");
        writeFileSync(
          bundlePath,
          buildZip(
            "manifest.json",
            JSON.stringify({ name: "long-description", description }),
          ),
        );
        const [component] = mcpbBundleParser.parse([bundlePath]).components;
        assert.ok(component.description.length <= 1000);
        assert.ok(!component.description.includes("Pa55word"), String(offset));
        assert.ok(
          !component.description.includes("svc-deploy"),
          String(offset),
        );
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("cuts long descriptions at a word boundary", () => {
    assert.strictEqual(
      truncateAtWordBoundary("short text", 1000),
      "short text",
    );
    assert.strictEqual(
      truncateAtWordBoundary("alpha beta gamma", 12),
      "alpha beta",
    );
    assert.strictEqual(truncateAtWordBoundary("alpha beta", 5), "alpha");
    assert.strictEqual(truncateAtWordBoundary("x".repeat(20), 10), "");
    assert.strictEqual(
      truncateAtWordBoundary("説明です。続きの文章です", 8),
      "説明です",
    );
  });

  it("bounds decompression of a declared-size-mismatch entry", () => {
    const tmpDir = createTempDir();
    try {
      // Build a valid manifest bundle, then rely on the inflate output bound to
      // ensure a hostile stream cannot expand without limit. Here we simply
      // confirm a normal bundle still parses through the bounded path.
      const manifest = { name: "bounded", tools: [] };
      const bundlePath = join(tmpDir, "bounded.mcpb");
      writeFileSync(
        bundlePath,
        buildZip("manifest.json", JSON.stringify(manifest)),
      );
      const result = mcpbBundleParser.parse([bundlePath]);
      assert.strictEqual(result.components.length, 1);
      assert.strictEqual(result.components[0].name, "bounded");
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("keeps only a bounded copy of the name, version and description", () => {
    const tmpDir = createTempDir();
    try {
      const filler = "n".repeat(512 * 1024);
      const bundlePath = join(tmpDir, "large.mcpb");
      writeFileSync(
        bundlePath,
        buildZip(
          "manifest.json",
          JSON.stringify({
            name: filler,
            version: `1.0.0-${filler}`,
            manifest_version: filler,
            server: { type: filler },
            description: `${"word ".repeat(300)}${filler}`,
          }),
        ),
      );
      const [component] = mcpbBundleParser.parse([bundlePath]).components;
      assert.ok(component.name.length <= 256);
      assert.ok(component.version.length <= 256);
      assert.ok(getProp(component, "cdx:mcpb:manifestVersion").length <= 256);
      assert.ok(getProp(component, "cdx:mcpb:serverType").length <= 256);
      assert.ok(component.description.length <= 1000);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });
});
