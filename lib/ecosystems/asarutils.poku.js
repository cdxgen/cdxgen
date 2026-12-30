import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as nodeFs from "node:fs";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import {
  createAsarFixture,
  writeElectronAsarIntegrityPlist,
} from "../../test/helpers/asar-fixture-builder.js";
import * as boundedFile from "../core/boundedFile.js";
import {
  cleanupAsarTempDir,
  extractAsarToTempDir,
  listAsarEntries,
  parseAsarArchive,
  readAsarArchiveHeaderSync,
  rewriteExtractedArchivePaths,
} from "./asarutils.js";
import { safeRmSync } from "./utils.js";

const baseTempDir = mkdtempSync(join(tmpdir(), "cdxgen-asar-poku-"));

function align4(value) {
  return value + ((4 - (value % 4)) % 4);
}

function makeStringPickle(value) {
  const valueBuffer = Buffer.from(value, "utf8");
  const alignedStringLength = align4(valueBuffer.length);
  const payloadLength = 4 + alignedStringLength;
  const buffer = Buffer.alloc(4 + payloadLength);
  buffer.writeUInt32LE(payloadLength, 0);
  buffer.writeInt32LE(valueBuffer.length, 4);
  valueBuffer.copy(buffer, 8);
  return buffer;
}

function makeSizePickle(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeUInt32LE(4, 0);
  buffer.writeUInt32LE(value, 4);
  return buffer;
}

function rewriteArchiveHeaderSync(archivePath, transformHeader) {
  const archiveBuffer = readFileSync(archivePath);
  const headerPickleSize = archiveBuffer.readUInt32LE(4);
  const headerBuffer = archiveBuffer.subarray(8, 8 + headerPickleSize);
  const headerStringLength = headerBuffer.readInt32LE(4);
  const headerString = headerBuffer.toString("utf8", 8, 8 + headerStringLength);
  const nextHeader = transformHeader(JSON.parse(headerString));
  const nextHeaderPickle = makeStringPickle(JSON.stringify(nextHeader));
  writeFileSync(
    archivePath,
    Buffer.concat([
      makeSizePickle(nextHeaderPickle.length),
      nextHeaderPickle,
      archiveBuffer.subarray(8 + headerPickleSize),
    ]),
  );
}

process.on("exit", () => {
  safeRmSync(baseTempDir, { force: true, recursive: true });
});

describe("extractAsarToTempDir()", () => {
  it("returns undefined when dry-run blocks ASAR extraction", async () => {
    const safeExtractArchive = sinon.stub().resolves(false);
    const { extractAsarToTempDir: extractAsarToTempDirMocked } = await esmock(
      "./asarutils.js",
      {
        "../core/activity.js": {
          DEBUG_MODE: false,
          isDryRun: false,
          recordActivity: sinon.stub(),
        },
        "../core/fs.js": {
          getTmpDir: sinon.stub().returns("/tmp"),
          safeCopyFileSync: sinon.stub(),
          safeExtractArchive,
          safeMkdirSync: sinon.stub(),
          safeMkdtempSync: sinon.stub().returns("/tmp/asar-deps-test"),
          safeRmSync: sinon.stub(),
          safeWriteSync: sinon.stub(),
        },
      },
    );

    const extractedDir = await extractAsarToTempDirMocked("/tmp/sample.asar");

    assert.strictEqual(extractedDir, undefined);
    sinon.assert.calledOnce(safeExtractArchive);
  });
});

// Evaluates the body in a child process, since a read of a FIFO blocks the
// thread that makes it, and the tests of this file share one environment. `asar` is this module and `path` the given path.
function runInChild(path, body, env = {}) {
  const script = `const asar = await import(${JSON.stringify(new URL("./asarutils.js", import.meta.url).href)});
const path = ${JSON.stringify(path)};
${body}`;
  // Under Deno, process.execPath is the deno binary, which evaluates a
  // module with `deno eval`.
  const evalArgs = globalThis.Deno
    ? ["eval", script]
    : ["--input-type=module", "-e", script];
  const result = spawnSync(process.execPath, evalArgs, {
    encoding: "utf8",
    env: { ...process.env, ...env },
    timeout: 20000,
  });
  assert.strictEqual(result.signal, null, "the read did not return");
  assert.strictEqual(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function propertyOf(subject, name) {
  return subject?.properties?.find((property) => property.name === name)?.value;
}

function entryNamed(analysis, entryPath) {
  return analysis.components.find(
    (component) => propertyOf(component, "cdx:asar:path") === entryPath,
  );
}

// Bytes with the entropy of ciphertext, the same on every run.
function pseudoRandomBytes(length, seed) {
  const blocks = [];
  for (let i = 0; i * 32 < length; i++) {
    blocks.push(createHash("sha256").update(`${seed}:${i}`).digest());
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function lengthPrefixed(...records) {
  return Buffer.concat(
    records.flatMap((record) => {
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32BE(record.length);
      return [prefix, record];
    }),
  );
}

describe("opaque entries", () => {
  const random = pseudoRandomBytes(16384, "payload");
  const parseEntries = async (name, contents) => {
    const archivePath = join(baseTempDir, `${name}.asar`);
    createAsarFixture(archivePath, {
      extraEntries: Object.fromEntries(
        Object.entries(contents).map(([entry, content]) => [
          entry,
          { content },
        ]),
      ),
    });
    return parseAsarArchive(archivePath, {});
  };

  it("reports random-looking data and counts its sealed records", async () => {
    const analysis = await parseEntries("opaque", {
      "resources/chain.bin": lengthPrefixed(
        pseudoRandomBytes(9000, "a"),
        pseudoRandomBytes(7000, "b"),
        pseudoRandomBytes(5000, "c"),
      ),
      "resources/plain.bin": random,
    });
    const chain = entryNamed(analysis, "resources/chain.bin");
    assert.strictEqual(propertyOf(chain, "cdx:asar:opaque"), "true");
    assert.strictEqual(propertyOf(chain, "cdx:asar:sealedRecordCount"), "3");
    const plain = entryNamed(analysis, "resources/plain.bin");
    assert.strictEqual(propertyOf(plain, "cdx:asar:opaque"), "true");
    assert.ok(Number(propertyOf(plain, "cdx:asar:entropy")) >= 7.9);
    assert.strictEqual(
      propertyOf(plain, "cdx:asar:sealedRecordCount"),
      undefined,
    );
    assert.strictEqual(
      propertyOf(analysis.parentComponent, "cdx:asar:hasOpaqueEntries"),
      "true",
    );
    assert.strictEqual(
      propertyOf(analysis.parentComponent, "cdx:asar:opaqueEntryCount"),
      "2",
    );
  });

  it("leaves known formats, text and small files alone", async () => {
    const png = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), random]);
    const analysis = await parseEntries("not-opaque", {
      "assets/icon.png": png,
      "assets/icon-without-extension": png,
      "assets/page.html.br": random,
      "assets/small.bin": random.subarray(0, 1024),
      "assets/base64.txt": Buffer.from(random.toString("base64")),
    });
    for (const component of analysis.components) {
      assert.strictEqual(propertyOf(component, "cdx:asar:opaque"), undefined);
    }
    assert.strictEqual(
      propertyOf(analysis.parentComponent, "cdx:asar:hasOpaqueEntries"),
      undefined,
    );
  });

  it("does not count records of a chain that misses the end of the file", async () => {
    const chain = lengthPrefixed(pseudoRandomBytes(9000, "a"));
    const analysis = await parseEntries("broken-chain", {
      "resources/chain.bin": Buffer.concat([chain, Buffer.from([1, 2, 3])]),
    });
    const entry = entryNamed(analysis, "resources/chain.bin");
    assert.strictEqual(propertyOf(entry, "cdx:asar:opaque"), "true");
    assert.strictEqual(
      propertyOf(entry, "cdx:asar:sealedRecordCount"),
      undefined,
    );
  });
});

it("parseAsarArchive reads a numeric version of the app as a string", async () => {
  const archivePath = join(baseTempDir, "numeric-version.asar");
  createAsarFixture(archivePath, {
    extraEntries: {
      "package.json": { content: '{"name": "num", "version": 1}' },
    },
  });
  const analysis = await parseAsarArchive(archivePath, { specVersion: 1.7 });
  assert.strictEqual(analysis.parentComponent.version, "1");
});

if (process.platform !== "win32") {
  describe("unpacked entries", () => {
    const secret = "outside-secret-value";
    const secretHash = createHash("sha256").update(secret).digest("hex");
    let count = 0;
    // An archive with the unpacked entries lib/a.txt and package.json, in a
    // scan root of its own, beside a directory that is not part of the scan.
    const makeCase = () => {
      const caseDir = join(baseTempDir, `unpacked-${count++}`);
      const outsideDir = join(caseDir, "outside");
      const scanRoot = join(caseDir, "scan");
      mkdirSync(join(outsideDir, "lib"), { recursive: true });
      mkdirSync(scanRoot);
      writeFileSync(join(outsideDir, "lib", "a.txt"), secret);
      writeFileSync(
        join(outsideDir, "package.json"),
        JSON.stringify({ name: secret, version: "9.9.9" }),
      );
      const archivePath = join(scanRoot, "app.asar");
      createAsarFixture(archivePath, {
        extraEntries: {
          "lib/a.txt": { content: "own content", unpacked: true },
        },
        unpackedPaths: ["package.json"],
      });
      return {
        archivePath,
        outsideDir,
        scanRoot,
        unpackedDir: `${archivePath}.unpacked`,
      };
    };
    const replaceWithLink = (target, linkPath) => {
      nodeFs.rmSync(linkPath, { force: true, recursive: true });
      nodeFs.symlinkSync(target, linkPath);
    };
    const refusedCases = {
      "a directory link that leaves the scan root": (c) =>
        replaceWithLink(c.outsideDir, c.unpackedDir),
      "a directory link to a sibling in the scan root": (c) => {
        nodeFs.cpSync(c.outsideDir, join(c.scanRoot, "sibling"), {
          recursive: true,
        });
        replaceWithLink("sibling", c.unpackedDir);
      },
      "entries that link out": (c) => {
        for (const name of ["lib/a.txt", "package.json"]) {
          replaceWithLink(join(c.outsideDir, name), join(c.unpackedDir, name));
        }
      },
      "a parent directory that links out": (c) => {
        replaceWithLink(join(c.outsideDir, "lib"), join(c.unpackedDir, "lib"));
        replaceWithLink(
          "../../outside/package.json",
          join(c.unpackedDir, "package.json"),
        );
      },
      "links out with a missing target": (c) => {
        for (const name of ["lib/a.txt", "package.json"]) {
          replaceWithLink(
            join(c.outsideDir, `${name}.none`),
            join(c.unpackedDir, name),
          );
        }
      },
    };
    for (const [title, prepare] of Object.entries(refusedCases)) {
      it(`refuses ${title}`, async () => {
        const testCase = makeCase();
        prepare(testCase);
        const { archivePath, scanRoot } = testCase;

        const analysis = await parseAsarArchive(archivePath, { scanRoot });

        for (const name of ["lib/a.txt", "package.json"]) {
          const entry = entryNamed(analysis, name);
          assert.strictEqual(
            propertyOf(entry, "cdx:asar:unreadableReason"),
            "refused",
          );
          assert.strictEqual(entry.hashes, undefined);
          assert.strictEqual(
            propertyOf(entry, "cdx:asar:integrityVerified"),
            undefined,
          );
          assert.ok(propertyOf(entry, "cdx:asar:declaredIntegrityHash"));
        }
        assert.ok(entryNamed(analysis, "src/main.js").hashes);
        assert.strictEqual(
          propertyOf(analysis.parentComponent, "cdx:asar:unreadableEntryCount"),
          "2",
        );
        const text = JSON.stringify(analysis);
        assert.ok(!text.includes(secret) && !text.includes(secretHash));

        const extractedDir = await extractAsarToTempDir(archivePath, {
          scanRoot,
        });
        assert.ok(existsSync(join(extractedDir, "src", "main.js")));
        assert.ok(!existsSync(join(extractedDir, "package.json")));
        assert.ok(!existsSync(join(extractedDir, "lib", "a.txt")));
        cleanupAsarTempDir(extractedDir);
      });
    }

    it("follows a link that stays inside the unpacked directory", async () => {
      const { archivePath, scanRoot, unpackedDir } = makeCase();
      nodeFs.renameSync(
        join(unpackedDir, "lib", "a.txt"),
        join(unpackedDir, "real.txt"),
      );
      nodeFs.symlinkSync("../real.txt", join(unpackedDir, "lib", "a.txt"));
      const analysis = await parseAsarArchive(archivePath, { scanRoot });
      assert.strictEqual(
        propertyOf(
          entryNamed(analysis, "lib/a.txt"),
          "cdx:asar:integrityVerified",
        ),
        "true",
      );
      assert.strictEqual(analysis.summary.unreadableEntryCount, 0);
    });

    it("keeps the inventory when an unpacked entry is missing", async () => {
      const { archivePath, scanRoot, unpackedDir } = makeCase();
      nodeFs.rmSync(join(unpackedDir, "lib"), { recursive: true });
      const analysis = await parseAsarArchive(archivePath, { scanRoot });
      assert.strictEqual(
        propertyOf(
          entryNamed(analysis, "lib/a.txt"),
          "cdx:asar:unreadableReason",
        ),
        "missing",
      );
      assert.ok(entryNamed(analysis, "package.json").hashes);
      assert.strictEqual(analysis.summary.integrityMismatchCount, 0);
    });

    it("reads links out when the operator asked for it", () => {
      const testCase = makeCase();
      refusedCases["entries that link out"](testCase);
      const output = runInChild(
        testCase.archivePath,
        "console.log(JSON.stringify((await asar.parseAsarArchive(path)).components));",
        { CDXGEN_FOLLOW_EXTERNAL_SYMLINKS: "true", CDXGEN_SECURE_MODE: "" },
      );
      assert.ok(output.includes(secretHash));
    });

    it("bounds the unpacked bytes read for one archive", async () => {
      const { archivePath, scanRoot } = makeCase();
      const asarUnpackedBudget = { remainingBytes: 15 };
      const analysis = await parseAsarArchive(archivePath, {
        asarUnpackedBudget,
        scanRoot,
      });
      assert.ok(entryNamed(analysis, "lib/a.txt").hashes);
      assert.strictEqual(
        propertyOf(
          entryNamed(analysis, "package.json"),
          "cdx:asar:unreadableReason",
        ),
        "too-large",
      );
      assert.strictEqual(asarUnpackedBudget.remainingBytes, 4);
    });

    it("does not wait for a FIFO", () => {
      const { archivePath, scanRoot, unpackedDir } = makeCase();
      nodeFs.rmSync(join(unpackedDir, "package.json"));
      execFileSync("mkfifo", [join(unpackedDir, "package.json")]);
      assert.strictEqual(
        runInChild(
          archivePath,
          `const analysis = await asar.parseAsarArchive(path);
const dir = await asar.extractAsarToTempDir(path);
asar.cleanupAsarTempDir(dir);
console.log(analysis.summary.unreadableEntryCount, Boolean(dir));`,
        ),
        "1 true",
      );
      const fifoArchive = join(scanRoot, "fifo.asar");
      execFileSync("mkfifo", [fifoArchive]);
      assert.strictEqual(
        runInChild(
          fifoArchive,
          `console.log(asar.isAsarArchiveSync(path));
await asar.parseAsarArchive(path).catch((err) => console.log(err.message));`,
        ),
        `false\n${fifoArchive} is not a readable regular file`,
      );
    });
  });

  describe("Info.plist of the enclosing bundle", () => {
    let count = 0;
    const makeBundle = (declaredHash) => {
      const caseDir = join(baseTempDir, `bundle-${count++}`);
      const contentsDir = join(caseDir, "Host.app", "Contents");
      const scanRoot = join(contentsDir, "Resources");
      mkdirSync(scanRoot, { recursive: true });
      const archivePath = join(scanRoot, "app.asar");
      createAsarFixture(archivePath);
      const hash = createHash("sha256")
        .update(readAsarArchiveHeaderSync(archivePath).headerString, "utf8")
        .digest("hex");
      const plistPath = join(contentsDir, "Info.plist");
      writeElectronAsarIntegrityPlist(plistPath, {
        "Resources/app.asar": {
          algorithm: "SHA256",
          hash: declaredHash || hash,
        },
      });
      return { archivePath, caseDir, contentsDir, hash, plistPath, scanRoot };
    };

    it("is read above the scan root only within the allowed paths", () => {
      const { archivePath, caseDir, scanRoot } = makeBundle();
      const verified = (env) =>
        runInChild(
          archivePath,
          "console.log((await asar.parseAsarArchive(path)).summary.signingInfo?.verified);",
          { CDXGEN_ALLOWED_PATHS: "", CDXGEN_SERVER_ALLOWED_PATHS: "", ...env },
        );
      assert.strictEqual(verified({}), "true");
      for (const name of [
        "CDXGEN_ALLOWED_PATHS",
        "CDXGEN_SERVER_ALLOWED_PATHS",
      ]) {
        assert.strictEqual(verified({ [name]: scanRoot }), "undefined");
        assert.strictEqual(verified({ [name]: caseDir }), "true");
      }
    });

    it("is not read through a link that leaves the bundle", async () => {
      const { archivePath, caseDir, plistPath } = makeBundle();
      const movedPath = join(caseDir, "moved.plist");
      nodeFs.renameSync(plistPath, movedPath);
      nodeFs.symlinkSync(movedPath, plistPath);
      const analysis = await parseAsarArchive(archivePath, {
        scanRoot: caseDir,
      });
      assert.strictEqual(analysis.summary.signingInfo, undefined);
    });

    it("does not block when it is a FIFO", () => {
      const { archivePath, plistPath } = makeBundle();
      nodeFs.rmSync(plistPath);
      execFileSync("mkfifo", [plistPath]);
      assert.strictEqual(
        runInChild(
          archivePath,
          "console.log((await asar.parseAsarArchive(path)).summary.signingInfo);",
        ),
        "undefined",
      );
    });

    it("does not name a digest after text that is not one", async () => {
      const { archivePath, hash } = makeBundle("not a digest");
      const analysis = await parseAsarArchive(archivePath, {
        specVersion: 1.7,
      });
      const record = analysis.components.find(
        (component) => component.type === "cryptographic-asset",
      );
      assert.deepStrictEqual(record.hashes, [
        { alg: "SHA-256", content: hash },
      ]);
      assert.strictEqual(
        propertyOf(record, "cdx:asar:signingDeclaredHash"),
        "not a digest",
      );
      assert.strictEqual(
        propertyOf(record, "cdx:asar:signingVerified"),
        "false",
      );
    });
  });
}

describe("parseAsarArchive()", () => {
  it("accepts directories and links marked as unpacked, as @electron/asar writes them", async () => {
    const archivePath = join(baseTempDir, "fixture-unpacked-dir.asar");
    createAsarFixture(archivePath, {
      symlinks: { "native/link.node": "addon.node" },
      unpackedPaths: ["native/addon.node"],
    });
    rewriteArchiveHeaderSync(archivePath, (header) => {
      header.files.native.unpacked = true;
      header.files.native.files["link.node"].unpacked = true;
      return header;
    });
    const analysis = await parseAsarArchive(archivePath);
    assert.ok(entryNamed(analysis, "native/addon.node").hashes);
    assert.strictEqual(analysis.summary.symlinkCount, 1);
  });

  it("catalogs file inventory, hashes, evidence, and security-sensitive properties", async () => {
    const archivePath = join(baseTempDir, "fixture.asar");
    createAsarFixture(archivePath, {
      corruptIntegrityPaths: ["config/settings.json"],
      executablePaths: ["scripts/postinstall.js"],
      symlinks: {
        "config-link": "config/settings.json",
      },
      unpackedPaths: ["native/addon.node"],
    });

    const analysis = await parseAsarArchive(archivePath, {});
    const entryList = listAsarEntries(archivePath);

    assert.ok(entryList.entries.some((entry) => entry.path === "config-link"));
    assert.strictEqual(analysis.parentComponent.name, "Sample Electron App");
    assert.strictEqual(
      analysis.parentComponent.purl,
      "pkg:npm/sample-electron-app@1.2.3",
    );
    assert.strictEqual(
      analysis.summary.integrityMismatchCount,
      1,
      "expected one mismatched declared integrity hash",
    );
    assert.ok(analysis.summary.capabilities.includes("fileAccess"));
    assert.ok(analysis.summary.capabilities.includes("network"));
    assert.ok(analysis.summary.capabilities.includes("hardware"));
    assert.ok(analysis.summary.capabilities.includes("dynamicFetch"));
    assert.ok(analysis.summary.capabilities.includes("dynamicImport"));
    assert.strictEqual(analysis.summary.hasEval, true);
    const archiveProps = analysis.parentComponent.properties;
    assert.strictEqual(
      archiveProps.find((property) => property.name === "cdx:asar:hasEval")
        ?.value,
      "true",
    );
    assert.strictEqual(
      archiveProps.find(
        (property) => property.name === "cdx:asar:hasNativeAddons",
      )?.value,
      "true",
    );
    assert.strictEqual(
      archiveProps.find(
        (property) => property.name === "cdx:asar:hasIntegrityMismatch",
      )?.value,
      "true",
    );

    const mainFileComponent = analysis.components.find((component) =>
      component.properties?.some(
        (property) =>
          property.name === "cdx:asar:path" && property.value === "src/main.js",
      ),
    );
    assert.ok(mainFileComponent, "expected src/main.js file component");
    assert.ok(mainFileComponent.hashes?.length, "expected SHA-256 hash");
    assert.strictEqual(
      mainFileComponent.evidence?.occurrences?.[0]?.location,
      "fixture.asar#/src/main.js",
    );
    assert.match(
      mainFileComponent["bom-ref"],
      /^file:fixture\.asar@[0-9a-f]{12}#\/src\/main\.js$/,
    );
    assert.strictEqual(
      mainFileComponent.properties.find(
        (property) => property.name === "cdx:asar:js:hasDynamicFetch",
      )?.value,
      "true",
    );
    assert.strictEqual(
      mainFileComponent.properties.find(
        (property) => property.name === "cdx:asar:js:capability:hardware",
      )?.value,
      "true",
    );

    const unpackedComponent = analysis.components.find((component) =>
      component.properties?.some(
        (property) =>
          property.name === "cdx:asar:path" &&
          property.value === "native/addon.node",
      ),
    );
    assert.ok(unpackedComponent, "expected native addon component");
    assert.strictEqual(
      unpackedComponent.properties.find(
        (property) => property.name === "cdx:asar:unpacked",
      )?.value,
      "true",
    );
  });

  it("reads the legacy licenses array of the packaged app's package.json", async () => {
    // Issue 4466: an app manifest may still declare its license the pre-SPDX
    // way, which the archive's parent component used to drop.
    const archivePath = join(baseTempDir, "fixture-legacy-license.asar");
    const appManifest = JSON.parse(
      readFileSync(
        join("test", "data", "asar-fixture-app", "package.json"),
        "utf8",
      ),
    );
    createAsarFixture(archivePath, {
      extraEntries: {
        "package.json": {
          content: JSON.stringify({
            ...appManifest,
            licenses: [{ type: "MIT" }, { type: "Apache-2.0" }],
          }),
        },
      },
    });

    const analysis = await parseAsarArchive(archivePath, {});

    assert.strictEqual(analysis.parentComponent.name, "Sample Electron App");
    assert.strictEqual(analysis.parentComponent.license, "MIT OR Apache-2.0");
  });

  it("extracts ASAR archives and rewrites extracted source paths back to archive paths", async () => {
    const archivePath = join(baseTempDir, "fixture-extract.asar");
    createAsarFixture(archivePath, {
      unpackedPaths: ["native/addon.node"],
    });

    const extractedDir = await extractAsarToTempDir(archivePath);
    assert.ok(extractedDir, "expected extraction temp dir");
    assert.ok(existsSync(join(extractedDir, "src", "main.js")));
    assert.ok(existsSync(join(extractedDir, "native", "addon.node")));

    const component = {
      evidence: {
        identity: {
          methods: [
            {
              confidence: 1,
              technique: "manifest-analysis",
              value: join(extractedDir, "package.json"),
            },
          ],
        },
        occurrences: [
          {
            location: join(extractedDir, "src", "main.js"),
          },
        ],
      },
      properties: [
        {
          name: "internal:SrcFile",
          value: join(
            extractedDir,
            "node_modules",
            "sketchy-addon",
            "package.json",
          ),
        },
      ],
    };
    rewriteExtractedArchivePaths(component, extractedDir, archivePath);
    assert.strictEqual(
      component.properties[0].value,
      `${archivePath}#/node_modules/sketchy-addon/package.json`,
    );
    assert.strictEqual(
      component.evidence.identity.methods[0].value,
      `${archivePath}#/package.json`,
    );
    assert.strictEqual(
      component.evidence.occurrences[0].location,
      `${archivePath}#/src/main.js`,
    );

    cleanupAsarTempDir(extractedDir);
    assert.ok(!existsSync(extractedDir), "expected extracted temp dir cleanup");
  });

  it("verifies Electron ASAR signing metadata and emits a crypto component", async () => {
    const appDir = join(baseTempDir, "Signed.app");
    const archivePath = join(
      appDir,
      "Contents",
      "Resources",
      "app & signed.asar",
    );
    mkdirSync(join(appDir, "Contents", "Resources"), { recursive: true });
    createAsarFixture(archivePath);
    const { headerString } = readAsarArchiveHeaderSync(archivePath);
    const headerHash = createHash("sha256")
      .update(headerString, "utf8")
      .digest("hex");
    writeElectronAsarIntegrityPlist(join(appDir, "Contents", "Info.plist"), {
      "Resources/app & signed.asar": {
        algorithm: "SHA256",
        hash: headerHash,
      },
    });

    const analysis = await parseAsarArchive(archivePath, { specVersion: 1.7 });
    const signingComponent = analysis.components.find(
      (component) =>
        component.type === "cryptographic-asset" &&
        component.properties?.some(
          (property) =>
            property.name === "cdx:asar:signingVerified" &&
            property.value === "true",
        ),
    );
    assert.strictEqual(
      analysis.parentComponent.properties.find(
        (property) => property.name === "cdx:asar:hasSigningMetadata",
      )?.value,
      "true",
    );
    assert.strictEqual(
      analysis.parentComponent.properties.find(
        (property) => property.name === "cdx:asar:signingVerified",
      )?.value,
      "true",
    );
    assert.strictEqual(
      analysis.parentComponent.properties.find(
        (property) => property.name === "cdx:asar:signingScope",
      )?.value,
      "header-only",
    );
    assert.ok(signingComponent, "expected ASAR signing crypto component");
    assert.strictEqual(
      signingComponent.properties.find(
        (property) => property.name === "cdx:asar:signingScope",
      )?.value,
      "header-only",
    );
    assert.ok(
      analysis.dependencies.some(
        (dependency) =>
          dependency.ref === analysis.parentComponent["bom-ref"] &&
          dependency.dependsOn.includes(signingComponent["bom-ref"]),
      ),
      "expected parent archive to depend on the signing component",
    );
  });

  it("parses a bundle's Info.plist once per scan through options.asarPlistCache", async () => {
    const appDir = join(baseTempDir, "Shared.app");
    const resourcesDir = join(appDir, "Contents", "Resources");
    mkdirSync(resourcesDir, { recursive: true });
    const archivePaths = ["first.asar", "second.asar", "third.asar"].map(
      (name) => join(resourcesDir, name),
    );
    for (const archivePath of archivePaths) {
      createAsarFixture(archivePath);
    }
    const integrityMap = Object.fromEntries(
      archivePaths.map((archivePath) => {
        const { headerString } = readAsarArchiveHeaderSync(archivePath);
        return [
          `Resources/${basename(archivePath)}`,
          {
            algorithm: "SHA256",
            hash: createHash("sha256")
              .update(headerString, "utf8")
              .digest("hex"),
          },
        ];
      }),
    );
    writeElectronAsarIntegrityPlist(
      join(appDir, "Contents", "Info.plist"),
      integrityMap,
    );
    const xmlModule = await import("../parsers/xml.js");
    const xml2js = sinon.spy(xmlModule.xml2js);
    const { parseAsarArchive: parseAsarArchiveMocked } = await esmock(
      "./asarutils.js",
      { "../parsers/xml.js": { xml2js } },
    );

    const asarPlistCache = new Map();
    for (const archivePath of archivePaths) {
      const analysis = await parseAsarArchiveMocked(archivePath, {
        asarPlistCache,
        specVersion: 1.7,
      });
      assert.strictEqual(analysis.summary.signingInfo?.verified, true);
    }
    sinon.assert.calledOnce(xml2js);
    assert.strictEqual(asarPlistCache.size, 1);
  });

  it("does not parse an oversized Info.plist", async () => {
    const appDir = join(baseTempDir, "Large.app");
    const resourcesDir = join(appDir, "Contents", "Resources");
    mkdirSync(resourcesDir, { recursive: true });
    const archivePath = join(resourcesDir, "app.asar");
    createAsarFixture(archivePath);
    const { headerString } = readAsarArchiveHeaderSync(archivePath);
    const infoPlistPath = join(appDir, "Contents", "Info.plist");
    writeElectronAsarIntegrityPlist(infoPlistPath, {
      "Resources/app.asar": {
        algorithm: "SHA256",
        hash: createHash("sha256").update(headerString, "utf8").digest("hex"),
      },
    });
    const small = await parseAsarArchive(archivePath, { specVersion: 1.7 });
    assert.strictEqual(small.summary.signingInfo?.verified, true);
    appendFileSync(infoPlistPath, `<!--${" ".repeat(17 * 1024 * 1024)}-->`);
    const large = await parseAsarArchive(archivePath, { specVersion: 1.7 });
    assert.strictEqual(large.summary.signingInfo, undefined);
  });

  it("rejects ASAR headers with oversized file entries", async () => {
    const archivePath = join(baseTempDir, "fixture-oversized.asar");
    createAsarFixture(archivePath, {
      extraEntries: {
        "huge.bin": {
          content: "x",
          size: 256 * 1024 * 1024 + 1,
        },
      },
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /Invalid ASAR file entry/,
    );
  });

  it("reads identical files that a packer stored once", async () => {
    const archivePath = join(baseTempDir, "fixture-deduplicated.asar");
    createAsarFixture(archivePath);
    rewriteArchiveHeaderSync(archivePath, (header) => {
      const { offset, size } = header.files["package.json"];
      header.files["copy.json"] = { offset, size };
      return header;
    });

    const { components } = await parseAsarArchive(archivePath, {});
    const hashOf = (name) =>
      components.find((component) =>
        component.properties.some(
          ({ name: key, value }) => key === "cdx:asar:path" && value === name,
        ),
      )?.hashes?.[0]?.content;
    assert.ok(hashOf("copy.json"));
    assert.strictEqual(hashOf("copy.json"), hashOf("package.json"));
  });

  it("rejects ASAR headers whose entries repeat archive bytes without end", async () => {
    const archivePath = join(baseTempDir, "fixture-repeated.asar");
    createAsarFixture(archivePath, {
      extraEntries: { "big.bin": { content: "x".repeat(1024 * 1024) } },
    });
    rewriteArchiveHeaderSync(archivePath, (header) => {
      const { offset, size } = header.files["big.bin"];
      for (let i = 0; i < 65; i++) {
        header.files[`copy${i}.bin`] = { offset, size };
      }
      return header;
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /claim more data than the archive holds/,
    );
  });

  it("rejects ASAR headers whose entries overlap in the archive", async () => {
    const archivePath = join(baseTempDir, "fixture-aliased.asar");
    createAsarFixture(archivePath);
    rewriteArchiveHeaderSync(archivePath, (header) => {
      const { offset, size } = header.files["package.json"];
      header.files["alias.json"] = { offset, size: size - 1 };
      return header;
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /claim more data than the archive holds/,
    );
    assert.strictEqual(await extractAsarToTempDir(archivePath), undefined);
  });

  it("rejects ASAR entries with offsets beyond the safe read limit", async () => {
    const archivePath = join(baseTempDir, "fixture-offset.asar");
    createAsarFixture(archivePath, {
      extraEntries: {
        "too-far.bin": {
          content: "x",
          offset: Number.MAX_SAFE_INTEGER + 10,
          size: 1,
        },
      },
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /offset exceeds the safe read limit/,
    );
  });

  it("rejects ASAR headers with excessive nesting depth", async () => {
    const archivePath = join(baseTempDir, "fixture-deep.asar");
    const deeplyNestedPath = `${Array.from({ length: 260 }, (_, index) => `d${index}`).join("/")}/payload.txt`;
    createAsarFixture(archivePath, {
      extraEntries: {
        [deeplyNestedPath]: {
          content: "payload",
        },
      },
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /nesting exceeds 256 levels/,
    );
  });

  it("rejects ASAR headers whose entry paths expand far beyond the header size", async () => {
    const directoryNames = Array.from({ length: 16 }, (_, index) =>
      `d${index}`.padEnd(2000, "x"),
    );
    const fileNames = Array.from({ length: 400 }, (_, index) => `f${index}`);
    const flatArchivePath = join(baseTempDir, "fixture-long-names.asar");
    createAsarFixture(flatArchivePath, {
      extraEntries: {
        ...Object.fromEntries(
          directoryNames.map((name) => [name, { kind: "directory" }]),
        ),
        ...Object.fromEntries(fileNames.map((name) => [name, {}])),
      },
    });
    const flatEntryPaths = new Set(
      listAsarEntries(flatArchivePath).entries.map((entry) => entry.path),
    );
    assert.ok(
      [...directoryNames, ...fileNames].every((name) =>
        flatEntryPaths.has(name),
      ),
      "expected the same names side by side to be listed",
    );

    // The same names nested: every file repeats the 32000-character chain.
    const nestedArchivePath = join(baseTempDir, "fixture-path-expansion.asar");
    createAsarFixture(nestedArchivePath, {
      extraEntries: Object.fromEntries(
        fileNames.map((name) => [`${directoryNames.join("/")}/${name}`, {}]),
      ),
    });

    await assert.rejects(
      () => parseAsarArchive(nestedArchivePath, {}),
      /entry paths exceed the maximum supported total length/,
    );
  });

  it("rejects ASAR headers with conflicting entry kinds", async () => {
    const archivePath = join(baseTempDir, "fixture-conflicting-kinds.asar");
    createAsarFixture(archivePath);
    rewriteArchiveHeaderSync(archivePath, (header) => {
      header.files["bad-link"] = {
        files: {},
        link: "src/main.js",
      };
      return header;
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /Invalid ASAR symlink entry/,
    );
  });

  it("rejects symlinks that escape the extraction root", async () => {
    const archivePath = join(baseTempDir, "fixture-link-escape.asar");
    createAsarFixture(archivePath, {
      symlinks: {
        "escape-link": "../../outside.txt",
      },
    });

    const extractedDir = await extractAsarToTempDir(archivePath);
    assert.strictEqual(extractedDir, undefined);
  });

  it("rejects circular symlink chains during extraction", async () => {
    const archivePath = join(baseTempDir, "fixture-link-cycle.asar");
    createAsarFixture(archivePath, {
      symlinks: {
        a: "b",
        b: "a",
      },
    });

    const extractedDir = await extractAsarToTempDir(archivePath);
    assert.strictEqual(extractedDir, undefined);
  });

  it("rejects ASAR child names with lone surrogates", async () => {
    const archivePath = join(baseTempDir, "fixture-lone-surrogate.asar");
    createAsarFixture(archivePath);
    rewriteArchiveHeaderSync(archivePath, (header) => {
      header.files["jump\ud800"] = { link: "src" };
      header.files["jump\ud801"] = { files: {} };
      return header;
    });

    await assert.rejects(
      () => parseAsarArchive(archivePath, {}),
      /Invalid ASAR child name/,
    );
    const extractedDir = await extractAsarToTempDir(archivePath);
    assert.strictEqual(extractedDir, undefined);
  });

  it("does not write through a link already at an entry's path", async () => {
    const archivePath = join(baseTempDir, "fixture-existing-link.asar");
    const outsideDir = join(baseTempDir, "existing-link-outside");
    const extractionDir = join(baseTempDir, "existing-link-extract");
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(extractionDir, { recursive: true });
    createAsarFixture(archivePath, {
      extraEntries: {
        "config/nested/deep.json": { content: "{}" },
      },
    });
    // Stands in for an earlier entry whose name is the same on disk, as on a
    // case-insensitive or normalizing file system. A junction needs no
    // privilege on Windows; the type is ignored elsewhere.
    nodeFs.symlinkSync(outsideDir, join(extractionDir, "src"), "junction");
    writeFileSync(join(extractionDir, "package.json"), "{}");
    nodeFs.symlinkSync(
      join(outsideDir, "config"),
      join(extractionDir, "config"),
      "junction",
    );
    const realFsModule = await import("../core/fs.js");
    const { extractAsarToTempDir: extractAsarToTempDirMocked } = await esmock(
      "./asarutils.js",
      {
        "../core/fs.js": {
          ...realFsModule,
          safeMkdtempSync: sinon.stub().returns(extractionDir),
        },
      },
    );

    const extractedDir = await extractAsarToTempDirMocked(archivePath);

    assert.strictEqual(extractedDir, extractionDir);
    assert.deepStrictEqual(nodeFs.readdirSync(outsideDir), []);
    assert.strictEqual(
      readFileSync(join(extractionDir, "package.json"), "utf8"),
      "{}",
    );
    assert.ok(existsSync(join(extractionDir, "scripts", "postinstall.js")));
    assert.ok(nodeFs.lstatSync(join(extractionDir, "src")).isSymbolicLink());
  });

  it("does not write through a link whose name differs only by case", async () => {
    const probeDir = mkdtempSync(join(baseTempDir, "case-probe-"));
    writeFileSync(join(probeDir, "Probe"), "");
    if (!existsSync(join(probeDir, "probe"))) {
      // Two names that differ only by case are two files here, so the
      // archive below cannot collide on this file system.
      return;
    }
    const archivePath = join(baseTempDir, "fixture-case-collision.asar");
    createAsarFixture(archivePath, {
      extraEntries: {
        "LIB/injected.js": { content: "module.exports = 1;\n" },
      },
      symlinks: {
        lib: "config",
      },
    });

    const extractedDir = await extractAsarToTempDir(archivePath);

    assert.ok(extractedDir, "expected extraction temp dir");
    assert.ok(existsSync(join(extractedDir, "config", "settings.json")));
    assert.ok(!existsSync(join(extractedDir, "config", "injected.js")));
    cleanupAsarTempDir(extractedDir);
  });

  it("reuses one packed-entry file descriptor per parse and extraction pass", async () => {
    const archivePath = join(baseTempDir, "fixture-open-reuse.asar");
    createAsarFixture(archivePath, {
      unpackedPaths: ["native/addon.node"],
    });
    const openRegularFile = sinon.spy((...args) =>
      boundedFile.openRegularFile(...args),
    );
    const closeSync = sinon.spy((...args) => nodeFs.closeSync(...args));
    const {
      cleanupAsarTempDir: cleanupAsarTempDirMocked,
      extractAsarToTempDir: extractAsarToTempDirMocked,
      parseAsarArchive: parseAsarArchiveMocked,
    } = await esmock("./asarutils.js", {
      "node:fs": {
        ...nodeFs,
        closeSync,
      },
      "../core/boundedFile.js": { ...boundedFile, openRegularFile },
    });

    await parseAsarArchiveMocked(archivePath, {});
    const extractedDir = await extractAsarToTempDirMocked(archivePath);

    assert.ok(extractedDir, "expected extraction temp dir");
    assert.strictEqual(openRegularFile.callCount, 4);
    assert.strictEqual(closeSync.callCount, 4);

    cleanupAsarTempDirMocked(extractedDir);
  });
});
