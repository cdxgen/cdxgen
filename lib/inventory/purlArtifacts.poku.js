/**
 * Tests of the purl artifact resolution: planning per registry, digest
 * verification, extraction safety, cleanup and the refusals.
 *
 * Registry answers and downloads are stubbed through `fetchRegistryDocument`
 * and `gatedGet`, so no test touches the network, and every test keeps its
 * temporary directories under a root of its own that it removes afterwards.
 * Dry-run enforcement is in purlArtifacts.dryrun.poku.js, since the switch is
 * global to the process.
 */
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import zlib from "node:zlib";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";
import { c as tarCreate } from "tar";

import { rawArchive, rawEntry, rawHeader } from "../../test/helpers/rawTar.js";

/** Digest of a fixture, keyed by algorithm. */
function digestsOf(content) {
  const digests = {};
  for (const algorithm of ["sha1", "sha256", "sha384", "sha512"]) {
    digests[algorithm] = createHash(algorithm).update(content).digest("hex");
  }
  return digests;
}

function ssri(algorithm, hexDigest) {
  return `${algorithm}-${Buffer.from(hexDigest, "hex").toString("base64")}`;
}

/** Run a test body with a temporary root that is removed afterwards. */
async function withTempRoot(body) {
  const root = mkdtempSync(path.join(os.tmpdir(), "purl-artifact-test-"));
  try {
    return await body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Build a gzipped tar of the given files, each placed under `wrapper` when
 * one is named. `files` maps a path to its text.
 */
async function tarballOf(files, wrapper = "") {
  const buildDir = mkdtempSync(path.join(os.tmpdir(), "purl-fixture-"));
  try {
    for (const [name, text] of Object.entries(files)) {
      const target = path.join(buildDir, "content", wrapper, name);
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(target, text);
    }
    const tarPath = path.join(buildDir, "fixture.tgz");
    await tarCreate(
      { gzip: true, file: tarPath, cwd: path.join(buildDir, "content") },
      readdirSync(path.join(buildDir, "content")),
    );
    return readFileSync(tarPath);
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
}

/** A zip of the given files, stored without compression. */
function zipOf(files) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const nameBytes = Buffer.from(name);
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, data);
    centrals.push(central, nameBytes);
    offset += local.length + nameBytes.length + data.length;
  }
  const centralBytes = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(files).length, 8);
  end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralBytes, end]);
}

function notFound(url) {
  return Object.assign(
    new Error(`Request failed with status code 404: ${url}`),
    {
      response: { statusCode: 404 },
    },
  );
}

/**
 * Load the module with registry documents and downloads stubbed. `documents`
 * answers `fetchRegistryDocument` by lookup URL, `downloads` answers
 * `gatedGet` by URL (an Error value rejects with it) and anything else is a
 * 404, which is what a repository answers for a missing checksum sibling.
 */
async function loadModule(
  root,
  { documents = {}, downloads = {}, mocks = {} } = {},
) {
  const gatedGet = sinon.stub().callsFake((url) => {
    if (Object.hasOwn(downloads, url)) {
      const answer = downloads[url];
      return answer instanceof Error
        ? Promise.reject(answer)
        : Promise.resolve({ statusCode: 200, body: answer });
    }
    return Promise.reject(notFound(url));
  });
  const fetchRegistryDocument = sinon.stub().callsFake((lookup) => {
    if (Object.hasOwn(documents, lookup.url)) {
      return Promise.resolve({ statusCode: 200, body: documents[lookup.url] });
    }
    return Promise.reject(
      new Error(`Unexpected lookup in test: ${lookup.url}`),
    );
  });
  const mod = await esmock("./purlArtifacts.js", {
    "./fetchBatch.js": { gatedGet },
    "./source.js": { fetchRegistryDocument },
    "../core/fs.js": { getTmpDir: () => root },
    // Maven Central is read from its default host whatever
    // MAVEN_CENTRAL_MIRROR or MAVEN_CENTRAL_URL the environment sets.
    "./mavenCentralMirror.js": {
      mavenCentralFetchUrl: () => "https://repo1.maven.org/maven2/",
    },
    ...mocks,
  });
  return { mod, gatedGet, fetchRegistryDocument };
}

const NPM_TARBALL_URL =
  "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz";

function npmVersionDocument(integrity, shasum) {
  return {
    name: "test-pkg",
    version: "1.0.0",
    dist: { tarball: NPM_TARBALL_URL, integrity, shasum },
  };
}

describe("readChecksumFileDigest", () => {
  it("reads plain hex digests the checksum siblings carry", async () => {
    const { readChecksumFileDigest } = await esmock("./purlArtifacts.js", {});
    const hex = "a".repeat(64);
    assert.equal(readChecksumFileDigest(`${hex}  file.jar`, "sha256"), hex);
    assert.equal(readChecksumFileDigest(hex, "sha256"), hex);
    assert.equal(readChecksumFileDigest(`${hex}  file.jar`, "sha1"), undefined);
    assert.equal(readChecksumFileDigest("not-a-digest", "sha256"), undefined);
    assert.equal(readChecksumFileDigest(undefined, "sha256"), undefined);
  });
});

describe("compareArtifactDigests", () => {
  it("accepts a match in either letter case", async () => {
    const { compareArtifactDigests } = await esmock("./purlArtifacts.js", {});
    const hex = digestsOf(Buffer.from("compare-fixture")).sha512;
    const comparison = compareArtifactDigests(
      { sha512: hex },
      { sha512: hex.toUpperCase() },
    );
    assert.equal(comparison.verified, true);
    assert.deepEqual(comparison.matchedAlgs, ["sha512"]);
    assert.equal(
      compareArtifactDigests({ sha512: hex }, { sha512: hex }).mismatch,
      undefined,
    );
  });

  it("names the mismatched algorithm and both digests", async () => {
    const { compareArtifactDigests } = await esmock("./purlArtifacts.js", {});
    const digests = digestsOf(Buffer.from("compare-mismatch"));
    const comparison = compareArtifactDigests(
      { sha512: digests.sha512 },
      { sha512: digests.sha256 },
    );
    assert.equal(comparison.verified, false);
    assert.equal(comparison.mismatch.algorithm, "sha512");
    assert.equal(comparison.mismatch.expected, digests.sha256);
    assert.equal(comparison.mismatch.actual, digests.sha512);
    assert.equal(
      compareArtifactDigests({ sha512: digests.sha512 }, {}).verified,
      false,
      "no published digest means nothing was verified",
    );
  });
});

describe("npm artifacts", () => {
  it("resolves, verifies and describes a release, and cleanup removes it", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf(
        { "package.json": JSON.stringify({ name: "test-pkg" }) },
        "package",
      );
      const digests = digestsOf(bytes);
      const { mod, fetchRegistryDocument } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(
            ssri("sha512", digests.sha512),
            digests.sha1,
          ),
        },
        downloads: { [NPM_TARBALL_URL]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0");
      assert.equal(
        fetchRegistryDocument.firstCall.args[0].url,
        "https://registry.npmjs.org/test-pkg/1.0.0",
        "the version document is read, not the whole packument",
      );
      assert.ok(
        existsSync(path.join(resolved.dirPath, "package.json")),
        "the npm wrapper directory is removed",
      );
      assert.equal(resolved.artifact.verified, true);
      assert.equal(resolved.artifact.fileName, "test-pkg-1.0.0.tgz");
      assert.equal(resolved.artifact.digests.sha512, digests.sha512);
      assert.equal(resolved.artifact.digests.sha1, digests.sha1);
      assert.deepEqual(resolved.artifact.hashes.map((h) => h.alg).sort(), [
        "SHA-1",
        "SHA-256",
        "SHA-512",
      ]);
      assert.deepEqual(
        resolved.artifact.properties.map((p) => p.name),
        [
          "cdx:purl:registry",
          "cdx:purl:artifactFile",
          "cdx:purl:artifactSha256",
        ],
      );
      const parent = resolved.parentComponent;
      assert.equal(parent.purl, "pkg:npm/test-pkg@1.0.0");
      assert.equal(parent["bom-ref"], "pkg:npm/test-pkg@1.0.0");
      assert.equal(parent.name, "test-pkg");
      assert.equal(parent.version, "1.0.0");
      assert.ok(parent.hashes.length);
      resolved.cleanup();
      assert.deepEqual(readdirSync(root), [], "cleanup leaves nothing behind");
    });
  });

  it("refuses bytes that do not match the published digest", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "package.json": "{}" }, "package");
      const wrong = digestsOf(Buffer.from("tampered-payload"));
      const { mod } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(
            ssri("sha512", wrong.sha512),
            wrong.sha1,
          ),
        },
        downloads: { [NPM_TARBALL_URL]: bytes },
      });
      const before = readdirSync(root);
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
        /does not match the sha512 digest[\s\S]*tampered artifact/,
      );
      assert.deepEqual(readdirSync(root), before, "no temp dir is left");
    });
  });

  it("refuses a digest field that is present but unreadable", async () => {
    await withTempRoot(async (root) => {
      for (const dist of [
        { integrity: "sha512-not base64!" },
        { integrity: "md5-AAAA" },
        { shasum: "zzzz" },
        { shasum: "a".repeat(39) },
        {
          integrity: ssri("sha1", "b".repeat(40)),
          shasum: "a".repeat(40),
        },
      ]) {
        const { mod, gatedGet } = await loadModule(root, {
          documents: {
            "https://registry.npmjs.org/test-pkg/1.0.0": {
              dist: { tarball: NPM_TARBALL_URL, ...dist },
            },
          },
          downloads: { [NPM_TARBALL_URL]: Buffer.from("never read") },
        });
        await assert.rejects(
          () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
          /--purl-source repo/,
          JSON.stringify(dist),
        );
        assert.equal(gatedGet.callCount, 0, "nothing was downloaded");
      }
    });
  });

  it("scans an artifact unverified when the registry publishes no hash", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "package.json": "{}" }, "package");
      const { mod } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(),
        },
        downloads: { [NPM_TARBALL_URL]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0");
      assert.equal(resolved.artifact.verified, false);
      assert.deepEqual(
        resolved.artifact.hashes.map((h) => h.alg),
        ["SHA-256"],
        "only the digest computed here is recorded",
      );
      resolved.cleanup();
    });
  });

  it("bounds the download by a byte cap the shared client enforces", async () => {
    await withTempRoot(async (root) => {
      const tooLarge = Object.assign(new Error("too large"), {
        code: "ERR_RESPONSE_BODY_TOO_LARGE",
      });
      const { mod, gatedGet } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(),
        },
        downloads: { [NPM_TARBALL_URL]: tooLarge },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
        /larger than the 52428800 bytes[\s\S]*CDXGEN_PURL_ARTIFACT_MAX_BYTES/,
      );
      const options = gatedGet.firstCall.args[1];
      assert.equal(options.maxBytes, 50 * 1024 * 1024);
      assert.equal(options.cache, false);
      assert.deepEqual(readdirSync(root), []);
    });
  });

  it("takes the byte cap from CDXGEN_PURL_ARTIFACT_MAX_BYTES", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(),
        },
        downloads: { [NPM_TARBALL_URL]: new Error("stop") },
        mocks: {
          "../core/activity.js": {
            readEnvironmentVariable: (name) =>
              name === "CDXGEN_PURL_ARTIFACT_MAX_BYTES" ? "1024" : undefined,
          },
        },
      });
      await assert.rejects(() =>
        mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
      );
      assert.equal(gatedGet.firstCall.args[1].maxBytes, 1024);
    });
  });

  it("refuses a download host that is neither the registry nor a known content host", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": {
            dist: { tarball: "https://evil.example/test-pkg-1.0.0.tgz" },
          },
        },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
        /download host 'evil\.example'[\s\S]*CDXGEN_ALLOWED_HOSTS/,
      );
      assert.equal(gatedGet.callCount, 0);
      assert.deepEqual(readdirSync(root), []);
    });
  });

  it("refuses a redirect that leaves the allowed download hosts", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(),
        },
      });
      // The shared client runs the beforeRequest hooks for every hop; the
      // stub plays a redirect to another host through them.
      gatedGet.callsFake(async (url, options) => {
        for (const hook of options.hooks.beforeRequest) {
          await hook({ url: new URL(url) });
        }
        for (const hook of options.hooks.beforeRequest) {
          await hook({ url: new URL("https://evil.example/test-pkg.tgz") });
        }
        return { statusCode: 200, body: Buffer.alloc(0) };
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0"),
        /download host 'evil\.example'[\s\S]*CDXGEN_ALLOWED_HOSTS/,
      );
      assert.deepEqual(readdirSync(root), []);
    });
  });

  it("keeps the credentials and query of a malformed purl out of the error", async () => {
    const { mod } = await loadModule(os.tmpdir());
    await assert.rejects(
      () =>
        mod.resolvePurlArtifact(
          "pkg:npm/?repository_url=https://user:SECRET@h.example/x",
        ),
      (err) => {
        assert.match(err.message, /malformed/);
        assert.ok(!err.message.includes("SECRET"), err.message);
        assert.ok(!err.message.includes("h.example"), err.message);
        return true;
      },
    );
  });

  it("leaves the host decision to the shared client when CDXGEN_ALLOWED_HOSTS is set", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "package.json": "{}" }, "package");
      const url = "https://mirror.example/test-pkg-1.0.0.tgz";
      const { mod } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": {
            dist: { tarball: url },
          },
        },
        downloads: { [url]: bytes },
        mocks: {
          "../core/activity.js": {
            readEnvironmentVariable: (name) =>
              name === "CDXGEN_ALLOWED_HOSTS" ? "mirror.example" : undefined,
          },
        },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:npm/test-pkg@1.0.0");
      resolved.cleanup();
    });
  });

  it("resolves a purl without a version to the latest dist-tag", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "package.json": "{}" }, "package");
      const digests = digestsOf(bytes);
      const { mod } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg": {
            "dist-tags": { latest: "1.0.0" },
          },
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(
            ssri("sha512", digests.sha512),
          ),
        },
        downloads: { [NPM_TARBALL_URL]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:npm/test-pkg");
      assert.equal(resolved.parentComponent.version, "1.0.0");
      assert.equal(resolved.parentComponent.purl, "pkg:npm/test-pkg@1.0.0");
      resolved.cleanup();
    });
  });

  it("refuses a versionless purl whose registry names no latest version", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root, {
        documents: { "https://registry.npmjs.org/test-pkg": {} },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:npm/test-pkg"),
        /names no version, and its registry names no latest stable version/,
      );
      assert.equal(gatedGet.callCount, 0);
    });
  });
});

describe("tar extraction", () => {
  it("refuses an archive with an entry that leaves the extraction directory", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root);
      const archive = path.join(root, "traversal.tar.gz");
      writeFileSync(
        archive,
        zlib.gzipSync(rawArchive([rawEntry({ path: "../evil.txt" }, "x")])),
      );
      const target = path.join(root, "extract-target");
      await assert.rejects(
        () => mod.extractTarArtifact(archive, target),
        /would leave the extraction directory/,
      );
      assert.equal(existsSync(path.join(root, "evil.txt")), false);
      assert.deepEqual(readdirSync(target), []);
    });
  });

  it("drops symlinks, hard links, devices and FIFOs and keeps regular files", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root);
      const archive = path.join(root, "links.tar.gz");
      writeFileSync(
        archive,
        zlib.gzipSync(
          rawArchive([
            rawEntry({ path: "ok.txt" }, "hello"),
            rawEntry({ path: "sym", type: "2", linkpath: "/etc/passwd" }),
            rawEntry({ path: "hard", type: "1", linkpath: "ok.txt" }),
            rawEntry({ path: "chardev", type: "3" }),
            rawEntry({ path: "blockdev", type: "4" }),
            rawEntry({ path: "fifo", type: "6" }),
          ]),
        ),
      );
      const target = path.join(root, "extract-target");
      const rootDir = await mod.extractTarArtifact(archive, target);
      assert.equal(rootDir, target);
      assert.deepEqual(readdirSync(target), ["ok.txt"]);
      assert.equal(lstatSync(path.join(target, "ok.txt")).isFile(), true);
    });
  });

  it("gives entries ordinary permissions whatever the archive names", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root);
      const withMode = (entry, mode) => {
        // Rewrite the mode field of the header and its checksum.
        entry.write(`${mode.toString(8).padStart(7, "0")}\0`, 100, 8, "latin1");
        entry.write("        ", 148, 8, "latin1");
        let sum = 0;
        for (const byte of entry.subarray(0, 512)) {
          sum += byte;
        }
        entry.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "latin1");
        return entry;
      };
      const archive = path.join(root, "modes.tar.gz");
      writeFileSync(
        archive,
        zlib.gzipSync(
          rawArchive([
            withMode(rawEntry({ path: "locked/", type: "5" }), 0),
            withMode(rawEntry({ path: "locked/run.sh" }, "#!/bin/sh"), 0o4777),
          ]),
        ),
      );
      const target = path.join(root, "extract-target");
      await mod.extractTarArtifact(archive, target);
      assert.deepEqual(readdirSync(path.join(target, "locked")), ["run.sh"]);
      if (process.platform !== "win32") {
        assert.equal(
          lstatSync(path.join(target, "locked", "run.sh")).mode & 0o7777,
          0o644 & ~process.umask(),
        );
      }
    });
  });

  it("refuses an archive that declares more than the byte budget", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root);
      const archive = path.join(root, "big.tar.gz");
      writeFileSync(
        archive,
        zlib.gzipSync(
          Buffer.concat([
            rawHeader({ path: "big.bin", size: 20 * 1024 * 1024 * 1024 }),
          ]),
        ),
      );
      await assert.rejects(
        () => mod.extractTarArtifact(archive, path.join(root, "out")),
        /bytes allowed/,
      );
    });
  });

  it("refuses an archive with more entries than the entry limit", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root);
      const archive = path.join(root, "many.tar.gz");
      const header = rawHeader({ path: "dir/", type: "5" });
      writeFileSync(
        archive,
        zlib.gzipSync(
          Buffer.concat(Array.from({ length: 100001 }, () => header)),
        ),
      );
      await assert.rejects(
        () => mod.extractTarArtifact(archive, path.join(root, "out")),
        /more than 100000 entries/,
      );
    });
  });
});

describe("pypi artifacts", () => {
  const sdistUrl = "https://files.pythonhosted.org/packages/pyx-1.0.0.tar.gz";
  const wheelUrl =
    "https://files.pythonhosted.org/packages/pyx-1.0.0-py3-none-any.whl";

  it("prefers the sdist and reads the sha256 the JSON API publishes", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "setup.py": "# sdist" }, "pyx-1.0.0");
      const { mod } = await loadModule(root, {
        documents: {
          "https://pypi.org/pypi/pyx/1.0.0/json": {
            urls: [
              {
                packagetype: "bdist_wheel",
                filename: "pyx-1.0.0-py3-none-any.whl",
                url: wheelUrl,
                digests: { sha256: "0".repeat(64) },
              },
              {
                packagetype: "sdist",
                filename: "pyx-1.0.0.tar.gz",
                url: sdistUrl,
                digests: { sha256: digestsOf(bytes).sha256 },
              },
            ],
          },
        },
        downloads: { [sdistUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:pypi/pyx@1.0.0");
      assert.equal(resolved.artifact.verified, true);
      assert.equal(resolved.artifact.fileName, "pyx-1.0.0.tar.gz");
      assert.ok(existsSync(path.join(resolved.dirPath, "setup.py")));
      resolved.cleanup();
    });
  });

  it("falls back to a wheel and extracts the zip", async () => {
    await withTempRoot(async (root) => {
      const bytes = zipOf({ "pyx/__init__.py": "VERSION = 1" });
      const { mod } = await loadModule(root, {
        documents: {
          "https://pypi.org/pypi/pyx/1.0.0/json": {
            urls: [
              {
                packagetype: "bdist_wheel",
                filename: "pyx-1.0.0-py3-none-any.whl",
                url: wheelUrl,
                digests: { sha256: digestsOf(bytes).sha256 },
              },
            ],
          },
        },
        downloads: { [wheelUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:pypi/pyx@1.0.0");
      assert.equal(resolved.artifact.archiveKind, "unzip");
      assert.equal(
        readFileSync(path.join(resolved.dirPath, "pyx", "__init__.py"), "utf8"),
        "VERSION = 1",
      );
      resolved.cleanup();
    });
  });

  it("uses the version the JSON API names for a purl without one", async () => {
    await withTempRoot(async (root) => {
      const bytes = zipOf({ "pyx/__init__.py": "" });
      const { mod } = await loadModule(root, {
        documents: {
          "https://pypi.org/pypi/pyx/json": { info: { version: "1.0.0" } },
          "https://pypi.org/pypi/pyx/1.0.0/json": {
            urls: [
              {
                packagetype: "bdist_wheel",
                filename: "pyx-1.0.0-py3-none-any.whl",
                url: wheelUrl,
                digests: { sha256: digestsOf(bytes).sha256 },
              },
            ],
          },
        },
        downloads: { [wheelUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:pypi/pyx");
      assert.equal(resolved.parentComponent.purl, "pkg:pypi/pyx@1.0.0");
      resolved.cleanup();
    });
  });

  it("refuses a sha256 that is not a digest, and a file name outside the temp dir", async () => {
    await withTempRoot(async (root) => {
      for (const [file, expected] of [
        [
          { filename: "pyx-1.0.0.tar.gz", digests: { sha256: "abc" } },
          /sha256/,
        ],
        [
          {
            filename: "../../wp5a-pwned.bin",
            digests: { sha256: "a".repeat(64) },
          },
          /wp5a-pwned\.bin/,
        ],
      ]) {
        const { mod, gatedGet } = await loadModule(root, {
          documents: {
            "https://pypi.org/pypi/pyx/1.0.0/json": {
              urls: [{ packagetype: "sdist", url: sdistUrl, ...file }],
            },
          },
        });
        await assert.rejects(
          () => mod.resolvePurlArtifact("pkg:pypi/pyx@1.0.0"),
          expected,
        );
        assert.equal(gatedGet.callCount, 0, "no download was attempted");
        assert.deepEqual(readdirSync(root), []);
      }
      assert.equal(existsSync(path.join(root, "wp5a-pwned.bin")), false);
    });
  });
});

describe("cargo artifacts", () => {
  const crateUrl = "https://crates.io/api/v1/crates/cratex/1.2.3/download";

  it("verifies the crate against the version checksum and strips the wrapper", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf(
        { "Cargo.toml": '[package]\nname = "cratex"\n' },
        "cratex-1.2.3",
      );
      const { mod } = await loadModule(root, {
        documents: {
          "https://crates.io/api/v1/crates/cratex/1.2.3": {
            version: { checksum: digestsOf(bytes).sha256 },
          },
        },
        downloads: { [crateUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:cargo/cratex@1.2.3");
      assert.equal(resolved.artifact.verified, true);
      assert.equal(resolved.artifact.fileName, "cratex-1.2.3.crate");
      assert.ok(existsSync(path.join(resolved.dirPath, "Cargo.toml")));
      resolved.cleanup();
    });
  });

  it("uses max_stable_version for a purl without a version", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "Cargo.toml": "" }, "cratex-1.2.3");
      const { mod } = await loadModule(root, {
        documents: {
          "https://crates.io/api/v1/crates/cratex": {
            crate: { max_stable_version: "1.2.3", max_version: "2.0.0-rc.1" },
          },
          "https://crates.io/api/v1/crates/cratex/1.2.3": {
            version: { checksum: digestsOf(bytes).sha256 },
          },
        },
        downloads: { [crateUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:cargo/cratex");
      assert.equal(resolved.parentComponent.version, "1.2.3");
      resolved.cleanup();
    });
  });

  it("refuses a checksum that is not a sha256", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root, {
        documents: {
          "https://crates.io/api/v1/crates/cratex/1.2.3": {
            version: { checksum: "not-a-checksum" },
          },
        },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:cargo/cratex@1.2.3"),
        /not a sha256 digest/,
      );
    });
  });
});

describe("gem artifacts", () => {
  const gemUrl = "https://rubygems.org/gems/gemx-0.1.0.gem";

  /** A gem is a plain tar holding metadata and an inner data.tar.gz. */
  async function gemOf() {
    const inner = await tarballOf({ "lib/gemx.rb": "module Gemx; end" });
    return Buffer.concat([
      rawEntry({ path: "metadata.gz" }, "meta"),
      rawEntry({ path: "data.tar.gz" }, inner),
      rawArchive([]),
    ]);
  }

  it("extracts the inner data archive beside the outer files", async () => {
    await withTempRoot(async (root) => {
      const bytes = await gemOf();
      const { mod } = await loadModule(root, {
        documents: {
          "https://rubygems.org/api/v2/rubygems/gemx/versions/0.1.0.json": {
            sha: digestsOf(bytes).sha256,
            gem_uri: gemUrl,
          },
        },
        downloads: { [gemUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:gem/gemx@0.1.0");
      assert.equal(resolved.artifact.verified, true);
      assert.equal(
        readFileSync(path.join(resolved.dirPath, "lib", "gemx.rb"), "utf8"),
        "module Gemx; end",
      );
      assert.ok(existsSync(path.join(resolved.dirPath, "metadata.gz")));
      resolved.cleanup();
    });
  });

  it("uses the version the gems API names for a purl without one", async () => {
    await withTempRoot(async (root) => {
      const bytes = await gemOf();
      const { mod } = await loadModule(root, {
        documents: {
          "https://rubygems.org/api/v1/gems/gemx.json": { version: "0.1.0" },
          "https://rubygems.org/api/v2/rubygems/gemx/versions/0.1.0.json": {
            sha: digestsOf(bytes).sha256,
          },
        },
        downloads: { [gemUrl.replace("/gems/", "/downloads/")]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:gem/gemx");
      assert.equal(resolved.parentComponent.purl, "pkg:gem/gemx@0.1.0");
      resolved.cleanup();
    });
  });
});

describe("composer artifacts", () => {
  const zipballUrl = "https://api.github.com/repos/acme/lib/zipball/abc123";
  const document = (bytes) => ({
    packages: {
      "acme/lib": [
        {
          version: "2.0.0-beta1",
          version_normalized: "2.0.0.0-beta1",
          dist: {
            url: "https://api.github.com/repos/acme/lib/zipball/beta",
            type: "zip",
          },
        },
        {
          version: "1.5.0",
          version_normalized: "1.5.0.0",
          dist: {
            url: zipballUrl,
            type: "zip",
            shasum: digestsOf(bytes).sha1,
          },
        },
      ],
    },
  });

  it("verifies a dist zip against the shasum", async () => {
    await withTempRoot(async (root) => {
      const bytes = zipOf({ "acme-lib-abc123/composer.json": "{}" });
      const { mod } = await loadModule(root, {
        documents: {
          "https://repo.packagist.org/p2/acme/lib.json": document(bytes),
        },
        downloads: { [zipballUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact(
        "pkg:composer/acme/lib@1.5.0",
      );
      assert.equal(resolved.artifact.verified, true);
      assert.equal(resolved.artifact.fileName, "lib-1.5.0.zip");
      assert.ok(
        existsSync(
          path.join(resolved.dirPath, "acme-lib-abc123", "composer.json"),
        ),
      );
      resolved.cleanup();
    });
  });

  it("skips prereleases when it picks the latest stable version", async () => {
    await withTempRoot(async (root) => {
      const bytes = zipOf({ "composer.json": "{}" });
      const { mod } = await loadModule(root, {
        documents: {
          "https://repo.packagist.org/p2/acme/lib.json": document(bytes),
        },
        downloads: { [zipballUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:composer/acme/lib");
      assert.equal(resolved.parentComponent.version, "1.5.0");
      resolved.cleanup();
    });
  });

  it("refuses a dist host outside GitHub and the registry", async () => {
    await withTempRoot(async (root) => {
      const bytes = zipOf({ "composer.json": "{}" });
      const hostile = document(bytes);
      hostile.packages["acme/lib"][1].dist.url =
        "http://169.254.169.254/dist.zip";
      const { mod, gatedGet } = await loadModule(root, {
        documents: { "https://repo.packagist.org/p2/acme/lib.json": hostile },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:composer/acme/lib@1.5.0"),
        /download host '169\.254\.169\.254'/,
      );
      assert.equal(gatedGet.callCount, 0);
    });
  });
});

describe("pub artifacts", () => {
  const archiveUrl = "https://pub.dev/api/archives/pubx-1.0.0.tar.gz";

  it("verifies the archive_sha256 and extracts a tarball without a wrapper", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({
        "pubspec.yaml": "name: pubx\n",
        "lib/pubx.dart": "",
      });
      const { mod } = await loadModule(root, {
        documents: {
          "https://pub.dev/api/packages/pubx/versions/1.0.0": {
            archive_url: archiveUrl,
            archive_sha256: digestsOf(bytes).sha256,
          },
        },
        downloads: { [archiveUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:pub/pubx@1.0.0");
      assert.equal(resolved.artifact.verified, true);
      assert.ok(existsSync(path.join(resolved.dirPath, "pubspec.yaml")));
      resolved.cleanup();
    });
  });

  it("uses latest.version for a purl without a version", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "pubspec.yaml": "" });
      const { mod } = await loadModule(root, {
        documents: {
          "https://pub.dev/api/packages/pubx": { latest: { version: "1.0.0" } },
          "https://pub.dev/api/packages/pubx/versions/1.0.0": {
            archive_url: archiveUrl,
            archive_sha256: digestsOf(bytes).sha256,
          },
        },
        downloads: { [archiveUrl]: bytes },
      });
      const resolved = await mod.resolvePurlArtifact("pkg:pub/pubx");
      assert.equal(resolved.parentComponent.version, "1.0.0");
      resolved.cleanup();
    });
  });
});

describe("maven artifacts", () => {
  const base = "https://repo1.maven.org/maven2/com/example/art/1.0";
  const jarUrl = `${base}/art-1.0.jar`;
  const sourcesUrl = `${base}/art-1.0-sources.jar`;
  const jar = zipOf({ "com/example/A.class": "classes" });
  const sources = zipOf({ "com/example/A.java": "class A {}" });

  it("verifies the jar against its checksum siblings and adds a verified sources jar", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root, {
        downloads: {
          [jarUrl]: jar,
          [`${jarUrl}.sha256`]: `${digestsOf(jar).sha256}  art-1.0.jar`,
          [`${jarUrl}.sha1`]: digestsOf(jar).sha1,
          [sourcesUrl]: sources,
          [`${sourcesUrl}.sha1`]: digestsOf(sources).sha1,
        },
      });
      const resolved = await mod.resolvePurlArtifact(
        "pkg:maven/com.example/art@1.0",
      );
      assert.equal(resolved.artifact.verified, true);
      assert.equal(resolved.artifact.digests.sha1, digestsOf(jar).sha1);
      assert.ok(
        existsSync(path.join(resolved.dirPath, "com", "example", "A.class")),
      );
      assert.equal(
        readFileSync(
          path.join(resolved.dirPath, "sources", "com", "example", "A.java"),
          "utf8",
        ),
        "class A {}",
      );
      assert.equal(
        existsSync(path.join(resolved.dirPath, "sources.jar")),
        false,
        "the sources jar is not kept in the scan",
      );
      resolved.cleanup();
    });
  });

  it("skips a sources jar that has no published checksum", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root, {
        downloads: {
          [jarUrl]: jar,
          [`${jarUrl}.sha1`]: digestsOf(jar).sha1,
          [sourcesUrl]: sources,
        },
      });
      const resolved = await mod.resolvePurlArtifact(
        "pkg:maven/com.example/art@1.0",
      );
      assert.equal(existsSync(path.join(resolved.dirPath, "sources")), false);
      assert.equal(
        gatedGet.getCalls().some((call) => call.args[0] === sourcesUrl),
        false,
        "unverifiable bytes are not even downloaded",
      );
      resolved.cleanup();
    });
  });

  it("skips a sources jar whose digest does not match", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root, {
        downloads: {
          [jarUrl]: jar,
          [`${jarUrl}.sha1`]: digestsOf(jar).sha1,
          [sourcesUrl]: sources,
          [`${sourcesUrl}.sha1`]: "0".repeat(40),
        },
      });
      const resolved = await mod.resolvePurlArtifact(
        "pkg:maven/com.example/art@1.0",
      );
      assert.equal(existsSync(path.join(resolved.dirPath, "sources")), false);
      assert.ok(existsSync(path.join(resolved.dirPath, "com")));
      resolved.cleanup();
    });
  });

  it("refuses a jar that does not match its checksum, and a checksum that is not a digest", async () => {
    await withTempRoot(async (root) => {
      let { mod } = await loadModule(root, {
        downloads: { [jarUrl]: jar, [`${jarUrl}.sha1`]: "0".repeat(40) },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:maven/com.example/art@1.0"),
        /does not match the sha1 digest/,
      );
      ({ mod } = await loadModule(root, {
        downloads: { [jarUrl]: jar, [`${jarUrl}.sha1`]: "<html>nope</html>" },
      }));
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:maven/com.example/art@1.0"),
        /is not a digest/,
      );
      assert.deepEqual(readdirSync(root), []);
    });
  });

  it("does not read a failing checksum request as a missing checksum", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root, {
        downloads: {
          [jarUrl]: jar,
          [`${jarUrl}.sha256`]: Object.assign(new Error("server error"), {
            response: { statusCode: 503 },
          }),
        },
      });
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:maven/com.example/art@1.0"),
        /server error/,
      );
    });
  });

  it("uses the release the repository metadata names for a purl without a version", async () => {
    await withTempRoot(async (root) => {
      const { mod } = await loadModule(root, {
        downloads: {
          "https://repo1.maven.org/maven2/com/example/art/maven-metadata.xml":
            "<metadata><versioning><latest>2.0-SNAPSHOT</latest><release>1.0</release></versioning></metadata>",
          [jarUrl]: jar,
          [`${jarUrl}.sha1`]: digestsOf(jar).sha1,
        },
      });
      const resolved = await mod.resolvePurlArtifact(
        "pkg:maven/com.example/art",
      );
      assert.equal(
        resolved.parentComponent.purl,
        "pkg:maven/com.example/art@1.0",
      );
      resolved.cleanup();
    });
  });

  it("refuses qualifiers that name another file or repository, pointing at repository mode", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root);
      for (const qualifier of [
        "classifier=sources",
        "repository_url=https://repo.example/maven",
        "type=pom",
      ]) {
        await assert.rejects(
          () =>
            mod.resolvePurlArtifact(
              `pkg:maven/com.example/art@1.0?${qualifier}`,
            ),
          /--purl-source repo/,
          qualifier,
        );
      }
      assert.equal(gatedGet.callCount, 0);
    });
  });

  it("refuses coordinates that are not plain path segments before any request", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root);
      for (const purl of [
        "pkg:maven/com.example/art@..%2F..%2F..%2Fwp5a-deep",
        "pkg:maven/com..example/art@1.0",
        "pkg:maven/com.example/..%2Fart@1.0",
      ]) {
        await assert.rejects(
          () => mod.resolvePurlArtifact(purl),
          /not plain path segments/,
          purl,
        );
      }
      assert.equal(gatedGet.callCount, 0, "no checksum or jar was requested");
      assert.deepEqual(readdirSync(root), []);
    });
  });
});

describe("purl types", () => {
  it("keeps the repository behavior of source reference purls", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root);
      for (const purl of [
        "pkg:github/cdxgen/cdxgen",
        "pkg:bitbucket/acme/app@1.0.0",
        "pkg:generic/example@1.0.0?vcs_url=git+https://github.com/cdxgen/cdxgen.git",
      ]) {
        assert.equal(await mod.resolvePurlArtifact(purl), undefined, purl);
      }
      assert.equal(gatedGet.callCount, 0);
    });
  });

  it("points a golang purl at repository mode and says so plainly for a type neither mode reads", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root);
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:golang/github.com/acme/api@1.0.0"),
        /--purl-source repo/,
      );
      await assert.rejects(
        () => mod.resolvePurlArtifact("pkg:nuget/Some.Package@1.0.0"),
        /Neither artifact mode nor repository mode supports the purl type 'nuget'/,
      );
      assert.equal(gatedGet.callCount, 0);
    });
  });

  it("answers undefined for a string that is not a purl", async () => {
    const { resolvePurlArtifact } = await esmock("./purlArtifacts.js", {});
    assert.equal(await resolvePurlArtifact("./local/dir"), undefined);
    assert.equal(await resolvePurlArtifact(undefined), undefined);
  });
});

describe("prepareArtifactScan", () => {
  it("sets the scan options an extracted release needs", async () => {
    await withTempRoot(async (root) => {
      const bytes = await tarballOf({ "package.json": "{}" }, "package");
      const digests = digestsOf(bytes);
      const { mod } = await loadModule(root, {
        documents: {
          "https://registry.npmjs.org/test-pkg/1.0.0": npmVersionDocument(
            ssri("sha512", digests.sha512),
          ),
        },
        downloads: { [NPM_TARBALL_URL]: bytes },
      });
      const options = { installDeps: true };
      const resolved = await mod.prepareArtifactScan(
        "pkg:npm/test-pkg@1.0.0",
        options,
      );
      assert.equal(options.installDeps, false);
      assert.equal(options.scanPathIsTemporary, true);
      assert.equal(options.parentComponent.purl, "pkg:npm/test-pkg@1.0.0");
      assert.ok(existsSync(resolved.dirPath));
      resolved.cleanup();
    });
  });

  it("leaves the options alone in repository mode", async () => {
    await withTempRoot(async (root) => {
      const { mod, gatedGet } = await loadModule(root);
      const options = { purlSource: "repo", installDeps: true };
      assert.equal(
        await mod.prepareArtifactScan("pkg:npm/test-pkg@1.0.0", options),
        undefined,
      );
      assert.deepEqual(options, { purlSource: "repo", installDeps: true });
      assert.equal(gatedGet.callCount, 0);
    });
  });
});
