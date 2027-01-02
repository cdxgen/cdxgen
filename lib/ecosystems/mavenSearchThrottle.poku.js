import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";

// central.sonatype.com answers a throttled client with 404 and a Retry-After
// header, not with 429. The search that identifies jars by their SHA-1 has to
// read that as a throttle and pause the host, or every later jar of the run
// silently degrades to the manifest heuristics. The jars here carry no Maven
// metadata of their own, so the search is the only identification left.

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = -1;
  for (const byte of buf) {
    c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  }
  return (c ^ -1) >>> 0;
}

/** A minimal stored zip, like the jar builders of the neighbouring tests. */
function buildZip(out, files) {
  const chunks = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBuf = Buffer.from(name, "utf-8");
    const data = Buffer.from(content, "utf-8");
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    chunks.push(local, nameBuf, data);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(data.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBuf.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(Buffer.concat([entry, nameBuf]));
    offset += 30 + nameBuf.length + data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length, 8);
  end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  writeFileSync(out, Buffer.concat([...chunks, centralBuf, end]));
}

async function ecosystemsModuleWithAgent(get) {
  const realActivity = await import("../core/activity.js");
  // The circuit state must be the one this test reads, so the real
  // fetchBatch module is pinned into the mocked graph as well.
  const realFetchBatch = await import("../inventory/fetchBatch.js");
  return esmock(
    "./ecosystems.js",
    {},
    {
      "../core/activity.js": {
        ...realActivity,
        cdxgenAgent: { get },
      },
      "../inventory/fetchBatch.js": { ...realFetchBatch },
    },
  );
}

await it("a 404 with Retry-After pauses the Maven Central search", async () => {
  const savedHome = [process.env.HOME, process.env.USERPROFILE];
  const root = mkdtempSync(join(tmpdir(), "cdxgen-search-throttle-"));
  const warn = sinon.stub(console, "warn");
  const searchUrls = [];
  try {
    mkdirSync(join(root, "home"), { recursive: true });
    process.env.HOME = join(root, "home");
    process.env.USERPROFILE = process.env.HOME;
    const get = sinon.stub().callsFake((url) => {
      if (url.includes("solrsearch")) {
        searchUrls.push(url);
        const err = new Error("Response code 404 (Not Found)");
        err.name = "HTTPError";
        err.response = {
          statusCode: 404,
          headers: { "retry-after": "2684" },
        };
        return Promise.reject(err);
      }
      return Promise.reject(new Error(`unexpected call to ${url}`));
    });
    const { extractJarArchive } = await ecosystemsModuleWithAgent(get);
    const { resetHostCircuits, isHostCircuitOpen } = await import(
      "../inventory/fetchBatch.js"
    );
    resetHostCircuits();
    const jarFile = join(root, "totally-unidentified-1.0.0.jar");
    buildZip(jarFile, {
      "org/ex/Thing.class": "not really a class",
      "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    });
    const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-search-extract-"));
    try {
      await extractJarArchive(jarFile, tempDir);
    } finally {
      rmSync(tempDir, { force: true, recursive: true });
    }
    // The search was asked once, and its throttled 404 opened the circuit.
    assert.strictEqual(searchUrls.length, 1);
    assert.ok(
      isHostCircuitOpen("central.sonatype.com"),
      "the throttled 404 must open the host circuit",
    );
    assert.ok(
      getNotes().some(
        (note) =>
          note.code === "CDX1801" &&
          note.subject.includes("404 with Retry-After"),
      ),
      JSON.stringify(getNotes()),
    );
  } finally {
    warn.restore();
    const { resetHostCircuits } = await import("../inventory/fetchBatch.js");
    resetHostCircuits();
    for (const [index, value] of savedHome.entries()) {
      if (value === undefined) {
        delete process.env[index === 0 ? "HOME" : "USERPROFILE"];
      } else {
        process.env[index === 0 ? "HOME" : "USERPROFILE"] = value;
      }
    }
    rmSync(root, { force: true, recursive: true });
  }
});

await it("a plain 404 stays a miss and does not pause the search", async () => {
  const savedHome = [process.env.HOME, process.env.USERPROFILE];
  const root = mkdtempSync(join(tmpdir(), "cdxgen-search-miss-"));
  const warn = sinon.stub(console, "warn");
  const searchUrls = [];
  try {
    mkdirSync(join(root, "home"), { recursive: true });
    process.env.HOME = join(root, "home");
    process.env.USERPROFILE = process.env.HOME;
    const get = sinon.stub().callsFake((url) => {
      if (url.includes("solrsearch")) {
        searchUrls.push(url);
        const err = new Error("Response code 404 (Not Found)");
        err.name = "HTTPError";
        // A reset header alone is not a throttle: hosts send it with every
        // answer.
        err.response = {
          statusCode: 404,
          headers: {
            "x-ratelimit-reset": String(Math.floor(Date.now() / 1000) + 60),
          },
        };
        return Promise.reject(err);
      }
      return Promise.reject(new Error(`unexpected call to ${url}`));
    });
    const { extractJarArchive } = await ecosystemsModuleWithAgent(get);
    const { resetHostCircuits, isHostCircuitOpen } = await import(
      "../inventory/fetchBatch.js"
    );
    resetHostCircuits();
    for (const name of ["first-1.0.0.jar", "second-1.0.0.jar"]) {
      const jarFile = join(root, name);
      buildZip(jarFile, {
        "org/ex/Thing.class": "not really a class",
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
      });
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-search-extract-"));
      try {
        await extractJarArchive(jarFile, tempDir);
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    }
    // Both hashes were looked up, and no circuit opened.
    assert.strictEqual(searchUrls.length, 2);
    assert.ok(!isHostCircuitOpen("central.sonatype.com"));
  } finally {
    warn.restore();
    const { resetHostCircuits } = await import("../inventory/fetchBatch.js");
    resetHostCircuits();
    for (const [index, value] of savedHome.entries()) {
      if (value === undefined) {
        delete process.env[index === 0 ? "HOME" : "USERPROFILE"];
      } else {
        process.env[index === 0 ? "HOME" : "USERPROFILE"] = value;
      }
    }
    rmSync(root, { force: true, recursive: true });
  }
});

await it("a jar keeps the name of Maven Central when the search is paused", async () => {
  const savedHome = [process.env.HOME, process.env.USERPROFILE];
  const root = mkdtempSync(join(tmpdir(), "cdxgen-search-again-"));
  const { resetHostCircuits, openHostCircuit } = await import(
    "../inventory/fetchBatch.js"
  );
  try {
    mkdirSync(join(root, "home"), { recursive: true });
    process.env.HOME = join(root, "home");
    process.env.USERPROFILE = process.env.HOME;
    const get = sinon.stub().resolves({
      body: {
        response: {
          numFound: 1,
          docs: [{ g: "org.example", a: "thing", v: "1.0.0" }],
        },
      },
    });
    const { extractJarArchive } = await ecosystemsModuleWithAgent(get);
    resetHostCircuits();
    const jarFile = join(root, "thing-1.0.0.jar");
    buildZip(jarFile, {
      "org/ex/Thing.class": "not really a class",
      "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    });
    const purls = [];
    for (const paused of [false, true]) {
      if (paused) {
        openHostCircuit("central.sonatype.com", { delayMs: 60000 });
      }
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-search-extract-"));
      try {
        const packages = await extractJarArchive(jarFile, tempDir);
        purls.push(...packages.map(({ purl }) => purl));
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    }
    assert.deepStrictEqual(purls, [
      "pkg:maven/org.example/thing@1.0.0?type=jar",
      "pkg:maven/org.example/thing@1.0.0?type=jar",
    ]);
  } finally {
    resetHostCircuits();
    for (const [index, value] of savedHome.entries()) {
      if (value === undefined) {
        delete process.env[index === 0 ? "HOME" : "USERPROFILE"];
      } else {
        process.env[index === 0 ? "HOME" : "USERPROFILE"] = value;
      }
    }
    rmSync(root, { force: true, recursive: true });
  }
});
