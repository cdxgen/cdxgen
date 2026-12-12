import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brotliCompressSync, gzipSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { rawArchive, rawEntry } from "../../test/helpers/rawTar.js";
import { extractFromManifest, extractTar } from "./docker.js";

// The archives here are written by hand, so that the outcome for an untrusted
// layer does not depend on what the tar package is willing to write. The
// assertions name the files that are extracted from each hostile layer.

const listFiles = (root, prefix = "") => {
  const found = [];
  for (const dirent of readdirSync(join(root, prefix), {
    withFileTypes: true,
  })) {
    const relative = prefix ? `${prefix}/${dirent.name}` : dirent.name;
    if (dirent.isDirectory()) {
      found.push(...listFiles(root, relative));
    } else {
      found.push(relative);
    }
  }
  return found.sort();
};

// Extracts one archive into a fresh directory and returns the outcome.
const extractLayer = async (data, name, budget) => {
  const work = mkdtempSync(join(tmpdir(), "cdxgen-untrusted-layer-"));
  try {
    const file = join(work, name);
    writeFileSync(file, data);
    const out = join(work, "out");
    mkdirSync(out);
    const result = await extractTar(file, out, {}, budget);
    return { result, files: listFiles(out) };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
};

const file = (path, body = "x") => rawEntry({ path }, body);

// Lists the files that survive when the layers of an image are merged.
const mergeLayers = async (layers) => {
  const work = mkdtempSync(join(tmpdir(), "cdxgen-untrusted-merge-"));
  try {
    const names = layers.map((data, index) => {
      const name = `layer${index}.tar`;
      writeFileSync(join(work, name), data);
      return name;
    });
    writeFileSync(
      join(work, "manifest.json"),
      JSON.stringify([{ Layers: names }]),
    );
    const out = join(work, "all-layers");
    mkdirSync(out);
    await extractFromManifest(join(work, "manifest.json"), {}, work, out, {});
    return listFiles(out);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
};

describe("extractTar on untrusted layers", () => {
  it("stops at an entry that climbs out of the directory and keeps the files before it", async () => {
    const { result, files } = await extractLayer(
      rawArchive([
        file("app/first.txt"),
        file("../escaped.txt"),
        file("app/last.txt"),
      ]),
      "layer.tar",
    );
    assert.strictEqual(result, false);
    assert.deepStrictEqual(files, ["app/first.txt"]);
  });

  it("extracts the files on both sides of an unsupported entry type", async () => {
    const { result, files } = await extractLayer(
      rawArchive([
        file("app/first.txt"),
        rawEntry({ path: "app/odd", type: "Z" }, "y"),
        file("app/last.txt"),
      ]),
      "layer.tar",
    );
    assert.strictEqual(result, true);
    assert.deepStrictEqual(files, ["app/first.txt", "app/last.txt"]);
  });

  it("extracts a plain and a gzip layer, and refuses a brotli one under any name", async () => {
    const plain = rawArchive([file("app/a.txt"), file("app/b.txt")]);
    const expected = ["app/a.txt", "app/b.txt"];
    assert.deepStrictEqual(await extractLayer(plain, "layer.tar"), {
      result: true,
      files: expected,
    });
    assert.deepStrictEqual(await extractLayer(gzipSync(plain), "layer.tar"), {
      result: true,
      files: expected,
    });
    for (const name of ["layer.tar", "layer.tar.br", "layer.tbr"]) {
      assert.deepStrictEqual(
        await extractLayer(brotliCompressSync(plain), name),
        { result: false, files: [] },
        name,
      );
    }
  });

  it("extracts a gzip layer that is mostly zeros, within the budget", async () => {
    const layer = gzipSync(
      rawArchive([
        file("app/zeros.bin", Buffer.alloc(8 * 1024 * 1024)),
        file("app/after.txt"),
      ]),
      { level: 9 },
    );
    assert.deepStrictEqual(await extractLayer(layer, "layer.tar"), {
      result: true,
      files: ["app/after.txt", "app/zeros.bin"],
    });
  });

  it("stops at the entry that takes the image past its budget", async () => {
    // Each entry is charged 4096 bytes plus its content in whole blocks.
    const layer = rawArchive(
      [1, 2, 3, 4].map((index) => file(`app/${index}`, "a".repeat(600))),
    );
    const budget = { maxBytes: 2 * 5120 + 100, usedBytes: 0 };
    const { result, files } = await extractLayer(layer, "layer.tar", budget);
    assert.strictEqual(result, false);
    assert.ok(!files.includes("app/3"), "the entry over the budget");
    assert.ok(!files.includes("app/4"), "the entry after it");
    assert.strictEqual(budget.usedBytes, 3 * 5120);

    const roomy = { maxBytes: 4 * 5120, usedBytes: 0 };
    const all = await extractLayer(layer, "layer.tar", roomy);
    assert.strictEqual(all.result, true);
    assert.deepStrictEqual(all.files, ["app/1", "app/2", "app/3", "app/4"]);
    assert.strictEqual(roomy.usedBytes, 4 * 5120);
  });
});

describe("extractFromManifest on untrusted layers", () => {
  const base = rawArchive([file("app/keep"), file("app/gone")]);
  const whiteout = rawEntry({ path: "app/.wh.gone" });

  it("applies a whiteout that follows an entry climbing out of the directory", async () => {
    const files = await mergeLayers([
      base,
      rawArchive([
        file("app/new1"),
        file("../escaped"),
        whiteout,
        file("app/new2"),
      ]),
    ]);
    // The whiteout is listed with warnings ignored, the extraction stops at
    // the bad entry.
    assert.deepStrictEqual(files, ["app/keep", "app/new1"]);
  });

  it("applies a whiteout and keeps the files around an unsupported entry type", async () => {
    const files = await mergeLayers([
      base,
      rawArchive([
        file("app/new1"),
        rawEntry({ path: "app/odd", type: "Z" }, "y"),
        whiteout,
        file("app/new2"),
      ]),
    ]);
    assert.deepStrictEqual(files, ["app/keep", "app/new1", "app/new2"]);
  });
});
