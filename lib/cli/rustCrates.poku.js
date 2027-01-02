// A scan of a root file system with Rust programs, and a stand-in for blint.
// The scan runs in a child process without plugins.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { rustCrate, twoRustPrograms } from "../../test/helpers/rustFixtures.js";

// The script is outside the project, where Deno does not find its import map.
const DENO_ARGS = globalThis.Deno
  ? ["run", "-A", "--config", resolve("deno.json")]
  : [];
const INDEX = pathToFileURL(resolve("lib/cli/index.js")).href;
const ELF = Buffer.from("7f454c4602010100", "hex");
const programOf = (text) => Buffer.concat([ELF, Buffer.from(text)]);
const CRATE_LIST = "cdx:cargo:crateList";

const WHEEL = "usr/lib/python3/dist-packages/rusty";
const FILES = {
  "etc/os-release": "ID=alpine\nVERSION_ID=3.22.0\n",
  "app/server": programOf("\0.dep-v0\0"),
  [`${WHEEL}/_rusty.abi3.so`]: programOf("library/std/src/"),
  "usr/bin/plain": programOf("nothing to see"),
  [`${WHEEL}-1.0.0.dist-info/METADATA`]:
    "Metadata-Version: 2.4\nName: rusty\nVersion: 1.0.0\n",
  [`${WHEEL}-1.0.0.dist-info/sboms/rusty.cyclonedx.json`]: JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    components: [
      {
        ...rustCrate("itoa@1.0.15", []),
        "bom-ref":
          "registry+https://github.com/rust-lang/crates.io-index#itoa@1.0.15",
      },
      rustCrate("ryu@1.0.20", []),
    ],
    dependencies: [
      {
        ref: "pkg:cargo/ryu@1.0.20",
        dependsOn: [
          "registry+https://github.com/rust-lang/crates.io-index#itoa@1.0.15",
        ],
      },
    ],
  }),
};

/**
 * Scan the files above.
 *
 * @param {{featureFlags?: string[], env?: Object, blint?: string}} setup CLI
 *   flags, variables, and what the stand-in for blint does
 * @returns {{bom: Object, notes: Object[], isBlintStarted: boolean}}
 */
function scan({ featureFlags, env = {}, blint } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-rust-crates-"));
  try {
    const root = join(dir, "root");
    for (const [file, content] of Object.entries(FILES)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content, { mode: 0o755 });
    }
    const started = join(dir, "started");
    const standIn = join(dir, "blint-stand-in");
    if (blint !== undefined) {
      writeFileSync(
        standIn,
        `#!/usr/bin/env node
const fs = require("node:fs");
const target = process.argv[process.argv.indexOf("-o") + 1];
fs.writeFileSync(${JSON.stringify(started)}, "");
fs.writeFileSync(target, ${JSON.stringify(blint)});
`,
      );
      chmodSync(standIn, 0o755);
    }
    const script = join(dir, "scan.mjs");
    const options = {
      projectType: ["rootfs"],
      multiProject: true,
      installDeps: false,
      specVersion: 1.7,
      featureFlags,
    };
    writeFileSync(
      script,
      `import { createBom } from ${JSON.stringify(INDEX)};
import { getNotes } from ${JSON.stringify(
        pathToFileURL(resolve("lib/core/notes.js")).href,
      )};
const bom = await createBom(${JSON.stringify(root)}, ${JSON.stringify(options)});
console.log("@@" + JSON.stringify({ bom: bom.bomJson, notes: getNotes() }));
`,
    );
    const result = spawnSync(process.execPath, [...DENO_ARGS, script], {
      cwd: process.cwd(),
      encoding: "utf-8",
      env: {
        ...process.env,
        IMAGE_RUST_CRATES: "",
        CDXGEN_PLUGINS_DIR: join(dir, "no-plugins"),
        BLINT_CMD: standIn,
        ...env,
      },
      maxBuffer: 64 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    if (!line) {
      throw new Error(result.stderr || result.stdout);
    }
    const { bom, notes } = JSON.parse(line.slice(2));
    return {
      bom,
      notes: notes.filter(({ code }) => code === "CDX1735"),
      isBlintStarted: existsSync(started),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const crateListsOf = ({ components }) =>
  components.flatMap(({ "bom-ref": ref, type, properties }) =>
    type === "file"
      ? (properties ?? [])
          .filter(({ name }) => name === CRATE_LIST)
          .map(({ value }) => [ref, value])
      : [],
  );
const refsOf = ({ components }) =>
  components.map((component) => component["bom-ref"]).sort();

describe("crates of the Rust programs in an image", () => {
  // Windows starts no script by its first line.
  const canStart = process.platform !== "win32";
  const plain = scan({ blint: "{}" });

  it("does nothing without the flag", () => {
    assert.strictEqual(plain.isBlintStarted, false);
    assert.deepStrictEqual(plain.notes, []);
    assert.ok(!JSON.stringify(plain.bom).includes(CRATE_LIST));
  });

  it("lists them with the flag", () => {
    if (!canStart) {
      return;
    }
    const { bom, notes, isBlintStarted } = scan({
      featureFlags: ["image-rust-crates"],
      blint: JSON.stringify(twoRustPrograms()),
    });
    assert.ok(isBlintStarted);
    assert.deepStrictEqual(notes, []);
    const server = "pkg:generic/server#app/server";
    const extension = `pkg:generic/_rusty.abi3.so#${WHEEL}/_rusty.abi3.so`;
    assert.deepStrictEqual(crateListsOf(bom), [
      [server, "embedded"],
      [extension, "partial"],
    ]);
    const dependsOn = (ref) =>
      bom.dependencies.find((entry) => entry.ref === ref)?.dependsOn;
    assert.deepStrictEqual(dependsOn(server), [
      "library:fork:2.0.0",
      "pkg:cargo/serde@1.0.228",
    ]);
    assert.deepStrictEqual(dependsOn(extension), [
      "pkg:cargo/itoa@1.0.15",
      "pkg:cargo/memchr@2.7.6",
    ]);
    assert.deepStrictEqual(dependsOn("library:fork:2.0.0"), [
      "pkg:cargo/memchr@2.7.6",
    ]);
    // The SBOM of the wheel lists this crate as well.
    const named = ({ components }, wanted) =>
      components
        .flatMap((component) => [component, ...(component.components ?? [])])
        .filter(({ name }) => name === wanted);
    assert.strictEqual(named(plain.bom, "itoa").length, 1);
    const itoa = named(bom, "itoa");
    assert.strictEqual(itoa.length, 1);
    assert.ok(
      itoa[0].evidence.occurrences.some(
        ({ location }) => location === `/${WHEEL}/_rusty.abi3.so`,
      ),
    );
    // A crate that only the wheel names stays with the wheel.
    assert.ok(!refsOf(bom).includes("pkg:cargo/ryu@1.0.20"));
    assert.strictEqual(named(bom, "ryu").length, 1);
    assert.deepStrictEqual(dependsOn("pkg:cargo/ryu@1.0.20"), [
      "pkg:cargo/itoa@1.0.15",
    ]);
    const refs = refsOf(bom);
    assert.strictEqual(new Set(refs).size, refs.length);
    assert.ok(!refs.some((ref) => /cc@|shlex|server-core|plain#/.test(ref)));
  });

  it("goes on without blint and says so once", () => {
    const { bom, notes } = scan({ env: { IMAGE_RUST_CRATES: "true" } });
    assert.strictEqual(notes.length, 1);
    assert.match(
      notes[0].message,
      /of 2 Rust programs .* could not be started/,
    );
    assert.match(notes[0].action, /BLINT_CMD/);
    assert.deepStrictEqual(
      crateListsOf(bom).map(([, value]) => value),
      ["unknown", "unknown"],
    );
    const known = new Set(refsOf(bom));
    assert.ok(refsOf(plain.bom).every((ref) => known.has(ref)));
  });

  it("reports what a damaged or an old document lacks", () => {
    if (!canStart) {
      return;
    }
    const old = twoRustPrograms();
    for (const component of [
      ...old.components,
      ...old.metadata.component.components,
    ]) {
      component.properties = [];
    }
    for (const [blint, reason] of [
      ["{", /blint failed/],
      [JSON.stringify(old), /blint is too old/],
    ]) {
      const { bom, notes } = scan({
        featureFlags: ["image-rust-crates"],
        blint,
      });
      assert.strictEqual(notes.length, 1);
      assert.match(notes[0].message, reason);
      assert.ok(!refsOf(bom).some((ref) => ref.includes("serde")));
    }
  });
});
