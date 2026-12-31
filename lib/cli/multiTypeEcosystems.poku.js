/**
 * Ecosystems whose packages must be found whether their type is the only one
 * asked for, one of several, or not named at all.
 */
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createBom } from "./index.js";

const fixtures = fileURLToPath(new URL("../../test/data/", import.meta.url));

const FIXTURES = {
  crystal: "crystal-smoke",
  elm: "elm-smoke",
  erlang: "rebar-smoke",
  gleam: "gleam-smoke",
  julia: "julia-smoke",
  lua: "lua-smoke",
  nim: "nim-smoke",
  ocaml: "opam-smoke",
  perl: "perl-smoke",
  r: "renv-smoke",
  spack: "spack-smoke",
  zig: "zig-smoke",
};

const npmProject = (name) => {
  const root = { name, version: "1.0.0", dependencies: { ms: "2.1.3" } };
  return {
    "package.json": JSON.stringify(root),
    "package-lock.json": JSON.stringify({
      name,
      version: "1.0.0",
      lockfileVersion: 3,
      packages: { "": root, "node_modules/ms": { version: "2.1.3" } },
    }),
  };
};

async function withProject(fn) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-multi-type-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function write(dir, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
}

/**
 * Scan a directory and check that every dependency entry names a component.
 *
 * @param {string} dir Directory to scan
 * @param {string[]} projectType Project types, none to detect them
 * @returns {Promise<{subject: Object, refs: string[]}>} Subject and bom-refs
 */
async function scan(dir, projectType) {
  const { bomJson } = await createBom(dir, {
    installDeps: false,
    multiProject: true,
    projectType,
    specVersion: 1.6,
  });
  const subject = bomJson.metadata.component;
  const refs = bomJson.components.map((c) => c["bom-ref"]);
  const known = new Set([
    ...refs,
    subject?.["bom-ref"],
    ...(subject?.components || []).map((c) => c["bom-ref"]),
  ]);
  for (const { ref, dependsOn } of bomJson.dependencies || []) {
    for (const name of [ref, ...(dependsOn || [])]) {
      assert.ok(name && known.has(name), `${name} is a component`);
    }
  }
  return { subject, refs };
}

await describe("ecosystems in a scan of several types", async () => {
  for (const [type, fixture] of Object.entries(FIXTURES)) {
    await it(`finds the packages of a ${type} project`, async () => {
      await withProject(async (dir) => {
        cpSync(join(fixtures, fixture), dir, { recursive: true });
        const alone = await scan(dir, [type]);
        assert.ok(alone.refs.length);
        const detected = await scan(dir, []);
        assert.deepStrictEqual(detected.refs.sort(), alone.refs.sort());
        assert.strictEqual(detected.subject?.name, alone.subject?.name);
        // A project of another ecosystem that has the same name
        write(dir, npmProject((alone.subject?.name || "web").toLowerCase()));
        for (const types of [[type, "js"], []]) {
          const { refs, subject } = await scan(dir, types);
          assert.deepStrictEqual(
            refs.sort(),
            [...alone.refs, "pkg:npm/ms@2.1.3"].sort(),
          );
          assert.ok(subject["bom-ref"].startsWith("pkg:npm/"));
        }
      });
    });
  }

  await it("makes the project at the scan root the subject", async () => {
    await withProject(async (dir) => {
      write(dir, {
        "gleam.toml": 'name = "service"\nversion = "1.0.0"\n',
        ...Object.fromEntries(
          Object.entries(npmProject("client")).map(([name, text]) => [
            `web/${name}`,
            text,
          ]),
        ),
      });
      const { subject } = await scan(dir, []);
      assert.strictEqual(subject["bom-ref"], "application:service:1.0.0");
      assert.deepStrictEqual(
        subject.components.map((c) => c.name),
        ["client"],
      );
    });
  });

  await it("gives a project without dependencies a bom-ref", async () => {
    for (const [name, text] of [
      ["gleam.toml", 'name = "empty"\nversion = "1.0.0"\n'],
      ["shard.yml", "name: empty\nversion: 1.0.0\n"],
    ]) {
      await withProject(async (dir) => {
        write(dir, { [name]: text });
        const { subject } = await scan(dir, []);
        assert.strictEqual(
          subject?.["bom-ref"],
          "application:empty:1.0.0",
          basename(name),
        );
      });
    }
  });
});
