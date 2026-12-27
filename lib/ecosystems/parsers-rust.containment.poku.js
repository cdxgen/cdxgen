import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { createBom } from "../cli/index.js";
import {
  parseCargoManifestDependencyData,
  parseCargoManifestDependencyKinds,
  parseCargoTomlData,
} from "./parsers-rust.js";

const fixtures = fileURLToPath(
  new URL("../../test/data/cargo-containment/", import.meta.url),
);
const isWin = process.platform === "win32";
const slashed = (p) => p.replaceAll("\\", "/");

/** A crate whose every field would show in a BOM if it were read. */
const canaryCrate = (name) => `[package]
name = "canary-${name}"
version = "6.6.6"
authors = ["CANARY AUTHOR"]
repository = "https://canary.invalid/${name}"

[dependencies]
canary-transitive = "7.7.7"
`;

const plainCrate = (name, extra = "") => `[package]
name = "${name}"
version = "1.0.0"
${extra}`;

function write(file, content) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
}

/** A junction on Windows needs no privilege; a file link may be refused. */
function link(target, linkPath, type) {
  try {
    mkdirSync(path.dirname(linkPath), { recursive: true });
    symlinkSync(target, linkPath, type);
    return true;
  } catch {
    return false;
  }
}

/**
 * A scan root `repo` beside a `private` directory that holds canary crates.
 */
async function withTree(callback) {
  const base = realpathSync(
    mkdtempSync(path.join(tmpdir(), "cdxgen-cargo-containment-")),
  );
  const repo = path.join(base, "repo");
  const outside = path.join(base, "private");
  mkdirSync(repo);
  write(path.join(outside, "crate", "Cargo.toml"), canaryCrate("crate"));
  try {
    return await callback({ base, repo, outside });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

async function withEnv(values, callback) {
  const saved = Object.fromEntries(
    Object.keys(values).map((name) => [name, process.env[name]]),
  );
  Object.assign(process.env, values);
  try {
    return await callback();
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
}

/** Everything the three manifest readers say about one manifest. */
async function readAll(manifest, scanRoot) {
  const context = { scanRoot };
  return JSON.stringify([
    await parseCargoTomlData(manifest, true, {}, { ...context }),
    parseCargoManifestDependencyData(manifest, { ...context }),
    [...parseCargoManifestDependencyKinds(manifest, { ...context }).keys()],
  ]);
}

async function assertNothingRead(manifest, scanRoot) {
  const output = await readAll(manifest, scanRoot);
  assert.ok(!/canary-crate|6\.6\.6|CANARY|canary\.invalid/.test(output));
}

await describe("Cargo workspace members stay inside the scan root", async () => {
  await it("ignores a member that climbs out with ..", async () => {
    await withTree(async ({ repo }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(manifest, '[workspace]\nmembers = ["../private/crate"]\n');
      await assertNothingRead(manifest, repo);
    });
  });

  await it("ignores an absolute member", async () => {
    await withTree(async ({ repo, outside }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `[workspace]\nmembers = ["${slashed(path.join(outside, "crate"))}"]\n`,
      );
      await assertNothingRead(manifest, repo);
    });
  });

  await it("does not search a glob that leads outside", async () => {
    await withTree(async ({ repo, outside }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `[workspace]\nmembers = ["../private/*", "${slashed(outside)}/*", "{..,x}/private/*"]\n`,
      );
      await assertNothingRead(manifest, repo);
    });
  });

  await it("ignores a member directory that links outside", async () => {
    await withTree(async ({ repo, outside }) => {
      if (
        !link(
          path.join(outside, "crate"),
          path.join(repo, "linked"),
          "junction",
        )
      ) {
        return;
      }
      const manifest = path.join(repo, "Cargo.toml");
      for (const member of ["linked", "link*", "*/**", "linked/**"]) {
        write(manifest, `[workspace]\nmembers = ["${member}"]\n`);
        await assertNothingRead(manifest, repo);
      }
    });
  });

  await it("refuses brace bombs quickly and keeps the other members", async () => {
    await withTree(async ({ repo }) => {
      const bomb = "{a,b}".repeat(14);
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `[workspace]\nmembers = ["${bomb}/usr/**", "/usr/**/${bomb}", "${bomb}", "crates/*"]\n`,
      );
      write(path.join(repo, "crates", "one", "Cargo.toml"), plainCrate("one"));
      const startedAt = Date.now();
      const output = await readAll(manifest, repo);
      assert.ok(Date.now() - startedAt < 10000);
      assert.ok(output.includes("pkg:cargo/one@1.0.0"));
    });
  });

  await it("does not spend the glob budget on members that do not exist", async () => {
    await withTree(async ({ repo }) => {
      const members = Array.from({ length: 2000 }, (_, i) => `"gone${i}"`);
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `[workspace]\nmembers = [${members.join(", ")}, "crates/*"]\n`,
      );
      write(path.join(repo, "crates", "one", "Cargo.toml"), plainCrate("one"));
      const output = await readAll(manifest, repo);
      assert.ok(output.includes("pkg:cargo/one@1.0.0"));
    });
  });

  await it("reads a ../ member that stays inside the scan root", async () => {
    await withTree(async ({ repo }) => {
      write(path.join(repo, "sibling", "Cargo.toml"), plainCrate("sibling"));
      const manifest = path.join(repo, "ws", "Cargo.toml");
      for (const member of ["../sibling", "../sib*"]) {
        write(manifest, `[workspace]\nmembers = ["${member}"]\n`);
        const output = await readAll(manifest, repo);
        assert.ok(output.includes("pkg:cargo/sibling@1.0.0"));
      }
    });
  });
});

await describe("Cargo path dependencies stay inside the scan root", async () => {
  await it("gives an outside target the component of a missing one", async () => {
    await withTree(async ({ repo, outside }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        plainCrate(
          "app",
          '[dependencies]\ndep = { path = "../private/crate" }\n',
        ),
      );
      const componentOfDependency = async () =>
        (await parseCargoTomlData(manifest, true, {}, { scanRoot: repo }))[1];
      await assertNothingRead(manifest, repo);
      const rejected = await componentOfDependency();
      rmSync(outside, { recursive: true, force: true });
      assert.deepStrictEqual(rejected, await componentOfDependency());
      assert.ok(
        !rejected.properties.some(
          (property) => property.name === "cdx:cargo:resolvedMemberPath",
        ),
      );
    });
  });

  await it("ignores an outside path inherited from the workspace", async () => {
    await withTree(async ({ repo }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `${plainCrate("app", "[dependencies]\ndep = { workspace = true }\n")}
[workspace.dependencies]
dep = { path = "../private/crate" }
`,
      );
      await assertNothingRead(manifest, repo);
    });
  });

  await it("ignores an in-tree link that leads outside", async () => {
    await withTree(async ({ repo, outside }) => {
      if (
        !link(
          path.join(outside, "crate"),
          path.join(repo, "vendor"),
          "junction",
        )
      ) {
        return;
      }
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        plainCrate("app", '[dependencies]\ndep = { path = "vendor" }\n'),
      );
      await assertNothingRead(manifest, repo);
    });
  });

  await it("reads a ../sibling target inside the scan root", async () => {
    await withTree(async ({ repo }) => {
      write(path.join(repo, "sibling", "Cargo.toml"), plainCrate("sibling"));
      const manifest = path.join(repo, "app", "Cargo.toml");
      write(
        manifest,
        plainCrate("app", '[dependencies]\ndep = { path = "../sibling" }\n'),
      );
      const output = await readAll(manifest, repo);
      assert.ok(output.includes("pkg:cargo/sibling@1.0.0"));
    });
  });

  await it("reads outside when external links are followed", async () => {
    await withTree(async ({ repo }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        `${plainCrate("app", '[dependencies]\ndep = { path = "../private/crate" }\n')}
[workspace]
members = ["../private/*"]
`,
      );
      await withEnv({ CDXGEN_FOLLOW_EXTERNAL_SYMLINKS: "true" }, async () => {
        const output = await readAll(manifest, repo);
        assert.ok(output.includes("pkg:cargo/canary-crate@6.6.6"));
      });
    });
  });

  await it("keeps reading for a library caller without a scan root", async () => {
    await withTree(async ({ repo }) => {
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        plainCrate(
          "app",
          '[dependencies]\ndep = { path = "../private/crate" }\n',
        ),
      );
      const output = await readAll(manifest, undefined);
      assert.ok(output.includes("canary-crate"));
    });
  });
});

await describe("Cargo workspace root above the scan root", async () => {
  async function scanMember(callback) {
    await withTree(async ({ base }) => {
      const workspace = path.join(base, "ws");
      write(
        path.join(workspace, "Cargo.toml"),
        `[workspace]
members = ["member", "other", "**"]

[workspace.package]
authors = ["Inherited Author"]
`,
      );
      write(path.join(workspace, "other", "Cargo.toml"), canaryCrate("crate"));
      const member = path.join(workspace, "member");
      const manifest = path.join(member, "Cargo.toml");
      write(manifest, plainCrate("member", "authors.workspace = true\n"));
      await callback({ workspace, member, manifest });
    });
  }

  await it("is inherited from, without reading its other members", async () => {
    await scanMember(async ({ workspace, member, manifest }) => {
      const list = await parseCargoTomlData(
        manifest,
        false,
        {},
        { scanRoot: member },
      );
      assert.strictEqual(list[0].author, "Inherited Author");
      assert.ok(
        list[0].properties.some(
          (property) =>
            property.name === "cdx:cargo:workspaceRoot" &&
            property.value === path.join(workspace, "Cargo.toml"),
        ),
      );
      await assertNothingRead(manifest, member);
    });
  });

  await it("is not read when the allowed paths leave it out", async () => {
    await scanMember(async ({ member, manifest }) => {
      await withEnv({ CDXGEN_ALLOWED_PATHS: member }, async () => {
        const list = await parseCargoTomlData(
          manifest,
          false,
          {},
          { scanRoot: member },
        );
        assert.strictEqual(list[0].name, "member");
        assert.strictEqual(list[0].author, undefined);
        assert.ok(
          !list[0].properties.some(
            (property) => property.name === "cdx:cargo:workspaceRoot",
          ),
        );
      });
    });
  });
});

await describe("Cargo manifests that are not regular files", async () => {
  /** Run in a child process, so a read that never ends fails the test. */
  function assertFinishes(manifest, scanRoot) {
    const parserUrl = pathToFileURL(
      path.resolve("lib/ecosystems/parsers-rust.js"),
    ).href;
    const script = `
      const { parseCargoTomlData, parseCargoManifestDependencyData } =
        await import(${JSON.stringify(parserUrl)});
      const manifest = ${JSON.stringify(manifest)};
      const context = { scanRoot: ${JSON.stringify(scanRoot)} };
      await parseCargoTomlData(manifest, true, {}, context);
      parseCargoManifestDependencyData(manifest, context);
    `;
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", script],
      { timeout: 60000, encoding: "utf-8" },
    );
    assert.strictEqual(result.status, 0, result.stderr || String(result.error));
  }

  await it("does not open a FIFO", async () => {
    if (isWin) {
      return;
    }
    await withTree(async ({ repo }) => {
      mkdirSync(path.join(repo, "pipe"));
      execFileSync("mkfifo", [path.join(repo, "pipe", "Cargo.toml")]);
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        plainCrate(
          "app",
          '[dependencies]\ndep = { path = "pipe" }\n[workspace]\nmembers = ["pipe", "pip*"]\n',
        ),
      );
      assertFinishes(manifest, repo);
      assertFinishes(manifest, undefined);
      assertFinishes(path.join(repo, "pipe", "Cargo.toml"), repo);
    });
  });

  await it("does not open a device behind a link", async () => {
    if (isWin) {
      return;
    }
    await withTree(async ({ repo }) => {
      if (!link("/dev/zero", path.join(repo, "zero", "Cargo.toml"), "file")) {
        return;
      }
      const manifest = path.join(repo, "Cargo.toml");
      write(
        manifest,
        plainCrate("app", '[dependencies]\ndep = { path = "zero" }\n'),
      );
      assertFinishes(manifest, repo);
      assertFinishes(manifest, undefined);
    });
  });
});

await describe("createBom() of a Rust project that points outside", async () => {
  await it("copies nothing from beside the fixture project", async () => {
    const base = realpathSync(
      mkdtempSync(path.join(tmpdir(), "cdxgen-cargo-fixture-")),
    );
    try {
      cpSync(fixtures, base, { recursive: true });
      for (const multiProject of [false, true]) {
        const { bomJson } = await createBom(path.join(base, "repo"), {
          projectType: ["rust"],
          multiProject,
          installDeps: false,
          specVersion: 1.6,
        });
        const output = JSON.stringify(bomJson);
        assert.ok(output.includes("inside"));
        // The dependency is declared by the project, so its name may appear
        assert.ok(
          !/canary-crate|canary-transitive|6\.6\.6|CANARY|canary\.invalid/.test(
            output,
          ),
        );
      }
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  await it("copies nothing from outside the scan root", async () => {
    await withTree(async ({ repo, outside }) => {
      link(path.join(outside, "crate"), path.join(repo, "linked"), "junction");
      write(
        path.join(repo, "Cargo.toml"),
        `${plainCrate("app", '[dependencies]\ndep = { path = "../private/crate" }\nother = { path = "linked" }\n')}
[workspace]
members = ["../private/crate", "${slashed(outside)}/*", "linked", "sub"]
`,
      );
      write(
        path.join(repo, "sub", "Cargo.toml"),
        plainCrate(
          "sub",
          '[dependencies]\ndep = { path = "../../private/crate" }\n',
        ),
      );
      for (const multiProject of [false, true]) {
        const result = await createBom(repo, {
          projectType: ["rust"],
          multiProject,
          installDeps: false,
          specVersion: 1.6,
        });
        const output = JSON.stringify(result.bomJson);
        assert.ok(output.includes("pkg:cargo/sub@1.0.0"));
        assert.ok(
          !/canary-crate|canary-transitive|6\.6\.6|CANARY|canary\.invalid/.test(
            output,
          ),
        );
      }
    });
  });
});
