import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createNodejsBom } from "../cli/jsBom.js";
import { findDenoJson, parseDenoJsonFile } from "./denoutils.js";
import { loadNpmrcConfig } from "./npmutils.js";
import {
  parsePkgLock,
  parsePnpmLock,
  parsePnpmWorkspace,
  parseYarnWorkspace,
} from "./parsers-js.js";

const fixtures = fileURLToPath(
  new URL("../../test/data/js-containment/", import.meta.url),
);
const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const isWindows = process.platform === "win32";
const CANARY = /canary/i;
const outsideManifest = {
  name: "canary-outside-name",
  version: "9.9.9-canary",
  license: "Canary-License",
  workspaces: ["canary-member"],
};

function write(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(
    file,
    typeof content === "string" ? content : JSON.stringify(content),
  );
}

function link(target, path) {
  mkdirSync(dirname(path), { recursive: true });
  symlinkSync(target, path);
}

// A scan root at <base>/project with things to steal in <base>/private
async function inTree(run) {
  // The real path, because arborist loads a tree reached through a link, such
  // as the macOS temporary directory, as a link without dependencies.
  const base = realpathSync(
    mkdtempSync(join(tmpdir(), "cdxgen-js-containment-")),
  );
  const root = join(base, "project");
  const outside = join(base, "private");
  mkdirSync(root, { recursive: true });
  write(join(outside, "pkg", "package.json"), outsideManifest);
  write(join(outside, "deno.json"), outsideManifest);
  write(join(outside, "npmrc"), "registry=https://canary.example/\n");
  write(join(outside, "workspace.yaml"), "packages:\n  - canary/*\n");
  try {
    await run({ base, outside, root });
  } finally {
    rmSync(base, { force: true, recursive: true });
  }
}

function pnpmProject(root, outside) {
  copyFileSync(join(fixtures, "pnpm-lock.yaml"), join(root, "pnpm-lock.yaml"));
  write(join(root, "packages", "inside", "package.json"), {
    name: "inside",
    version: "1.0.0",
  });
  if (!isWindows) {
    link(join(outside, "pkg"), join(root, "packages", "escape"));
  }
}

function npmProject(root) {
  copyFileSync(
    join(fixtures, "package-lock.json"),
    join(root, "package-lock.json"),
  );
  write(join(root, "package.json"), {
    name: "app",
    version: "1.0.0",
    dependencies: { dep: "1.0.0" },
  });
}

async function withFollow(run) {
  process.env.CDXGEN_FOLLOW_EXTERNAL_SYMLINKS = "true";
  try {
    await run();
  } finally {
    delete process.env.CDXGEN_FOLLOW_EXTERNAL_SYMLINKS;
  }
}

// Runs a snippet in its own process, so that a read that never ends fails the
// test instead of stalling it.
function runBounded(body) {
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", body],
    {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, CDXGEN_NO_CACHE: "true" },
      killSignal: "SIGKILL",
      maxBuffer: 64 * 1024 * 1024,
      timeout: 40000,
    },
  );
  assert.strictEqual(result.signal, null, "the read did not end");
  assert.strictEqual(result.status, 0, result.stderr);
  return result.stdout;
}

await describe("pnpm importer keys stay inside the scan", async () => {
  await it("does not read, and does not fail on, hostile keys", async () => {
    await inTree(async ({ root, outside }) => {
      pnpmProject(root, outside);
      const result = await parsePnpmLock(
        join(root, "pnpm-lock.yaml"),
        { name: "app", version: "1.0.0" },
        [],
        {},
        {},
        {},
        root,
      );
      assert.doesNotMatch(JSON.stringify(result), CANARY);
      assert.ok(
        result.parentSubComponents.some((c) => c.name === "inside"),
        "the importer inside the tree is still named",
      );
    });
  });

  await it("names a sibling importer above the lock file's directory", async () => {
    await inTree(async ({ root }) => {
      write(join(root, "sibling", "package.json"), {
        name: "sibling",
        version: "2.0.0",
      });
      write(
        join(root, "sub", "pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  ../sibling: {}\n",
      );
      const result = await parsePnpmLock(
        join(root, "sub", "pnpm-lock.yaml"),
        { name: "app" },
        [],
        {},
        {},
        {},
        root,
      );
      assert.deepStrictEqual(
        result.parentSubComponents.map((c) => c.name),
        ["sibling"],
      );
    });
  });
});

await describe("installed manifests behind links out of the scan", async () => {
  if (isWindows) {
    return;
  }
  for (const deep of [false, true]) {
    await it(`gives nothing from outside (deep: ${deep})`, async () => {
      await inTree(async ({ root, outside }) => {
        npmProject(root);
        link(join(outside, "pkg"), join(root, "node_modules", "dep"));
        const result = await parsePkgLock(join(root, "package-lock.json"), {
          deep,
          scanRoot: root,
        });
        assert.doesNotMatch(JSON.stringify(result), CANARY);
        assert.ok(result.pkgList.some((c) => c.purl === "pkg:npm/dep@1.0.0"));
      });
    });

    await it(`does not read a linked root manifest (deep: ${deep})`, async () => {
      await inTree(async ({ root, outside }) => {
        npmProject(root);
        rmSync(join(root, "package.json"));
        link(join(outside, "pkg", "package.json"), join(root, "package.json"));
        mkdirSync(join(root, "node_modules"));
        const result = await parsePkgLock(join(root, "package-lock.json"), {
          deep,
          scanRoot: root,
        });
        assert.doesNotMatch(JSON.stringify(result), CANARY);
        assert.strictEqual(result.pkgList[0].name, "app");
      });
    });
  }

  await it("does not read a link target the lock file names", async () => {
    await inTree(async ({ root }) => {
      write(join(root, "package-lock.json"), {
        name: "app",
        lockfileVersion: 3,
        packages: {
          "": { name: "app", dependencies: { dep: "file:../private/pkg" } },
          "../private/pkg": { name: "dep", version: "1.0.0" },
          "node_modules/dep": { link: true, resolved: "../private/pkg" },
        },
      });
      const result = await parsePkgLock(join(root, "package-lock.json"), {
        scanRoot: root,
      });
      assert.doesNotMatch(JSON.stringify(result), CANARY);
    });
  });

  await it("keeps a workspace link above the lock file's directory", async () => {
    await inTree(async ({ root }) => {
      const app = join(root, "app");
      write(join(root, "packages", "a", "package.json"), {
        name: "a",
        version: "3.0.0",
        license: "MIT",
      });
      write(join(app, "package.json"), {
        name: "app",
        dependencies: { a: "file:../packages/a" },
      });
      write(join(app, "package-lock.json"), {
        name: "app",
        lockfileVersion: 3,
        packages: {
          "": { name: "app", dependencies: { a: "file:../packages/a" } },
          "../packages/a": { name: "a", version: "3.0.0" },
          "node_modules/a": { link: true, resolved: "../packages/a" },
        },
      });
      link(join(root, "packages", "a"), join(app, "node_modules", "a"));
      for (const deep of [false, true]) {
        const result = await parsePkgLock(join(app, "package-lock.json"), {
          deep,
          scanRoot: root,
        });
        const a = result.pkgList.find((c) => c.name === "a");
        assert.strictEqual(a?.version, "3.0.0");
        assert.strictEqual(a?.license, "MIT");
      }
    });
  });

  await it("reads outside when the operator asks for it", async () => {
    await inTree(async ({ root, outside }) => {
      npmProject(root);
      link(join(outside, "pkg"), join(root, "node_modules", "dep"));
      await withFollow(async () => {
        const result = await parsePkgLock(join(root, "package-lock.json"), {
          scanRoot: root,
        });
        assert.match(JSON.stringify(result), CANARY);
      });
    });
  });
});

await describe("files opened by a fixed name", async () => {
  if (isWindows) {
    return;
  }
  await it("leaves out workspace, deno and npmrc links out of the scan", async () => {
    await inTree(async ({ root, outside }) => {
      link(join(outside, "workspace.yaml"), join(root, "pnpm-workspace.yaml"));
      link(join(outside, "pkg", "package.json"), join(root, "package.json"));
      link(join(outside, "deno.json"), join(root, "deno.json"));
      link(join(outside, "npmrc"), join(root, ".npmrc"));
      const workspace = join(root, "pnpm-workspace.yaml");
      const manifest = join(root, "package.json");
      assert.deepStrictEqual(parsePnpmWorkspace(workspace, root), {});
      assert.deepStrictEqual(parseYarnWorkspace(manifest, root), {});
      assert.strictEqual(findDenoJson(root, root), undefined);
      assert.strictEqual(
        parseDenoJsonFile(join(root, "deno.json"), root),
        undefined,
      );
      assert.doesNotMatch(JSON.stringify(loadNpmrcConfig(root)), CANARY);
      await withFollow(async () => {
        assert.match(JSON.stringify(loadNpmrcConfig(root)), CANARY);
        assert.ok(findDenoJson(root, root));
        assert.ok(parsePnpmWorkspace(workspace, root).packages);
      });
    });
  });

  await it("follows an npmrc link that stays in the scan", async () => {
    await inTree(async ({ root }) => {
      write(join(root, "shared-npmrc"), "registry=https://in.example/\n");
      link(join(root, "shared-npmrc"), join(root, "sub", ".npmrc"));
      assert.strictEqual(
        loadNpmrcConfig(join(root, "sub"), root).registry,
        "https://in.example/",
      );
    });
  });

  await it("puts nothing from outside into the BOM", async () => {
    for (const lockFile of [
      "pnpm-lock.yaml",
      "package-lock.json",
      "yarn.lock",
      "bun.lock",
      "deno.lock",
    ]) {
      await inTree(async ({ root, outside }) => {
        if (lockFile === "pnpm-lock.yaml") {
          pnpmProject(root, outside);
          link(
            join(outside, "workspace.yaml"),
            join(root, "pnpm-workspace.yaml"),
          );
        } else if (lockFile === "package-lock.json") {
          copyFileSync(join(fixtures, lockFile), join(root, lockFile));
          link(join(outside, "pkg"), join(root, "node_modules", "dep"));
        } else {
          write(
            join(root, lockFile),
            {
              "yarn.lock": "# yarn lockfile v1\n",
              "bun.lock": { lockfileVersion: 1, workspaces: {}, packages: {} },
              "deno.lock": { version: "4" },
            }[lockFile],
          );
          link(join(outside, "deno.json"), join(root, "deno.json"));
        }
        link(join(outside, "pkg", "package.json"), join(root, "package.json"));
        const bom = await createNodejsBom(root, {
          installDeps: false,
          multiProject: true,
          projectType: ["js"],
          specVersion: 1.6,
        });
        assert.doesNotMatch(JSON.stringify(bom), CANARY, lockFile);
      });
    }
  });

  await it("does not search workspace patterns that leave the scan", async () => {
    await inTree(async ({ outside, root }) => {
      for (const pattern of [
        "../private/*",
        `${outside.replaceAll("\\", "/")}/*`,
        "{a,b}".repeat(14),
      ]) {
        npmProject(root);
        write(join(root, "package.json"), {
          name: "app",
          version: "1.0.0",
          dependencies: { dep: "1.0.0" },
          workspaces: [pattern],
        });
        for (const deep of [false, true]) {
          const { pkgList } = await parsePkgLock(
            join(root, "package-lock.json"),
            { deep, scanRoot: root },
          );
          assert.ok(pkgList.length > 0);
          assert.doesNotMatch(
            JSON.stringify(pkgList.map(({ name, version }) => [name, version])),
            CANARY,
          );
        }
      }
    });
  });

  await it("does not stall on links to /dev/zero", async () => {
    await inTree(async ({ root }) => {
      npmProject(root);
      for (const name of [
        "package.json",
        "pnpm-workspace.yaml",
        "deno.json",
        ".npmrc",
        "node_modules/dep/package.json",
        "packages/w/package.json",
      ]) {
        rmSync(join(root, name), { force: true });
        link("/dev/zero", join(root, name));
      }
      const output = runBounded(`
        const { parsePkgLock, parsePnpmWorkspace } = await import("./lib/ecosystems/parsers-js.js");
        const { findDenoJson } = await import("./lib/ecosystems/denoutils.js");
        const { loadNpmrcConfig } = await import("./lib/ecosystems/npmutils.js");
        const root = ${JSON.stringify(root)};
        parsePnpmWorkspace(root + "/pnpm-workspace.yaml", root);
        findDenoJson(root, root);
        loadNpmrcConfig(root);
        for (const deep of [false, true]) {
          const result = await parsePkgLock(root + "/package-lock.json", { deep, scanRoot: root });
          console.log("FOUND " + result.pkgList.map((c) => c.purl).join(" "));
        }
      `);
      assert.strictEqual(
        output.match(/FOUND .*pkg:npm\/dep@1\.0\.0/g)?.length,
        2,
      );
    });
  });
});
