import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { parseGoListDep } from "../ecosystems/parsers-go.js";
import { collectEmbeddedSboms } from "../ecosystems/pep770.js";
import {
  isPoetry2Project,
  mapInstalledPyModules,
} from "../ecosystems/pythonutils.js";
import { enrichGemsFromLocalCache } from "../ecosystems/rubyutils.js";
import { createBom } from "./index.js";

// Files that builders reach by a fixed name, or by a path a scanned file
// holds, rather than through file discovery. `outside` is a sibling of the
// scanned directory and carries a canary value.

const CANARY = "cdxgencanary";

function write(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
}

async function withTempDir(run) {
  const root = realpathSync(
    mkdtempSync(join(tmpdir(), "cdxgen-companion-containment-")),
  );
  try {
    return await run({
      root,
      project: join(root, "project"),
      outside: join(root, "outside"),
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

async function withEnv(values, run) {
  const previous = Object.fromEntries(
    Object.keys(values).map((name) => [name, process.env[name]]),
  );
  const assign = (entries) => {
    for (const [name, value] of Object.entries(entries)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  };
  assign(values);
  try {
    return await run();
  } finally {
    assign(previous);
  }
}

const embeddedSbom = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  components: [{ type: "library", name: CANARY, version: "1.0" }],
});

// Reads that hang on a FIFO without the checks. Each runs in a child process.
const FIFO_CASES = {
  async compactIndex({ root }) {
    const cache = join(root, "cache");
    mkdirSync(join(cache, "remote", "info"), { recursive: true });
    await enrichGemsFromLocalCache(
      [{ name: "../../../fifo", version: "1.0.0" }],
      { compactIndexCacheDir: cache },
    );
  },
  async compactIndexEntry({ root }) {
    const info = join(root, "cache", "remote", "info");
    mkdirSync(info, { recursive: true });
    symlinkSync(join(root, "fifo"), join(info, "demo"));
    await enrichGemsFromLocalCache([{ name: "demo", version: "1.0.0" }], {
      compactIndexCacheDir: join(root, "cache"),
    });
  },
  poetryProject({ root }) {
    assert.strictEqual(isPoetry2Project(join(root, "fifo")), false);
  },
};

const childCase = process.argv
  .find((arg) => arg.startsWith("--fifo-case="))
  ?.split("=")[1];

if (childCase) {
  await FIFO_CASES[childCase]({ root: process.env.CONTAINMENT_ROOT });
} else {
  describe("companion files of the managed and native builders", async () => {
    await it("ruby: does not read gemspecs of a BUNDLE_PATH outside the scan", async () => {
      const spec = `Gem::Specification.new do |s|\n  s.name = "demo".freeze\n  s.version = "1.0.0"\n  s.description = "${CANARY}".freeze\n  s.licenses = ["MIT".freeze]\nend\n`;
      const scan = (bundlePathOf, extraEnv = {}) =>
        withTempDir(({ project, outside }) => {
          for (const home of [outside, join(project, "vendor", "bundle")]) {
            write(
              join(home, "ruby/3.3.0/specifications/demo-1.0.0.gemspec"),
              spec,
            );
          }
          write(join(project, "Gemfile"), 'gem "demo"\n');
          write(
            join(project, "Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  demo\n",
          );
          write(
            join(project, ".bundle", "config"),
            `---\nBUNDLE_PATH: "${bundlePathOf({ outside })}"\n`,
          );
          return withEnv(
            {
              BUNDLE_PATH: undefined,
              CDXGEN_GEM_HOME: undefined,
              GEM_HOME: undefined,
              GEM_PATH: undefined,
              ...extraEnv,
            },
            async () => {
              const result = await createBom(project, {
                installDeps: false,
                multiProject: false,
                projectType: ["ruby"],
                specVersion: 1.6,
              });
              const gem = result.bomJson.components.find(
                (component) => component.name === "demo",
              );
              assert.ok(gem);
              return JSON.stringify(gem).includes(CANARY);
            },
          );
        });
      assert.strictEqual(await scan(() => "vendor/bundle"), true);
      assert.strictEqual(await scan(() => "../outside"), false);
      assert.strictEqual(await scan(({ outside }) => outside), false);
      assert.strictEqual(
        await scan(() => "../outside", {
          CDXGEN_FOLLOW_EXTERNAL_SYMLINKS: "true",
        }),
        true,
      );
    });

    await it("go: does not embed the notice of a local module outside the scan", async () => {
      await withEnv(
        { FETCH_LICENSE: "false", GO_FETCH_VCS: "false" },
        async () => {
          await withTempDir(async ({ project, outside }) => {
            const notice = `MIT License\n\n${CANARY}\n`;
            write(join(project, "LICENSE"), "MIT License\n");
            write(join(project, "lib", "LICENSE"), notice);
            write(join(outside, "LICENSE"), notice);
            const row = (path, main, dir, replace = "") =>
              `${path}|${main ? "" : "v1.0.0"}|false|${join(dir, "go.mod")}|1.21|${main}|<nil>|||${dir}||${replace}||`;
            const embedded = async (rows) => {
              const { pkgList, workspaceModules } = await parseGoListDep(
                [row("example.com/app", true, project), ...rows].join("\n"),
                {},
                { mainModuleDir: project, scanDir: project },
              );
              return JSON.stringify([pkgList, workspaceModules]).includes(
                CANARY,
              );
            };
            const inside = join(project, "lib");
            assert.strictEqual(
              await embedded([row("example.com/a", false, inside, "./lib")]),
              true,
            );
            assert.strictEqual(
              await embedded([
                row("example.com/a", false, outside, "../outside"),
              ]),
              false,
            );
            // A member that a go.work `use` entry names
            assert.strictEqual(
              await embedded([row("example.com/b", true, inside)]),
              true,
            );
            assert.strictEqual(
              await embedded([row("example.com/b", true, outside)]),
              false,
            );
            // A module of the module cache is outside the scan by nature
            assert.strictEqual(
              await embedded([row("example.com/c", false, outside)]),
              true,
            );
          });
        },
      );
    });

    if (process.platform === "win32") {
      return;
    }

    await it("python: does not merge embedded SBOMs linked out of the scan", async () => {
      await withTempDir(async ({ project, outside }) => {
        const collect = async (link, target) => {
          rmSync(project, { recursive: true, force: true });
          const distInfo = join(project, "site-packages", "demo-1.0.dist-info");
          write(join(distInfo, "METADATA"), "Name: demo\nVersion: 1.0\n\n");
          write(join(project, "shared", "a.cdx.json"), embeddedSbom);
          mkdirSync(dirname(join(distInfo, link)), { recursive: true });
          symlinkSync(target, join(distInfo, link));
          const { components } = await collectEmbeddedSboms({
            metadataFiles: [join(distInfo, "METADATA")],
            scanRoot: project,
          });
          return components.map((component) => component.name);
        };
        write(join(outside, "a.cdx.json"), embeddedSbom);
        assert.deepStrictEqual(await collect("sboms", outside), []);
        assert.deepStrictEqual(
          await collect("sboms/a.cdx.json", join(outside, "a.cdx.json")),
          [],
        );
        const shared = join(project, "shared");
        assert.deepStrictEqual(await collect("sboms", shared), [CANARY]);
        assert.deepStrictEqual(
          await collect("sboms/a.cdx.json", join(shared, "a.cdx.json")),
          [CANARY],
        );
      });
    });

    await it("python: does not take module owners from a site-packages linked out of the scan", async () => {
      await withTempDir(({ project, outside }) => {
        const distInfo = "demo-1.0.dist-info";
        write(join(outside, distInfo, "METADATA"), `Name: ${CANARY}\n`);
        write(join(outside, distInfo, "top_level.txt"), "demo\n");
        const site = join(project, "lib", "python3.12", "site-packages");
        const owner = (scanRoot) =>
          mapInstalledPyModules([project], scanRoot).get("demo");
        mkdirSync(dirname(site), { recursive: true });
        symlinkSync(outside, site);
        assert.strictEqual(owner(project), undefined);
        // An environment that is not part of the scan is read as it is
        assert.strictEqual(owner(undefined), CANARY);
        rmSync(site);
        mkdirSync(join(site, distInfo), { recursive: true });
        for (const name of ["METADATA", "top_level.txt"]) {
          symlinkSync(
            join(outside, distInfo, name),
            join(site, distInfo, name),
          );
        }
        assert.strictEqual(owner(project), undefined);
      });
    });

    await it("dotnet: does not reuse a default slices file linked out of the scan", async () => {
      const services = async (inside) =>
        withTempDir(async ({ project, outside }) => {
          const target = join(inside ? project : outside, "slices.json");
          write(
            join(project, "packages.lock.json"),
            '{"version":1,"dependencies":{"net8.0":{"Demo":{"type":"Direct","resolved":"1.0.0"}}}}',
          );
          write(join(project, "app.csproj"), "<Project></Project>");
          write(
            target,
            JSON.stringify({
              Metadata: {},
              Services: [{ Id: "svc", Name: CANARY }],
            }),
          );
          const later = new Date(Date.now() + 60000);
          utimesSync(target, later, later);
          symlinkSync(target, join(project, "deps.slices.json"));
          const result = await createBom(project, {
            deep: true,
            depsSlicesFile: "deps.slices.json",
            installDeps: false,
            multiProject: false,
            projectType: ["dotnet"],
            specVersion: 1.6,
          });
          return JSON.stringify(result.bomJson).includes(CANARY);
        });
      assert.strictEqual(await services(true), true);
      assert.strictEqual(await services(false), false);
    });

    for (const name of Object.keys(FIFO_CASES)) {
      await it(`does not wait for a FIFO: ${name}`, async () => {
        await withTempDir(({ root }) => {
          spawnSync("mkfifo", [join(root, "fifo")]);
          const result = spawnSync(
            process.execPath,
            [fileURLToPath(import.meta.url), `--fifo-case=${name}`],
            {
              encoding: "utf-8",
              env: { ...process.env, CONTAINMENT_ROOT: root },
              timeout: 30000,
            },
          );
          assert.strictEqual(result.signal, null, "the read did not finish");
          assert.strictEqual(result.status, 0, result.stderr);
        });
      });
    }
  });
}
