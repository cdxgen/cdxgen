import { execFileSync, spawnSync } from "node:child_process";
import {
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
import { crc32 } from "node:zlib";

import { assert, describe, it } from "poku";

import { collectGoServices, readNamespaceMap } from "../evinser/evinser.js";
import { collectSwiftBuildPlan } from "../evinser/swiftsem.js";
import {
  clearCommandFactsCache,
  collectCommandFacts,
} from "../stages/postgen/introspection/commandFacts.js";
import { collectAiProvenance } from "./aiProvenanceCollector.js";
import { nodeModulesPurlForFile } from "./cbomutils.js";
import { collectJarNS } from "./deps.js";
import { readOsRelease } from "./osinfo.js";
import {
  resolveCloneSubdirectory,
  resolvePurlSourceDirectory,
} from "./source.js";
import { readDeclaredToolRequirements } from "./toolRequirements.js";

const isWindows = process.platform === "win32";
const OPENAPI = JSON.stringify({
  openapi: "3.0.0",
  paths: { "/canary": { get: {} } },
});
const POM =
  "<project><modelVersion>4.0.0</modelVersion><groupId>org.canary</groupId><artifactId>canary</artifactId><version>9.9.9</version></project>";

function write(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
}

/** Run a case with a scanned directory and a directory beside it. */
async function withTree(body) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-scanroot-")));
  const repo = join(root, "repo");
  const outside = join(root, "outside");
  mkdirSync(repo);
  mkdirSync(outside);
  try {
    await body({ repo, outside });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/**
 * Give one read a regular file, a link that stays in the scanned directory and
 * a link that leaves it. Only the last one must read as missing.
 */
async function checkLinks(name, content, read) {
  await withTree(async ({ repo }) => {
    write(join(repo, name), content);
    assert.ok(await read(repo), `${name}: a regular file is read`);
  });
  await withTree(async ({ repo }) => {
    write(join(repo, "kept", "inside"), content);
    mkdirSync(dirname(join(repo, name)), { recursive: true });
    symlinkSync(join(repo, "kept", "inside"), join(repo, name));
    assert.ok(await read(repo), `${name}: a link inside the root is read`);
  });
  await withTree(async ({ repo, outside }) => {
    write(join(outside, "secret"), content);
    mkdirSync(dirname(join(repo, name)), { recursive: true });
    symlinkSync(join(outside, "secret"), join(repo, name));
    assert.ok(!(await read(repo)), `${name}: a link out of the root is not`);
  });
}

/** A zip archive that holds one stored entry. */
function zipOf(name, content) {
  const data = Buffer.from(content);
  const file = Buffer.from(name);
  const common = Buffer.alloc(26);
  common.writeUInt16LE(20, 0);
  common.writeUInt32LE(crc32(data), 10);
  common.writeUInt32LE(data.length, 14);
  common.writeUInt32LE(data.length, 18);
  common.writeUInt16LE(file.length, 22);
  const local = Buffer.concat([
    Buffer.from("504b0304", "hex"),
    common,
    file,
    data,
  ]);
  const central = Buffer.concat([
    Buffer.from("504b01021400", "hex"),
    common,
    Buffer.alloc(14),
    file,
  ]);
  const end = Buffer.alloc(22);
  end.write("504b0506", 0, "hex");
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, central, end]);
}

if (isWindows) {
  console.log("Creating links and FIFOs needs privileges on Windows. Skipped.");
} else {
  describe("files opened by name in the scanned directory", () => {
    it("reads tool pins only from inside the project", async () => {
      await checkLinks(".nvmrc", "canary-token\n", (repo) =>
        JSON.stringify(readDeclaredToolRequirements(repo)).includes(
          "canary-token",
        ),
      );
    });

    it("reads command facts only from inside the project", async () => {
      await checkLinks(
        "package.json",
        JSON.stringify({ packageManager: "canary@1.0.0" }),
        (repo) => {
          clearCommandFactsCache();
          return collectCommandFacts(repo).npmClient === "canary";
        },
      );
    });

    it("reads the package.json of an installed package from inside the project", async () => {
      await checkLinks(
        "node_modules/x/package.json",
        JSON.stringify({ name: "canary", version: "9.9.9" }),
        (repo) =>
          nodeModulesPurlForFile(repo, "node_modules/x/index.js")?.includes(
            "canary",
          ),
      );
    });

    it("reads the namespace map and the OpenAPI spec from inside the project", async () => {
      await checkLinks(
        "bom.json.map",
        JSON.stringify({ canary: { purl: "pkg:maven/a/b@1" } }),
        (repo) => readNamespaceMap(repo)?.canary,
      );
      await checkLinks(
        "openapi.json",
        OPENAPI,
        (repo) => Object.keys(collectGoServices(undefined, repo)).length,
      );
    });

    it("reads the Swift workspace state from inside the package", async () => {
      await checkLinks(
        ".build/workspace-state.json",
        JSON.stringify({
          version: 6,
          object: {
            dependencies: [
              {
                packageRef: {
                  identity: "canary",
                  kind: "remoteSourceControl",
                  location: "https://example.com/canary.git",
                  name: "canary",
                },
                state: {
                  name: "sourceControlCheckout",
                  checkoutState: { version: "9.9.9", revision: "abc" },
                },
                subpath: "canary",
              },
            ],
          },
        }),
        (repo) =>
          JSON.stringify(collectSwiftBuildPlan(repo, "", {})).includes(
            "example.com/canary",
          ),
      );
    });

    it("reads the POM next to a jar only when it stays there", async () => {
      for (const linked of [false, true]) {
        await withTree(async ({ repo, outside }) => {
          write(join(repo, "app-1.0.jar"), zipOf("com/a/B.class", "class"));
          write(join(linked ? outside : repo, "app-1.0.pom"), POM);
          if (linked) {
            symlinkSync(
              join(outside, "app-1.0.pom"),
              join(repo, "app-1.0.pom"),
            );
          }
          const mapping = JSON.stringify(await collectJarNS(repo));
          assert.strictEqual(mapping.includes("org.canary"), !linked, mapping);
        });
      }
    });

    it("lists the AI configuration directories only inside the project", async () => {
      const evidence = (repo) =>
        JSON.stringify(collectAiProvenance(repo)).includes("canary");
      for (const linked of [false, true]) {
        await withTree(async ({ repo, outside }) => {
          const dir = linked ? outside : join(repo, ".github", "instructions");
          write(join(dir, "sub", "canary.instructions.md"), "x");
          if (linked) {
            mkdirSync(join(repo, ".github"));
            symlinkSync(outside, join(repo, ".github", "instructions"));
          }
          assert.strictEqual(evidence(repo), !linked);
        });
      }
    });
  });

  it("reads the os-release of an image, never the one of the host", async () => {
    await withTree(async ({ repo, outside }) => {
      write(join(outside, "host-release"), "ID=canary\n");
      write(join(repo, "usr/lib/os-release"), "ID=image\n");
      mkdirSync(join(repo, "etc"));
      symlinkSync(join(outside, "host-release"), join(repo, "etc/os-release"));
      assert.strictEqual(readOsRelease(repo).ID, "image");
    });
    // An absolute link names a path of the image.
    await withTree(async ({ repo }) => {
      write(join(repo, "opt/vendor/release"), "ID=image\n");
      mkdirSync(join(repo, "etc"));
      symlinkSync("/opt/vendor/release", join(repo, "etc/os-release"));
      assert.strictEqual(readOsRelease(repo).ID, "image");
    });
  });

  it("never starts a scan of a clone at a directory a link leads to", async () => {
    await withTree(async ({ repo, outside }) => {
      mkdirSync(join(repo, "packages/a"), { recursive: true });
      symlinkSync("packages/a", join(repo, "inside"));
      symlinkSync(outside, join(repo, "escape"));
      mkdirSync(join(outside, "deeper"));
      const golang = (subdirectory) =>
        resolvePurlSourceDirectory(repo, {
          type: "golang",
          name: "m",
          subdirectory,
        });
      for (const resolveDir of [
        (dir) => resolveCloneSubdirectory(repo, dir),
        golang,
      ]) {
        assert.strictEqual(
          resolveDir("packages/a"),
          join(repo, "packages", "a"),
        );
        assert.strictEqual(resolveDir("inside"), join(repo, "inside"));
        for (const dir of ["escape", "escape/deeper", "../outside", "none"]) {
          assert.strictEqual(resolveDir(dir), undefined, dir);
        }
      }
    });
  });

  // Each read runs in a process of its own, because the thread of a read that
  // waits for the writer of a FIFO cannot be interrupted.
  const FIFO_READS = [
    [
      "a source file",
      "app/x.js",
      `const { findJSImportsExports } = await import("./analyzer.js"); await findJSImportsExports(dir, true);`,
    ],
    [
      "an Angular workspace file",
      "angular.json",
      `const { findJSImportsExports } = await import("./analyzer.js"); await findJSImportsExports(dir, true);`,
    ],
    [
      "a Python source file",
      "server.py",
      `const { detectPythonMcpInventory } = await import("./analyzer.js"); detectPythonMcpInventory(dir);`,
    ],
    [
      "a tool pin file",
      ".nvmrc",
      `const { readDeclaredToolRequirements } = await import("./toolRequirements.js"); readDeclaredToolRequirements(dir);`,
    ],
    [
      "a hook configuration",
      ".pre-commit-config.yaml",
      `const { collectAiProvenance } = await import("./aiProvenanceCollector.js"); collectAiProvenance(dir);`,
    ],
    [
      "an os-release file",
      "etc/os-release",
      `const { readOsRelease } = await import("./osinfo.js"); readOsRelease(dir);`,
    ],
    [
      "a loader configuration",
      "etc/ld.so.conf",
      `const { collectSharedLibs } = await import("./osPackageResolver.js"); collectSharedLibs(dir, ["/usr/lib"], "/etc/ld.so.conf", "etc/ld.so.conf.d/*.conf");`,
    ],
    [
      "a shared library",
      "usr/lib/libx.so",
      `const { collectSharedLibs } = await import("./osPackageResolver.js"); if (collectSharedLibs(dir, ["/usr/lib"], undefined, undefined).length) { throw new Error("listed"); }`,
    ],
    [
      "a crypto policy",
      "etc/crypto-policies/config",
      `const { readTlsConfigInclude } = await import("./tlsGroupConfig.js"); readTlsConfigInclude(dir, "/etc/crypto-policies/back-ends/opensslcnf.config");`,
    ],
    [
      "an OpenAPI spec",
      "openapi.json",
      `const { detectServicesFromOpenAPI } = await import("../evinser/evinser.js"); detectServicesFromOpenAPI("go", file, {});`,
    ],
    [
      "an npm configuration",
      ".npmrc",
      `const { auditJavaScriptInstallConfig } = await import("../parsers/installHardening.js"); if (!JSON.stringify(auditJavaScriptInstallConfig(dir, "npm")).includes("regular file")) { throw new Error("not refused"); }`,
    ],
    [
      "an image archive",
      "image.tar",
      `const { exportArchive } = await import("../managers/docker.js"); if (await exportArchive(file, {})) { throw new Error("exported"); }`,
    ],
  ];
  describe("a FIFO never stops a scan", () => {
    for (const [title, name, code] of FIFO_READS) {
      it(title, async () => {
        await withTree(({ repo }) => {
          const file = join(repo, name);
          mkdirSync(dirname(file), { recursive: true });
          execFileSync("mkfifo", [file]);
          const script = `const dir = ${JSON.stringify(repo)}; const file = ${JSON.stringify(file)}; ${code} console.log("finished"); process.exit(0);`;
          // Under Deno, process.execPath is the deno binary, which evaluates a
          // module with `deno eval`.
          const evalArgs = globalThis.Deno
            ? ["eval", script]
            : ["--input-type=module", "-e", script];
          const run = spawnSync(process.execPath, evalArgs, {
            cwd: import.meta.dirname,
            encoding: "utf-8",
            timeout: 20000,
          });
          assert.ok(
            run.stdout.includes("finished"),
            `${title}: ${run.signal || run.stderr}`,
          );
        });
      });
    }
  });
}
