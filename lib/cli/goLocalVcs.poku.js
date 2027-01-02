import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import Ajv from "ajv";
import esmock from "esmock";
import { assert, describe, it } from "poku";

import { addGoLocalVcsReferences } from "../ecosystems/goLocalVcs.js";
import { gitRemoteRepositoryUrl } from "../parsers/gitmodules.js";
import { validateBom } from "../validator/bomValidator.js";
import { createGoBom } from "./nativeBom.js";

// Temporary git checkouts of Go modules. No module is remote, so nothing is
// looked up, and most scans read go.mod alone and need no go toolchain.

const REMOTE = "https://user:tok3n@git.example.com/acme/mono.git?x=1#frag";
const URL_PUBLISHED = "https://git.example.com/acme/mono";
// The go list and go mod graph paths need the toolchain.
const goIt = spawnSync("go", ["version"]).status === 0 ? it : () => undefined;

const ENV = {
  GO_FETCH_VCS: "true",
  GO_MOD_ONLY: "true",
  GOFLAGS: "",
  GOPROXY: "off",
  GOTOOLCHAIN: "local",
  GOWORK: undefined,
  CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR: undefined,
};

// validateBom takes 1.6 and later.
async function isValidBom(bomJson) {
  if (bomJson.specVersion !== "1.5") {
    return validateBom(bomJson);
  }
  const [bom, spdx, jsf] = ["bom-1.5", "spdx", "jsf-0.82"].map((name) =>
    JSON.parse(
      readFileSync(
        new URL(`../../data/${name}.schema.json`, import.meta.url),
        "utf-8",
      ),
    ),
  );
  const ajv = new Ajv({
    strict: false,
    validateFormats: false,
    schemas: [spdx, jsf],
  });
  return ajv.validate(bom, bomJson);
}

async function withEnv(overrides, callback) {
  const wanted = { ...ENV, ...overrides };
  const previous = Object.fromEntries(
    Object.keys(wanted).map((name) => [name, process.env[name]]),
  );
  const apply = (values) => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  };
  apply(wanted);
  try {
    return await callback();
  } finally {
    apply(previous);
  }
}

async function inTempDir(callback) {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "cdxgen-govcs-")));
  try {
    return await callback(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}

function git(cwd, ...args) {
  const result = spawnSync(
    "git",
    [
      "-c",
      "user.name=Test",
      "-c",
      "user.email=test@example.com",
      "-c",
      "commit.gpgsign=false",
      "-c",
      `core.hooksPath=${join(cwd, "no-hooks")}`,
      "-c",
      "protocol.file.allow=always",
      // Detached maintenance would write while the directory is removed.
      "-c",
      "maintenance.auto=false",
      "-c",
      "gc.auto=0",
      ...args,
    ],
    { cwd, encoding: "utf-8" },
  );
  assert.strictEqual(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function write(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = join(root, ...name.split("/"));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
}

// Commits the files and returns the commit id.
function checkout(dir, files, remote = REMOTE) {
  write(dir, files);
  git(dir, "init", "-q");
  if (remote) {
    git(dir, "remote", "add", "origin", remote);
  }
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "init");
  return git(dir, "rev-parse", "HEAD");
}

// A go.mod that requires every replaced module.
function goMod(name, replacements = {}) {
  const lines = [`module ${name}`, "", "go 1.21", ""];
  for (const [path, target] of Object.entries(replacements)) {
    lines.push(
      `require ${path} v0.0.0`,
      `replace ${path} => ${target.includes(" ") ? `"${target}"` : target}`,
    );
  }
  return `${lines.join("\n")}\n`;
}

async function scan(dir, options = {}) {
  const bomNSData = await createGoBom(dir, {
    multiProject: true,
    projectType: ["go"],
    specVersion: 1.7,
    installDeps: false,
    ...options,
  });
  const { bomJson } = bomNSData;
  const root = bomJson.metadata.component;
  const components = new Map();
  for (const component of [
    root,
    ...(root.components || []),
    ...bomJson.components,
  ]) {
    components.set(component.name, component);
  }
  return { bomJson, components };
}

const vcsOf = (component) =>
  (component?.externalReferences || []).filter((r) => r.type === "vcs");

const expected = (commit, url = URL_PUBLISHED) => [
  { type: "vcs", url, comment: `Commit: ${commit}` },
];

function assertVcs(components, name, references) {
  assert.ok(components.has(name), `${name} is not in the BOM`);
  assert.deepStrictEqual(vcsOf(components.get(name)), references, name);
}

describe("gitRemoteRepositoryUrl()", () => {
  it("publishes web and ssh remotes without credentials", () => {
    for (const [remote, url] of [
      [REMOTE, URL_PUBLISHED],
      ["https://token@github.com/o/r", "https://github.com/o/r"],
      ["http://u:p@host.example:8080/o/r.git/", "http://host.example:8080/o/r"],
      ["git@github.com:owner/repo.git", "https://github.com/owner/repo"],
      ["git@github.com:owner/repo.git?t=s#f", "https://github.com/owner/repo"],
      ["git@host.example:repo", "https://host.example/repo"],
      ["ssh://git@github.com/o/r.git", "https://github.com/o/r"],
      ["ssh://git:pw@github.com:22/o/r.git", "https://github.com/o/r"],
      [
        "ssh://git:pw@host.example:2222/o/r.git",
        "ssh://host.example:2222/o/r.git",
      ],
    ]) {
      assert.strictEqual(gitRemoteRepositoryUrl(remote), url, remote);
    }
  });

  it("gives nothing for a path, a file URL or a malformed remote", () => {
    assert.ok(gitRemoteRepositoryUrl("https://github.com/o/r"));
    for (const remote of [
      "/home/ci/repo",
      "../repo",
      "C:\\src\\repo",
      "C:/src/repo",
      "file:///home/ci/repo",
      "host.example:o/r",
      "git://host.example/o/r",
      "https://github.com/",
      "https://user/pa@host.example/o/r",
      "https://user:pa/ss@host.example/o/r",
      "",
      undefined,
    ]) {
      assert.strictEqual(gitRemoteRepositoryUrl(remote), undefined, remote);
    }
  });
});

await describe("vcs references of local Go modules", async () => {
  await it("covers the root, nested and replaced modules in every spec version", async () => {
    await inTempDir(async (dir) => {
      const commit = checkout(dir, {
        "go.mod": goMod("example.com/app", { "example.com/local": "./local" }),
        "local/go.mod": goMod("example.com/local"),
        "tools/go.mod": goMod("example.com/tools"),
      });
      await withEnv({}, async () => {
        for (const specVersion of [1.5, 1.6, 1.7]) {
          const { bomJson, components } = await scan(dir, { specVersion });
          for (const name of [
            "example.com/app",
            "example.com/local",
            "example.com/tools",
          ]) {
            assertVcs(components, name, expected(commit));
            assert.strictEqual(components.get(name).version, undefined);
          }
          assert.ok(await isValidBom(bomJson), `invalid ${specVersion}`);
          const text = JSON.stringify([
            bomJson.metadata.component,
            bomJson.components,
          ]);
          assert.ok(!text.includes("tok3n"));
          // The directories read for the references stay out of the BOM.
          // internal:SrcFile and evidence name the go.mod files with or without them.
          const added = JSON.stringify(
            [...components.values()].flatMap((c) => [
              ...vcsOf(c),
              ...(c.properties || []).filter(
                (p) => !p.name.endsWith("SrcFile"),
              ),
            ]),
          );
          assert.ok(!added.includes(JSON.stringify(dir).slice(1, -1)));
        }
      });
    });
  });

  await it("resolves replacements outside the scanned folder and absolute ones", async () => {
    await inTempDir(async (dir) => {
      const commit = checkout(dir, {
        "collector/go.mod": goMod("example.com/collector", {
          "example.com/common": "../common",
          "example.com/abs": join(dir, "abs dir"),
        }),
        "common/go.mod": goMod("example.com/common"),
        "abs dir/go.mod": goMod("example.com/abs"),
      });
      await withEnv({}, async () => {
        const { components } = await scan(join(dir, "collector"));
        assertVcs(components, "example.com/common", expected(commit));
        assertVcs(components, "example.com/abs", expected(commit));
      });
    });
  });

  await it("leaves out directories the commit does not hold", async () => {
    await inTempDir(async (base) => {
      const dir = join(base, "main");
      const outside = join(base, "outside");
      const sub = join(base, "sub-origin");
      mkdirSync(dir);
      checkout(sub, { "go.mod": goMod("example.com/submodule") });
      mkdirSync(outside);
      checkout(outside, { "go.mod": goMod("example.com/outside") });
      checkout(dir, {
        ".gitignore": "ignored/\n",
        "go.mod": goMod("example.com/app", {
          "example.com/tracked": "./tracked",
          "example.com/untracked": "./untracked",
          "example.com/ignored": "./ignored",
          "example.com/outside": "../outside",
          "example.com/nested": "./nested",
          "example.com/cloned": "./cloned",
          "example.com/submodule": "./sub",
          "example.com/link": "./link",
          "example.com/filelink": "./filelink",
          "example.com/missing": "./missing",
          "example.com/star": "./s*",
        }),
        "tracked/go.mod": goMod("example.com/tracked"),
        "cloned/go.mod": goMod("example.com/cloned"),
        "star/go.mod": goMod("example.com/other"),
      });
      git(dir, "submodule", "add", "-q", sub, "sub");
      // A junction needs no privilege on Windows.
      symlinkSync(outside, join(dir, "link"), "junction");
      mkdirSync(join(dir, "filelink"));
      let fileLink = true;
      try {
        symlinkSync(
          join(outside, "go.mod"),
          join(dir, "filelink", "go.mod"),
          "file",
        );
      } catch {
        fileLink = false;
      }
      git(dir, "add", "sub", ...(fileLink ? ["filelink"] : []));
      git(dir, "commit", "-q", "-m", "links");
      const commit = git(dir, "rev-parse", "HEAD");
      // A repository of its own where the outer commit still holds a go.mod.
      git(join(dir, "cloned"), "init", "-q");
      write(dir, {
        "untracked/go.mod": goMod("example.com/untracked"),
        "ignored/go.mod": goMod("example.com/ignored"),
        "nested/go.mod": goMod("example.com/nested"),
      });
      checkout(join(dir, "nested"), {});
      await withEnv({}, async () => {
        const { components } = await scan(dir, { multiProject: false });
        assertVcs(components, "example.com/app", expected(commit));
        assertVcs(components, "example.com/tracked", expected(commit));
        for (const name of [
          "untracked",
          "ignored",
          "outside",
          "nested",
          "cloned",
          "submodule",
          "link",
          "missing",
          "star",
          ...(fileLink ? ["filelink"] : []),
        ]) {
          assertVcs(components, `example.com/${name}`, []);
        }
      });
    });
  });

  await it("is off without GO_FETCH_VCS and for file system scans", async () => {
    await inTempDir(async (dir) => {
      const commit = checkout(dir, { "go.mod": goMod("example.com/app") });
      await withEnv({}, async () => {
        const { components } = await scan(dir);
        assertVcs(components, "example.com/app", expected(commit));
        for (const type of ["docker", "oci", "container", "os"]) {
          const scanned = await scan(dir, { projectType: [type, "go"] });
          assertVcs(scanned.components, "example.com/app", []);
        }
      });
      await withEnv({ GO_FETCH_VCS: undefined }, async () => {
        const { components } = await scan(dir);
        assertVcs(components, "example.com/app", []);
      });
    });
  });

  await it("adds nothing without a publishable remote, a commit or git", async () => {
    await inTempDir(async (dir) => {
      const files = { "go.mod": goMod("example.com/app") };
      const good = join(dir, "good");
      mkdirSync(good);
      const commit = checkout(good, files);
      checkout(join(dir, "no-remote"), files, null);
      checkout(join(dir, "path-remote"), files, good);
      write(join(dir, "no-commit"), files);
      git(join(dir, "no-commit"), "init", "-q");
      git(join(dir, "no-commit"), "remote", "add", "origin", REMOTE);
      write(join(dir, "no-repo"), files);
      mkdirSync(join(dir, "empty-path"));
      await withEnv({}, async () => {
        for (const name of [
          "no-remote",
          "path-remote",
          "no-commit",
          "no-repo",
        ]) {
          const { components } = await scan(join(dir, name));
          assertVcs(components, "example.com/app", []);
        }
        const { components } = await scan(good);
        assertVcs(components, "example.com/app", expected(commit));
      });
      await withEnv({ PATH: join(dir, "empty-path") }, async () => {
        const { components } = await scan(good);
        assertVcs(components, "example.com/app", []);
      });
    });
  });

  await it("keeps an existing vcs reference and skips released modules", async () => {
    await inTempDir(async (dir) => {
      const commit = checkout(dir, {
        "go.mod": goMod("example.com/app"),
        "kept/go.mod": goMod("example.com/kept"),
      });
      const own = { type: "vcs", url: "https://example.com/kept" };
      const app = { name: "example.com/app" };
      const kept = { name: "example.com/kept", externalReferences: [own] };
      const released = { name: "example.com/app", version: "v1.0.0" };
      await withEnv({}, () =>
        addGoLocalVcsReferences(
          [app, kept, released],
          [
            { component: app, goModFile: join(dir, "go.mod") },
            { component: kept, goModFile: join(dir, "kept", "go.mod") },
          ],
        ),
      );
      assert.deepStrictEqual(app.externalReferences, expected(commit));
      assert.deepStrictEqual(kept.externalReferences, [own]);
      assert.strictEqual(released.externalReferences, undefined);
    });
  });

  await it("lists the commit once and compares no work tree file", async () => {
    await inTempDir(async (dir) => {
      const names = Array.from({ length: 5 }, (_, i) => `m${i}`);
      const commit = checkout(dir, {
        ".gitattributes": "* filter=evil\n",
        "go.mod": goMod(
          "example.com/app",
          Object.fromEntries(names.map((n) => [`example.com/${n}`, `./${n}`])),
        ),
        ...Object.fromEntries(
          names.map((n) => [`${n}/go.mod`, goMod(`example.com/${n}`)]),
        ),
      });
      const marker = join(dir, "filter-ran");
      git(dir, "config", "filter.evil.clean", "touch filter-ran; cat");
      writeFileSync(join(dir, "go.mod"), "\n", { flag: "a" });
      const actual = await import("../inventory/envcontext.js");
      const calls = [];
      const mocked = await esmock("../ecosystems/goLocalVcs.js", {
        "../inventory/envcontext.js": {
          ...actual,
          execGitCommand: (cwd, args, options) => {
            calls.push(args);
            return actual.execGitCommand(cwd, args, options);
          },
        },
      });
      const app = { name: "example.com/app" };
      const locals = names.map((n) => ({
        name: `example.com/${n}`,
        properties: [{ name: "cdx:go:local_dir", value: `./${n}` }],
      }));
      await withEnv({}, () =>
        mocked.addGoLocalVcsReferences(
          [app, ...locals],
          [{ component: app, goModFile: join(dir, "go.mod") }],
        ),
      );
      for (const component of [app, ...locals]) {
        assert.deepStrictEqual(component.externalReferences, expected(commit));
      }
      assert.strictEqual(
        calls.filter((args) => args.includes("ls-tree")).length,
        1,
      );
      assert.ok(
        !calls.some((args) =>
          args.some((a) => ["status", "diff", "describe"].includes(a)),
        ),
      );
      assert.ok(!existsSync(marker));
    });
  });

  await goIt(
    "covers modules read with go list, and go.work members and replacements",
    async () => {
      await inTempDir(async (dir) => {
        const commit = checkout(dir, {
          "go.work":
            "go 1.21\n\nuse (\n\t./app\n\t./member\n)\n\nreplace example.com/dep => ./dep\n",
          "app/go.mod": `${goMod("example.com/app", {
            "example.com/local": "../local",
          })}require example.com/dep v0.0.0\n`,
          "app/main.go":
            'package main\n\nimport (\n\t_ "example.com/dep"\n\t_ "example.com/local"\n\t_ "example.com/member"\n)\n\nfunc main() {}\n',
          "member/go.mod": goMod("example.com/member"),
          "member/m.go": "package member\n",
          "local/go.mod": goMod("example.com/local"),
          "local/l.go": "package local\n",
          "dep/go.mod": goMod("example.com/dep"),
          "dep/d.go": "package dep\n",
        });
        await withEnv({ GO_MOD_ONLY: undefined }, async () => {
          const { components } = await scan(join(dir, "app"));
          const root = components.get("example.com/app");
          assert.ok(
            root.properties.some(
              (p) =>
                p.name === "cdx:go:dependencySource" && p.value === "go-list",
            ),
          );
          for (const name of ["app", "member", "local", "dep"]) {
            assertVcs(components, `example.com/${name}`, expected(commit));
          }
        });
      });
    },
  );

  await goIt("covers modules read with go mod graph", async () => {
    await inTempDir(async (dir) => {
      const commit = checkout(dir, {
        "go.mod": goMod("example.com/app", {
          "example.com/local": "./local",
        }),
        // No module provides this import, so go list fails.
        "main.go":
          'package main\n\nimport _ "example.org/nowhere/pkg"\n\nfunc main() {}\n',
        "local/go.mod": goMod("example.com/local"),
      });
      await withEnv({ GO_MOD_ONLY: undefined, GOWORK: "off" }, async () => {
        const { components } = await scan(dir, { multiProject: false });
        const root = components.get("example.com/app");
        assert.ok(
          root.properties.some(
            (p) =>
              p.name === "cdx:go:dependencySource" &&
              p.value === "go-mod-graph",
          ),
        );
        assertVcs(components, "example.com/app", expected(commit));
        assertVcs(components, "example.com/local", expected(commit));
      });
    });
  });
});
