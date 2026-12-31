// End-to-end checks, through bin/cdxgen.js, that a run never ends with exit
// code 0 and no BOM (issue 4789). A project type whose builder finds none of
// its files used to return nothing, so a repository with only an unparseable
// GitHub Actions workflow wrote no file, ran no audit and still passed.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

const BIN = resolve("bin", "cdxgen.js");

// The workflow of the issue: the flow sequences are never closed.
const BROKEN_WORKFLOW =
  "name: ci\non: [push\njobs:\n  build: {runs-on: ubuntu-latest\n";
const VALID_WORKFLOW =
  "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n";

// Secure mode refuses the DENO_PERMISSIONS the deno runner sets, in its
// environment audit and before any scan, so the secure-mode case cannot reach
// the check it is about when the test itself runs under deno.
const secureIt = process.versions.deno ? it.skip : it;

const scratch = mkdtempSync(join(tmpdir(), "cdxgen-empty-bom-"));
process.on("exit", () => rmSync(scratch, { recursive: true, force: true }));

function workflowRepo(name, workflow) {
  const dir = join(scratch, name);
  mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
  writeFileSync(join(dir, ".github", "workflows", "ci.yml"), workflow);
  return dir;
}

function runCdxgen(args, { secure = false, cwd, env: extraEnv } = {}) {
  const env = { ...process.env, ...extraEnv };
  delete env.CDXGEN_SECURE_MODE;
  // Secure mode stops at once on a high finding of its environment audit,
  // before the scan this test is about.
  delete env.NODE_PATH;
  if (secure) {
    env.CDXGEN_SECURE_MODE = "true";
    // The audit also refuses root outside the cdxgen container image.
    if (process.getuid?.() === 0) {
      env.CDXGEN_IN_CONTAINER = "true";
    }
  }
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf-8",
    env,
    cwd,
    timeout: 120000,
  });
}

function readBom(file) {
  return JSON.parse(readFileSync(file, "utf-8"));
}

describe("a project without files for the chosen type (issue 4789)", () => {
  it("writes a BOM that names the unparseable workflow and exits 0", () => {
    const repo = workflowRepo("broken", BROKEN_WORKFLOW);
    const out = join(scratch, "broken-bom.json");
    const result = runCdxgen(["-t", "github", "-o", out, repo]);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.ok(existsSync(out), "the BOM file must exist");
    const bom = readBom(out);
    assert.deepStrictEqual(bom.components, []);
    const unparsed = (bom.metadata.properties || []).filter(
      (p) => p.name === "cdx:ci:unparsedFile",
    );
    assert.deepStrictEqual(
      unparsed.map((p) => p.value),
      ["github-actions: .github/workflows/ci.yml"],
    );
  });

  it("runs the BOM audit over the BOM it wrote", () => {
    const repo = workflowRepo("broken-audit", BROKEN_WORKFLOW);
    const out = join(scratch, "broken-audit-bom.json");
    const result = runCdxgen(["-t", "github", "--bom-audit", "-o", out, repo]);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.ok(existsSync(out), "the BOM file must exist");
    assert.ok(
      readBom(out).metadata.properties.some(
        (p) => p.name === "cdx:ci:unparsedFile",
      ),
    );
  });

  secureIt(
    "fails the secure mode audit for the unparseable file, as without -t",
    () => {
      const repo = workflowRepo("broken-secure", BROKEN_WORKFLOW);
      for (const typeArgs of [["-t", "github"], []]) {
        const out = join(scratch, `broken-secure-${typeArgs.length}.json`);
        const result = runCdxgen(
          [...typeArgs, "--bom-audit", "-o", out, repo],
          {
            secure: true,
          },
        );
        assert.strictEqual(result.status, 1, result.stderr);
        assert.match(result.stderr, /could not be parsed/);
        assert.match(result.stderr, /ci\.yml/);
      }
    },
  );

  it("writes an empty BOM for another type that finds nothing", () => {
    const repo = join(scratch, "empty-go");
    mkdirSync(repo, { recursive: true });
    const out = join(scratch, "empty-go-bom.json");
    const result = runCdxgen(["-t", "go", "-o", out, repo]);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.deepStrictEqual(readBom(out).components, []);
  });

  it("writes an empty BOM for an existing file that the type reads nothing from", () => {
    const file = join(scratch, "lonely.yml");
    writeFileSync(file, VALID_WORKFLOW);
    for (const type of ["github", "go"]) {
      const out = join(scratch, `lonely-${type}-bom.json`);
      const result = runCdxgen(["-t", type, "--bom-audit", "-o", out, file]);
      assert.strictEqual(result.status, 0, result.stderr);
      assert.deepStrictEqual(readBom(out).components, []);
    }
  });

  it("exits 1 with the export failure for a corrupt image archive", () => {
    const archive = join(scratch, "bad.tar");
    writeFileSync(archive, "not a tar");
    const out = join(scratch, "bad-tar-bom.json");
    const result = runCdxgen(["-t", "docker", "-o", out, archive]);
    assert.strictEqual(result.status, 1);
    assert.ok(!existsSync(out), "no BOM file is expected");
    assert.match(result.stderr, /could not export the image archive/);
    assert.doesNotMatch(result.stderr, /-t <type>/);
  });

  it("records a workflow name with an escape code and a token without either", () => {
    // Windows file names cannot hold control characters; the unit test of the
    // property in lib/inventory/ciParsers/common.poku.js covers every platform.
    if (process.platform === "win32") {
      return;
    }
    const repo = workflowRepo("weird", BROKEN_WORKFLOW);
    const name =
      "esc\u001b[31mred-ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.yml";
    writeFileSync(join(repo, ".github", "workflows", name), "a: [x\n");
    const out = join(scratch, "weird-bom.json");
    const result = runCdxgen(["-t", "github", "-o", out, repo]);
    assert.strictEqual(result.status, 0, result.stderr);
    const values = readBom(out)
      .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
      .map((p) => p.value);
    assert.strictEqual(values.length, 2);
    for (const value of values) {
      assert.ok(/^[^\p{Cc}]*$/u.test(value), value);
      assert.ok(
        !value.includes("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
        value,
      );
    }
  });
});

describe("the subject of an empty BOM", () => {
  const FILLED = {
    go: [
      [
        "go.mod",
        "module example.com/m\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
      ],
      [
        "go.sum",
        "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n",
      ],
    ],
    php: [
      ["composer.json", '{"name":"a/b","require":{"monolog/monolog":"^3.0"}}'],
      [
        "composer.lock",
        '{"packages":[{"name":"monolog/monolog","version":"3.0.0","type":"library"}]}',
      ],
    ],
    py: [["requirements.txt", "requests==2.31.0\n"]],
    github: [[".github/workflows/ci.yml", VALID_WORKFLOW]],
  };
  const projectArgs = [
    "--project-name",
    "foo",
    "--project-version",
    "2.0.0",
    "--project-group",
    "acme",
  ];
  function subjectOf(type, dir, extraArgs) {
    const out = join(scratch, `${basename(dir)}-${extraArgs.length}-bom.json`);
    const result = runCdxgen([
      "-t",
      type,
      "--no-install-deps",
      ...extraArgs,
      "-o",
      out,
      dir,
    ]);
    assert.strictEqual(result.status, 0, result.stderr);
    const bom = readBom(out);
    return { bom, ref: bom.metadata.component?.["bom-ref"] };
  }
  for (const [type, files] of Object.entries(FILLED)) {
    it(`is the one a non-empty ${type} run gives for the same project options`, () => {
      const empty = join(scratch, `subject-empty-${type}`);
      const filled = join(scratch, `subject-filled-${type}`);
      mkdirSync(empty, { recursive: true });
      for (const [name, content] of files) {
        mkdirSync(dirname(join(filled, name)), { recursive: true });
        writeFileSync(join(filled, name), content);
      }
      const withComponents = subjectOf(type, filled, projectArgs);
      const without = subjectOf(type, empty, projectArgs);
      assert.ok(
        withComponents.bom.components.length > 0,
        "the filled project must list components",
      );
      assert.deepStrictEqual(without.bom.components, []);
      assert.ok(without.ref, "the empty BOM has a subject");
      assert.strictEqual(without.ref, withComponents.ref);
      assert.strictEqual(
        without.bom.metadata.component.purl,
        withComponents.bom.metadata.component.purl,
      );
    });
  }
});

describe("the input check, for every project type", () => {
  const cases = [["go"], ["py"], ["github"], ["java"], []];
  for (const typeArgs of cases) {
    const label = typeArgs.length ? typeArgs[0] : "no type";
    it(`exits 1 for a missing path (${label})`, () => {
      const out = join(scratch, `missing-${label.replace(" ", "-")}.json`);
      const result = runCdxgen([
        ...(typeArgs.length ? ["-t", typeArgs[0]] : []),
        "-o",
        out,
        join(scratch, "no-such-dir"),
      ]);
      assert.strictEqual(result.status, 1, result.stderr);
      assert.ok(!existsSync(out), "no BOM file is expected");
      assert.match(result.stderr, /no-such-dir does not exist/);
    });
  }

  it("exits 1 for a missing path in a dry run too", () => {
    const result = runCdxgen([
      "--dry-run",
      "-t",
      "go",
      join(scratch, "no-such-dir"),
    ]);
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /does not exist/);
  });

  it("exits 1 for a directory and a file that cannot be read", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return;
    }
    const dir = join(scratch, "locked-dir");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "go.mod"), "module x\n");
    chmodSync(dir, 0o000);
    const file = join(scratch, "locked-py.txt");
    writeFileSync(file, "x");
    chmodSync(file, 0o000);
    try {
      for (const [type, target] of [
        ["go", dir],
        ["py", dir],
        ["py", file],
      ]) {
        const result = runCdxgen([
          "-t",
          type,
          "-o",
          join(scratch, "locked.json"),
          target,
        ]);
        assert.strictEqual(result.status, 1, result.stderr);
        assert.match(result.stderr, /cannot be read/);
      }
    } finally {
      chmodSync(dir, 0o700);
      chmodSync(file, 0o600);
    }
  });

  it("leaves an SBOM input, a purl and the universal scan alone", () => {
    const bomFile = join(scratch, "input-bom.json");
    writeFileSync(
      bomFile,
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        version: 1,
        components: [],
      }),
    );
    // The scratch folder holds projects of other cases, whose dependencies the
    // scan would install.
    const repo = workflowRepo("universal", VALID_WORKFLOW);
    for (const args of [
      [bomFile],
      ["-t", "universal", repo],
      ["-t", "js", "pkg:npm/lodash@4.17.21"],
    ]) {
      const out = join(scratch, "alone-bom.json");
      const result = runCdxgen([...args, "-o", out]);
      assert.doesNotMatch(result.stderr, /does not exist/, args.join(" "));
      // Without a network the purl passes the input check, but its download fails.
      if (!/\b(EAI_AGAIN|ENOTFOUND)\b/.test(result.stderr)) {
        assert.strictEqual(result.status, 0, result.stderr);
      }
    }
  });
});

describe("the input check, for mixed and partial inputs", () => {
  const missing = () => join(scratch, "no-such-mixed");
  for (const typeArgs of [
    ["-t", "universal"],
    ["-t", "go", "-t", "universal"],
    ["-t", "go", "-t", "helm-index"],
  ]) {
    it(`exits 1 for a missing path with ${typeArgs.slice(1).join(" ")}`, () => {
      const result = runCdxgen([
        ...typeArgs,
        "-o",
        join(scratch, "mixed-bom.json"),
        missing(),
      ]);
      assert.strictEqual(result.status, 1, result.stderr);
      assert.match(result.stderr, /no-such-mixed does not exist/);
    });
  }

  it("takes no path for the helm repository cache type alone", () => {
    const result = runCdxgen([
      "-t",
      "helm-index",
      "-o",
      join(scratch, "helm-index-bom.json"),
      missing(),
    ]);
    assert.strictEqual(result.status, 0, result.stderr);
  });

  it("skips the check of a comma list when every type takes no path", () => {
    const result = runCdxgen([
      "-t",
      "helm-index",
      "-o",
      join(scratch, "helm-list-bom.json"),
      "no-such-a,no-such-b",
    ]);
    assert.strictEqual(result.status, 0, result.stderr);
    const mixed = runCdxgen([
      "-t",
      "helm-index",
      "-t",
      "go",
      "-o",
      join(scratch, "helm-go-list-bom.json"),
      "no-such-a,no-such-b",
    ]);
    assert.strictEqual(mixed.status, 1, mixed.stderr);
  });

  it("exits 1 when one entry of a comma list is missing", () => {
    const present = join(scratch, "list-present");
    mkdirSync(present, { recursive: true });
    const result = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "list-bom.json"),
      `${present},${missing()}`,
    ]);
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /no-such-mixed does not exist/);
  });
});

// No test reaches a network: the allowed hosts leave out Hugging Face, and an
// image is named on a local address where nothing listens.
// A directory junction needs no privilege on Windows.
const DIR_LINK = process.platform === "win32" ? "junction" : "dir";

const OFFLINE = { CDXGEN_ALLOWED_HOSTS: "127.0.0.1" };

describe("inputs that name something to fetch", () => {
  it("does not take a bare Hugging Face owner/repo for a path under the ai type", () => {
    const cwd = join(scratch, "hf-cwd");
    mkdirSync(cwd, { recursive: true });
    const result = runCdxgen(
      ["microsoft/phi-2", "-t", "ai", "-o", join(scratch, "hf-bom.json")],
      { cwd, env: OFFLINE },
    );
    assert.doesNotMatch(result.stderr, /does not exist/);
    // The fetch is refused, which ends the run: there is nothing local to scan.
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(
      result.stderr,
      /could not fetch the Hugging Face asset microsoft\/phi-2/,
    );
    assert.ok(!existsSync(join(scratch, "hf-bom.json")));
  });

  it("treats the same owner/repo as a missing path without the ai type", () => {
    const cwd = join(scratch, "hf-cwd-plain");
    mkdirSync(cwd, { recursive: true });
    const result = runCdxgen(
      ["microsoft/phi-2", "-t", "go", "-o", join(scratch, "hf-plain.json")],
      { cwd },
    );
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /microsoft\/phi-2 does not exist/);
  });

  it("exits 1 when a Hugging Face asset is given to a type that cannot fetch it", () => {
    const out = join(scratch, "hf-go.json");
    const result = runCdxgen(
      ["-t", "go", "-o", out, "https://huggingface.co/microsoft/zzz-nonexist"],
      { env: OFFLINE },
    );
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /cannot scan the remote input/);
    assert.ok(!existsSync(out));
  });

  // 127.0.0.1:1 refuses the connection at once, with or without a container
  // engine on the machine.
  const FAILING_IMAGES = [
    [["-t", "go"], "127.0.0.1:1/zzz/nosuch:latest"],
    [["-t", "py"], "127.0.0.1:1/zzz/nosuch@sha256:0000"],
    [["-t", "docker"], "127.0.0.1:1/zzz/nosuch:1"],
    [["-t", "java"], "x@sha256:0000"],
    [[], "127.0.0.1:1/zzz/nosuch:latest"],
  ];
  for (const [typeArgs, image] of FAILING_IMAGES) {
    it(`exits 1 and writes nothing when ${image} cannot be pulled ${typeArgs.join(" ") || "without a type"}`, () => {
      const out = join(
        scratch,
        `pull-${typeArgs.join("")}-${basename(image).replaceAll(/[^A-Za-z0-9.]/g, "_")}.json`,
      );
      const result = runCdxgen([...typeArgs, "-o", out, image], {
        env: OFFLINE,
      });
      assert.strictEqual(result.status, 1, result.stderr);
      assert.match(
        result.stderr,
        /cdxgen failed to generate a BOM: could not export the image/,
      );
      assert.ok(!existsSync(out), "no BOM file for a failed pull");
    });
  }

  it("scans a directory named like an image tag instead of pulling it", () => {
    // Windows does not allow a colon in a file name.
    if (process.platform === "win32") {
      return;
    }
    const dir = join(scratch, "app:latest");
    mkdirSync(dir, { recursive: true });
    const out = join(scratch, "app-latest.json");
    const result = runCdxgen(["-t", "go", "-o", out, dir], { env: OFFLINE });
    assert.strictEqual(result.status, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /could not be pulled/);
    assert.ok(existsSync(out));
  });

  it("hints at the docker type for a missing image reference when no type is given", () => {
    for (const input of ["ubuntu:22.04", "localhost:5000/img:1"]) {
      const result = runCdxgen(["-o", join(scratch, "hint.json"), input], {
        env: OFFLINE,
      });
      assert.strictEqual(result.status, 1, result.stderr);
      assert.match(
        result.stderr,
        /does not exist \(if .* names a container image, pass -t docker/,
      );
    }
  });

  it("gives no hint under another type or for a bare word", () => {
    for (const args of [
      ["-t", "go", "ubuntu:22.04"],
      ["-t", "js", "src"],
      ["ubuntu"],
      ["-t", "go", "nope/x"],
    ]) {
      // Run elsewhere: in a checkout named "src", that word names the checkout.
      const result = runCdxgen(["-o", join(scratch, "hint.json"), ...args], {
        cwd: scratch,
      });
      assert.strictEqual(result.status, 1, result.stderr);
      assert.doesNotMatch(result.stderr, /pass -t docker/, args.join(" "));
    }
  });

  it("fails an entry of a comma list that looks like an image, as a path", () => {
    const present = join(scratch, "list-image-present");
    mkdirSync(present, { recursive: true });
    const result = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "list-image.json"),
      `${present},nope:latest`,
    ]);
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /nope:latest does not exist/);
  });
});

describe("messages for a missing archive, an explicit path and a link loop", () => {
  it("says a missing archive does not exist", () => {
    for (const name of ["missing.tar", "missing.tar.gz"]) {
      const result = runCdxgen(
        ["-t", "go", "-o", join(scratch, "arc.json"), join(scratch, name)],
        { env: OFFLINE },
      );
      assert.strictEqual(result.status, 1, result.stderr);
      assert.match(
        result.stderr,
        /the path .*missing\.tar(\.gz)? does not exist/,
      );
      assert.doesNotMatch(result.stderr, /could not export/);
    }
  });

  it("never takes a name written as a path for an image", () => {
    const result = runCdxgen(
      ["-t", "go", "-o", join(scratch, "rel.json"), "./missing:latest"],
      { cwd: scratch, env: OFFLINE },
    );
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /\.\/missing:latest does not exist/);
    assert.doesNotMatch(result.stderr, /could not export|pulled/);
  });

  it("names the loop of a link that points to itself", () => {
    if (process.platform === "win32") {
      return;
    }
    symlinkSync(join(scratch, "loop-b"), join(scratch, "loop-a"));
    symlinkSync(join(scratch, "loop-a"), join(scratch, "loop-b"));
    const result = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "loop.json"),
      join(scratch, "loop-a"),
    ]);
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /cannot be resolved \(ELOOP\)/);
    // The message names the link that loops, not the whole argument.
    const below = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "loop.json"),
      join(scratch, "loop-a", "sub", "dir"),
    ]);
    assert.strictEqual(below.status, 1, below.stderr);
    assert.match(
      below.stderr,
      new RegExp(
        `the link ${join(scratch, "loop-a").replaceAll(/[\\\\^$.*+?()[\]{}|]/g, "\\$&")} cannot be resolved`,
      ),
    );
  });
});

describe("a missing entry below a directory that cannot be entered", () => {
  it("says the path cannot be read", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return;
    }
    const locked = join(scratch, "noperm");
    mkdirSync(locked, { recursive: true });
    chmodSync(locked, 0o000);
    try {
      const result = runCdxgen([
        "-t",
        "go",
        "-o",
        join(scratch, "noperm.json"),
        join(locked, "x"),
      ]);
      assert.strictEqual(result.status, 1, result.stderr);
      assert.match(result.stderr, /cannot be read \(EACCES\)/);
      assert.doesNotMatch(result.stderr, /does not exist/);
    } finally {
      chmodSync(locked, 0o755);
    }
  });
});

describe("links", () => {
  it("treats a link to a directory as a directory and a broken link as missing", () => {
    const target = join(scratch, "link-target");
    mkdirSync(target, { recursive: true });
    const link = join(scratch, "link-to-dir");
    symlinkSync(target, link, DIR_LINK);
    const broken = join(scratch, "broken-link");
    // A junction to a missing directory is not made on Windows.
    if (process.platform !== "win32") {
      symlinkSync(join(scratch, "nowhere"), broken);
    }
    const linked = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "link-bom.json"),
      link,
    ]);
    assert.strictEqual(linked.status, 0, linked.stderr);
    assert.doesNotMatch(linked.stderr, /scans a directory/);
    if (process.platform === "win32") {
      return;
    }
    const dangling = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "broken-link-bom.json"),
      broken,
    ]);
    assert.strictEqual(dangling.status, 1, dangling.stderr);
    assert.match(dangling.stderr, /broken-link does not exist/);
  });
});

describe("unparsed CI files of a scan of several directories", () => {
  it("keeps the same file name in two roots apart", () => {
    const rootA = workflowRepo("multi-a", BROKEN_WORKFLOW);
    const rootB = workflowRepo("multi-b", BROKEN_WORKFLOW);
    const out = join(scratch, "multi-bom.json");
    const result = runCdxgen(["-t", "github", "-o", out, `${rootA},${rootB}`], {
      cwd: scratch,
    });
    assert.strictEqual(result.status, 0, result.stderr);
    const values = readBom(out)
      .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
      .map((p) => p.value);
    assert.deepStrictEqual(values, [
      "github-actions: multi-a/.github/workflows/ci.yml",
      "github-actions: multi-b/.github/workflows/ci.yml",
    ]);
  });

  it("names the files of one root without the root", () => {
    const root = workflowRepo("single-root", BROKEN_WORKFLOW);
    const out = join(scratch, "single-root-bom.json");
    const result = runCdxgen(["-t", "github", "-o", out, root], {
      cwd: scratch,
    });
    assert.strictEqual(result.status, 0, result.stderr);
    const values = readBom(out)
      .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
      .map((p) => p.value);
    assert.deepStrictEqual(values, [
      "github-actions: .github/workflows/ci.yml",
    ]);
  });
});

describe("a link given as the scan root", () => {
  it("gives the same BOM as the directory it points to", () => {
    const real = join(scratch, "py-real");
    mkdirSync(real, { recursive: true });
    writeFileSync(join(real, "requirements.txt"), "requests==2.31.0\n");
    const link = join(scratch, "py-link");
    symlinkSync(real, link, DIR_LINK);
    const run = (target, out) => {
      const result = runCdxgen(
        [
          "-t",
          "py",
          "--no-install-deps",
          "--evidence",
          // Formulation, collected by default when CI is set, carries
          // random bom-refs and so differs between any two runs.
          "--no-include-formulation",
          "-o",
          out,
          target,
        ],
        { cwd: scratch },
      );
      assert.strictEqual(result.status, 0, result.stderr);
      const bom = readBom(out);
      delete bom.serialNumber;
      // Every timestamp is the time of the run, and the annotation spells the
      // date out, which changes between two runs around midnight.
      return JSON.stringify(bom)
        .replaceAll(/"timestamp":"[^"]*"/g, '"timestamp":""')
        .replaceAll(/created on [A-Z][a-z]+, [A-Z][a-z]+ \d+, \d{4}/g, "");
    };
    const viaLink = run("py-link", join(scratch, "py-link.json"));
    const direct = run("py-real", join(scratch, "py-real.json"));
    assert.ok(JSON.parse(viaLink).components.length > 0);
    assert.strictEqual(viaLink, direct);
    assert.doesNotMatch(viaLink, /py-link/);
  });
});

describe("link roots in every spelling, and links to files", () => {
  const supported = process.platform !== "win32";
  const project = (name, files) => {
    const dir = join(scratch, name);
    mkdirSync(dir, { recursive: true });
    for (const [file, text] of Object.entries(files)) {
      writeFileSync(join(dir, file), text);
    }
    return dir;
  };
  const GO_FILES = {
    "go.mod":
      "module example.com/acme\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.1\n",
    "go.sum":
      "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdBVrkSNKUVE=\n",
  };
  for (const [type, files] of [
    ["py", { "requirements.txt": "requests==2.31.0\n" }],
    ["go", GO_FILES],
  ]) {
    const suffixes = supported ? ["", "/", "/."] : ["", "/", "/.", "\\", "\\."];
    for (const suffix of suffixes) {
      it(`finds the project of a link written as link-${type}${suffix} with -t ${type}`, () => {
        const real = project(`real-${type}`, files);
        const link = join(scratch, `link-${type}`);
        if (!existsSync(link)) {
          symlinkSync(real, link, DIR_LINK);
        }
        const out = join(
          scratch,
          `link-${type}${suffix.replaceAll(/[^A-Za-z0-9]/g, (c) => `x${c.charCodeAt(0)}`)}.json`,
        );
        const result = runCdxgen(
          ["-t", type, "--no-install-deps", "-o", out, `link-${type}${suffix}`],
          { cwd: scratch },
        );
        assert.strictEqual(result.status, 0, result.stderr);
        assert.ok(readBom(out).components.length > 0);
      });
    }
  }

  it("keeps the name of a link to a file, so an archive is still taken for an archive", () => {
    if (!supported) {
      return;
    }
    const blob = join(scratch, "blobfile");
    writeFileSync(blob, "not a tar");
    const link = join(scratch, "x.tar");
    symlinkSync(blob, link);
    const out = join(scratch, "x-tar.json");
    const result = runCdxgen(["-t", "docker", "-o", out, link], {
      env: OFFLINE,
    });
    assert.strictEqual(result.status, 1, result.stderr);
    assert.match(result.stderr, /could not export the image archive .*x\.tar/);
    assert.ok(!existsSync(out));
  });
});

describe("one name per unparsed CI file", () => {
  it("lists a file once when the second pass sees a working-directory-relative name", () => {
    workflowRepo("research-repo", BROKEN_WORKFLOW);
    const out = join(scratch, "research-bom.json");
    const result = runCdxgen(
      ["-t", "js", "--profile", "research", "-o", out, "research-repo"],
      { cwd: scratch },
    );
    assert.strictEqual(result.status, 0, result.stderr);
    const values = readBom(out)
      .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
      .map((p) => p.value);
    assert.deepStrictEqual(values, [
      "github-actions: .github/workflows/ci.yml",
    ]);
  });
});

describe("a file passed to a type that scans directories", () => {
  it("warns, names the directory to pass and still writes the empty BOM", () => {
    const repo = workflowRepo("warn", VALID_WORKFLOW);
    const file = join(repo, ".github", "workflows", "ci.yml");
    const out = join(scratch, "warn-bom.json");
    const result = runCdxgen(["-t", "github", "-o", out, file]);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.match(result.stderr, /scans a directory/);
    assert.ok(result.stderr.includes(`Pass the directory ${resolve(repo)}`));
    assert.deepStrictEqual(readBom(out).components, []);
  });

  it("warns for a go.mod given as a file", () => {
    const dir = join(scratch, "warn-go");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "go.mod"), "module example.com/m\n");
    const result = runCdxgen([
      "-t",
      "go",
      "-o",
      join(scratch, "warn-go-bom.json"),
      join(dir, "go.mod"),
    ]);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.ok(result.stderr.includes(`Pass the directory ${resolve(dir)}`));
  });
});
