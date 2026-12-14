import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  attachGoToolchain,
  classifyGoBinary,
  createGoToolchainComponent,
  createGoToolchainInventory,
  declaredGoToolchain,
  findGoWorkFile,
  GO_VERSION_FILE_NAME,
  GO_WORK_FILE_NAME,
  goBinaryName,
  goCpe,
  goDirectiveToolchainVersion,
  goStdlibComponent,
  goToolchainDirectiveVersion,
  goToolchainProperties,
  goToolchainRef,
  parseGoVersionOutput,
  readGoToolchainVersion,
} from "./goToolchain.js";

describe("parseGoVersionOutput", () => {
  it("reads the banner `go version` prints", () => {
    assert.strictEqual(
      parseGoVersionOutput("go version go1.27.4 darwin/arm64"),
      "1.27.4",
    );
    assert.strictEqual(
      parseGoVersionOutput("go version go1.21.13 linux/amd64"),
      "1.21.13",
    );
  });

  it("reads the version `go env GOVERSION` prints", () => {
    assert.strictEqual(parseGoVersionOutput("go1.26.10"), "1.26.10");
  });

  it("keeps the version of a boringcrypto build", () => {
    assert.strictEqual(
      parseGoVersionOutput("go version go1.26.10 X:boringcrypto"),
      "1.26.10",
    );
    assert.strictEqual(
      parseGoVersionOutput("go version go1.26.10 X:boringcrypto darwin/arm64"),
      "1.26.10",
    );
  });

  it("reads a pre-release of the rc, beta and alpha kinds", () => {
    assert.strictEqual(parseGoVersionOutput("go1.28rc1"), "1.28rc1");
    assert.strictEqual(
      parseGoVersionOutput("go version go1.19beta1 linux/amd64"),
      "1.19beta1",
    );
    assert.strictEqual(parseGoVersionOutput("go1.9.2rc2"), "1.9.2rc2");
  });

  it("keeps a patchless version as Go spells it", () => {
    // Since Go 1.21 the language version 1.21 is kept apart from the release
    // 1.21.0 (1.21 < 1.21rc1 < 1.21.0), so it is not rewritten.
    assert.strictEqual(
      parseGoVersionOutput("go version go1.21 darwin/arm64"),
      "1.21",
    );
    assert.strictEqual(
      parseGoVersionOutput("go version go1.20 linux/amd64"),
      "1.20",
    );
  });

  it("answers nothing for a development build", () => {
    assert.strictEqual(
      parseGoVersionOutput(
        "go version devel go1.28-9d1f2f0 Wed Nov 12 09:00:00 2026 darwin/arm64",
      ),
      undefined,
    );
    assert.strictEqual(parseGoVersionOutput("devel go1.28-9d1f2f0"), undefined);
  });

  it("strips the custom suffix of a rebuilt toolchain", () => {
    assert.strictEqual(
      parseGoVersionOutput("go version go1.21.3-mycorp linux/amd64"),
      "1.21.3",
    );
  });

  it("answers nothing for text that names no version", () => {
    assert.strictEqual(parseGoVersionOutput(""), undefined);
    assert.strictEqual(parseGoVersionOutput("gopher"), undefined);
    assert.strictEqual(parseGoVersionOutput("go h1:invalid"), undefined);
    assert.strictEqual(parseGoVersionOutput(undefined), undefined);
    assert.strictEqual(parseGoVersionOutput(42), undefined);
    // The command's error output is not a version
    assert.strictEqual(
      parseGoVersionOutput("go: go version: no such command"),
      undefined,
    );
  });
});

describe("goToolchainDirectiveVersion", () => {
  it("reads the version a toolchain line names", () => {
    assert.strictEqual(goToolchainDirectiveVersion("go1.22.1"), "1.22.1");
    assert.strictEqual(goToolchainDirectiveVersion("go1.28rc1"), "1.28rc1");
    // The suffix of a rebuilt toolchain is stripped, as Go's own reader does.
    assert.strictEqual(
      goToolchainDirectiveVersion("go1.21.3-mycorp"),
      "1.21.3",
    );
  });

  it("answers nothing for a line that names no released version", () => {
    assert.strictEqual(goToolchainDirectiveVersion("default"), undefined);
    // Without the `go` prefix it is not a toolchain value
    assert.strictEqual(goToolchainDirectiveVersion("1.22.1"), undefined);
    assert.strictEqual(goToolchainDirectiveVersion(""), undefined);
    assert.strictEqual(goToolchainDirectiveVersion(undefined), undefined);
  });
});

describe("goDirectiveToolchainVersion", () => {
  it("names the toolchain a go line stands for", () => {
    // Since Go 1.21 a two-part go line is a language version, which resolves
    // to the toolchain go1.N.0; before 1.21 the release itself is named 1.N.
    assert.strictEqual(goDirectiveToolchainVersion("1.22.0"), "1.22.0");
    assert.strictEqual(goDirectiveToolchainVersion("1.22"), "1.22.0");
    assert.strictEqual(goDirectiveToolchainVersion("1.21"), "1.21.0");
    assert.strictEqual(goDirectiveToolchainVersion("1.20"), "1.20");
    assert.strictEqual(goDirectiveToolchainVersion("1.20.14"), "1.20.14");
    // A pre-release names a real toolchain, so it stays as written
    assert.strictEqual(goDirectiveToolchainVersion("1.22rc1"), "1.22rc1");
  });

  it("answers nothing for a line that names no version", () => {
    assert.strictEqual(goDirectiveToolchainVersion(undefined), undefined);
    assert.strictEqual(goDirectiveToolchainVersion(""), undefined);
    assert.strictEqual(goDirectiveToolchainVersion("default"), undefined);
    assert.strictEqual(goDirectiveToolchainVersion("1.x"), undefined);
  });
});

describe("declaredGoToolchain", () => {
  it("prefers the toolchain directive", () => {
    assert.deepStrictEqual(
      declaredGoToolchain({ go: "1.22.0", toolchain: "go1.22.1" }),
      { version: "1.22.1", source: "toolchain-directive" },
    );
  });

  it("falls back to the go directive", () => {
    // `toolchain default` names no version, so the go line decides
    assert.deepStrictEqual(
      declaredGoToolchain({ go: "1.22.0", toolchain: "default" }),
      { version: "1.22.0", source: "go-directive" },
    );
    assert.deepStrictEqual(declaredGoToolchain({ go: "1.22" }), {
      version: "1.22.0",
      source: "go-directive",
    });
  });

  it("answers nothing when neither directive names a version", () => {
    assert.strictEqual(declaredGoToolchain({}), undefined);
    assert.strictEqual(declaredGoToolchain(undefined), undefined);
  });
});

describe("findGoWorkFile", () => {
  it("finds the go.work next to the go.mod", () => {
    const scan = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      const moduleDir = join(scan, "m");
      mkdirSync(moduleDir, { recursive: true });
      writeFileSync(join(moduleDir, GO_WORK_FILE_NAME), "go 1.22\n\nuse .\n");
      assert.strictEqual(
        findGoWorkFile(moduleDir, scan),
        join(moduleDir, GO_WORK_FILE_NAME),
      );
      // A scan started in the module directory itself finds it too
      assert.strictEqual(
        findGoWorkFile(moduleDir, moduleDir),
        join(moduleDir, GO_WORK_FILE_NAME),
      );
    } finally {
      rmSync(scan, { recursive: true, force: true });
    }
  });

  it("finds a go.work in a parent inside the scanned directory", () => {
    const scan = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      const moduleDir = join(scan, "a");
      mkdirSync(moduleDir, { recursive: true });
      writeFileSync(join(scan, GO_WORK_FILE_NAME), "go 1.26.0\n\nuse ./a\n");
      assert.strictEqual(
        findGoWorkFile(moduleDir, scan),
        join(scan, GO_WORK_FILE_NAME),
      );
    } finally {
      rmSync(scan, { recursive: true, force: true });
    }
  });

  it("finds a go.work for a module whose directory name starts with two dots", () => {
    const scan = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      // A directory named ..tools is a child of the scan directory, not a
      // step out of it, so the search still climbs to the go.work there.
      const moduleDir = join(scan, "..tools", "m");
      mkdirSync(moduleDir, { recursive: true });
      writeFileSync(join(scan, GO_WORK_FILE_NAME), "go 1.26.0\n\nuse ./a\n");
      assert.strictEqual(
        findGoWorkFile(moduleDir, scan),
        join(scan, GO_WORK_FILE_NAME),
      );
    } finally {
      rmSync(scan, { recursive: true, force: true });
    }
  });

  it("answers nothing when there is no go.work", () => {
    const scan = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      const moduleDir = join(scan, "m");
      mkdirSync(moduleDir, { recursive: true });
      assert.strictEqual(findGoWorkFile(moduleDir, scan), undefined);
      assert.strictEqual(findGoWorkFile(moduleDir, undefined), undefined);
    } finally {
      rmSync(scan, { recursive: true, force: true });
    }
  });

  it("does not read a go.work above the scanned directory", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      const scan = join(root, "proj");
      const moduleDir = join(scan, "m");
      mkdirSync(moduleDir, { recursive: true });
      writeFileSync(join(root, GO_WORK_FILE_NAME), "go 1.26.0\n\nuse ./proj\n");
      assert.strictEqual(findGoWorkFile(moduleDir, scan), undefined);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("looks only at the module directory when the scan directory is not an ancestor", () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-gowork-"));
    try {
      const moduleDir = join(root, "m");
      const scan = join(root, "scan");
      mkdirSync(moduleDir, { recursive: true });
      mkdirSync(scan, { recursive: true });
      // The go.work above both directories stays unread: the scan directory
      // is a sibling of the module directory, not its ancestor
      writeFileSync(join(root, GO_WORK_FILE_NAME), "go 1.26.0\n");
      assert.strictEqual(findGoWorkFile(moduleDir, scan), undefined);
      // A go.work in the module directory itself is still found
      writeFileSync(join(moduleDir, GO_WORK_FILE_NAME), "go 1.22.0\n");
      assert.strictEqual(
        findGoWorkFile(moduleDir, scan),
        join(moduleDir, GO_WORK_FILE_NAME),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("goCpe", () => {
  it("names the golang:go product", () => {
    assert.strictEqual(
      goCpe("1.27.4"),
      "cpe:2.3:a:golang:go:1.27.4:*:*:*:*:*:*:*",
    );
  });

  it("puts a pre-release in the update field", () => {
    assert.strictEqual(
      goCpe("1.28rc1"),
      "cpe:2.3:a:golang:go:1.28:rc1:*:*:*:*:*:*",
    );
    assert.strictEqual(
      goCpe("1.19beta1"),
      "cpe:2.3:a:golang:go:1.19:beta1:*:*:*:*:*:*",
    );
  });
});

describe("createGoToolchainComponent", () => {
  it("is a platform component with the generic purl", () => {
    const component = createGoToolchainComponent("1.27.4");
    assert.strictEqual(component.type, "platform");
    assert.strictEqual(component.name, "go");
    assert.strictEqual(component.version, "1.27.4");
    assert.strictEqual(component.purl, "pkg:generic/go@1.27.4");
    assert.strictEqual(component["bom-ref"], "pkg:generic/go@1.27.4");
    assert.strictEqual(
      component.cpe,
      "cpe:2.3:a:golang:go:1.27.4:*:*:*:*:*:*:*",
    );
    assert.deepStrictEqual(component.licenses, [
      { license: { id: "BSD-3-Clause" } },
    ]);
    assert.strictEqual(goToolchainRef("1.27.4"), "pkg:generic/go@1.27.4");
  });
});

describe("goStdlibComponent", () => {
  it("carries the ref trivy-produced stdlib components use", () => {
    assert.deepStrictEqual(goStdlibComponent("go1.27.2"), {
      "bom-ref": "pkg:golang/stdlib@v1.27.2",
      name: "stdlib",
      type: "library",
      version: "v1.27.2",
      group: "",
      licenses: [{ license: { id: "BSD-3-Clause" } }],
      cpe: "cpe:2.3:a:golang:go:1.27.2:*:*:*:*:*:*:*",
    });
  });

  it("names a release candidate in the CPE update field", () => {
    assert.strictEqual(
      goStdlibComponent("go1.28rc1").cpe,
      "cpe:2.3:a:golang:go:1.28:rc1:*:*:*:*:*:*",
    );
  });

  it("keeps the toolchain a boringcrypto build names", () => {
    assert.strictEqual(
      goStdlibComponent("go1.26.10 X:boringcrypto")["bom-ref"],
      "pkg:golang/stdlib@v1.26.10",
    );
  });
});

describe("classifyGoBinary", () => {
  it("names the launcher of a GOROOT", () => {
    assert.strictEqual(classifyGoBinary("go"), "go");
    assert.strictEqual(classifyGoBinary("/usr/local/go/bin/go"), "go");
    assert.strictEqual(classifyGoBinary("C:\\Go\\bin\\go.exe"), "go");
  });

  it("names the versioned download of golang.org/dl", () => {
    assert.strictEqual(classifyGoBinary("go1.21.0"), "sdk-go");
    assert.strictEqual(classifyGoBinary("go1.24.exe"), "sdk-go");
    assert.strictEqual(classifyGoBinary("google"), undefined);
    assert.strictEqual(classifyGoBinary(undefined), undefined);
  });
});

describe("goBinaryName", () => {
  it("names the platform's launcher", () => {
    assert.strictEqual(goBinaryName("linux"), "go");
    assert.strictEqual(goBinaryName("win32"), "go.exe");
    assert.strictEqual(goBinaryName(), "go");
  });
});

describe("readGoToolchainVersion", () => {
  it("reads the first line of a GOROOT's VERSION file", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-gotoolchain-"));
    try {
      const goRoot = join(work, "usr", "local", "go");
      mkdirSync(goRoot, { recursive: true });
      writeFileSync(join(goRoot, GO_VERSION_FILE_NAME), "go1.27.1\n");
      assert.deepStrictEqual(readGoToolchainVersion(goRoot, work), {
        version: "1.27.1",
        source: "version-file",
      });
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("trims trailing separators of the GOROOT before naming VERSION", () => {
    const seen = [];
    const reader = (path) => {
      seen.push(path);
      return "go1.27.4\n";
    };
    assert.deepStrictEqual(
      readGoToolchainVersion("/usr/local/go//", "/", reader),
      {
        version: "1.27.4",
        source: "version-file",
      },
    );
    readGoToolchainVersion("C:\\go\\\\", "C:\\", reader);
    // A GOROOT taken from an image config can hold any number of slashes;
    // the trim must stay linear on it.
    const noisy = `/${"/".repeat(200000)}x`;
    readGoToolchainVersion(noisy, "/", reader);
    assert.deepStrictEqual(seen.slice(0, 2), [
      `/usr/local/go/${GO_VERSION_FILE_NAME}`,
      `C:\\go/${GO_VERSION_FILE_NAME}`,
    ]);
    assert.strictEqual(seen[2], `${noisy}/${GO_VERSION_FILE_NAME}`);
  });

  it("answers nothing for a GOROOT without a parsable VERSION file", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-gotoolchain-"));
    try {
      const goRoot = join(work, "go");
      mkdirSync(goRoot, { recursive: true });
      writeFileSync(join(goRoot, GO_VERSION_FILE_NAME), "not-a-version\n");
      assert.strictEqual(readGoToolchainVersion(goRoot, work), undefined);
      assert.strictEqual(
        readGoToolchainVersion(join(work, "absent"), work),
        undefined,
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("answers nothing for a devel VERSION file", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-gotoolchain-"));
    try {
      const goRoot = join(work, "go");
      mkdirSync(goRoot, { recursive: true });
      writeFileSync(join(goRoot, GO_VERSION_FILE_NAME), "go1.28-9d1f2f0\n");
      assert.strictEqual(readGoToolchainVersion(goRoot, work), undefined);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("attachGoToolchain", () => {
  it("tags the launcher and links it to one toolchain per version", () => {
    const inventory = createGoToolchainInventory();
    const launcher = {
      "bom-ref": "file:usr/local/go/bin/go",
      type: "file",
      name: "go",
      properties: [],
    };
    attachGoToolchain(inventory, launcher, {
      version: "1.27.1",
      source: "version-file",
    });
    assert.deepStrictEqual(launcher.properties, [
      { name: "cdx:go:toolchainVersion", value: "1.27.1" },
      { name: "cdx:go:toolchainVersionSource", value: "version-file" },
    ]);
    assert.strictEqual(inventory.runtimeComponents.length, 1);
    assert.strictEqual(inventory.runtimeComponents[0].name, "go");
    assert.strictEqual(inventory.runtimeComponents[0].version, "1.27.1");
    assert.deepStrictEqual(inventory.dependencies, [
      { ref: "pkg:generic/go@1.27.1", dependsOn: [] },
      {
        ref: "file:usr/local/go/bin/go",
        dependsOn: ["pkg:generic/go@1.27.1"],
      },
    ]);
    assert.deepStrictEqual(
      goToolchainProperties({ version: "1.26.10", source: "version-file" }),
      [
        { name: "cdx:go:toolchainVersion", value: "1.26.10" },
        { name: "cdx:go:toolchainVersionSource", value: "version-file" },
      ],
    );
  });

  it("reuses the toolchain component of a version", () => {
    const inventory = createGoToolchainInventory();
    const first = {
      "bom-ref": "file:usr/local/go/bin/go",
      type: "file",
      name: "go",
      properties: [],
    };
    const second = {
      "bom-ref": "file:opt/homebrew/opt/go/libexec/bin/go",
      type: "file",
      name: "go",
      properties: [],
    };
    attachGoToolchain(inventory, first, {
      version: "1.27.1",
      source: "version-file",
    });
    attachGoToolchain(inventory, second, {
      version: "1.27.1",
      source: "version-file",
    });
    assert.strictEqual(inventory.runtimeComponents.length, 1);
    assert.strictEqual(inventory.dependencies.length, 3);
  });
});
