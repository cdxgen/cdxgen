import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  parsePacmanDesc,
  parsePacmanFiles,
  readPacmanInstalledDb,
} from "./pacmanInstalledDb.js";

const LOCAL = "var/lib/pacman/local";

function withRoot(fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-pacman-"));
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function put(root, file, content) {
  const target = join(root, file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content);
}

const desc = (sections) =>
  Object.entries(sections)
    .map(([name, values]) => `%${name}%\n${[values].flat().join("\n")}\n\n`)
    .join("");

function putPackage(root, name, version, sections = {}, files = []) {
  const entry = `${LOCAL}/${name}-${version}`;
  put(
    root,
    `${entry}/desc`,
    desc({ NAME: name, VERSION: version, ARCH: "x86_64", ...sections }),
  );
  put(root, `${entry}/files`, desc({ FILES: files, BACKUP: "etc/x\tabc" }));
}

const propertyOf = (component, name) =>
  component.properties?.find((property) => property.name === name)?.value;
const byName = (result, name) =>
  result.components.find((component) => component.name === name);

describe("parsePacmanDesc()", () => {
  it("reads the sections and keeps the first of two with the same name", () => {
    const sections = parsePacmanDesc(
      "%NAME%\r\nzlib\r\n\r\n%DEPENDS%\nglibc\nsh\n\nstray\n%NAME%\nother\n",
    );
    assert.deepStrictEqual(sections.NAME, ["zlib"]);
    assert.deepStrictEqual(sections.DEPENDS, ["glibc", "sh"]);
  });
});

describe("parsePacmanFiles()", () => {
  it("gives absolute paths without directories and without the backup list", () => {
    assert.deepStrictEqual(
      parsePacmanFiles(
        "%FILES%\nusr/\nusr/bin/\nusr/bin/a\nusr/../etc/shadow\n/abs\nusr/lib/ü b\n\n%BACKUP%\netc/a.conf\tabc\n",
      ),
      ["/usr/bin/a", "/abs", "/usr/lib/ü b"],
    );
    assert.deepStrictEqual(parsePacmanFiles("%FILES%\na\nb\nc\n", 2), [
      "/a",
      "/b",
    ]);
    assert.deepStrictEqual(parsePacmanFiles("%BACKUP%\na\n"), []);
  });
});

describe("readPacmanInstalledDb()", () => {
  it("describes a package as pacman does", () =>
    withRoot((root) => {
      put(
        root,
        "etc/os-release",
        "ID=arch\nVERSION_ID=20261227.0.654923\nBUILD_ID=rolling\n",
      );
      put(root, `${LOCAL}/ALPM_DB_VERSION`, "9\n");
      // A colon cannot be part of a file name on Windows.
      put(
        root,
        `${LOCAL}/openssl-3.6.0-1/desc`,
        desc({
          NAME: "openssl",
          VERSION: "1:3.6.0+r1-1",
          BASE: "openssl-base",
          DESC: "The Open Source toolkit",
          URL: "https://user:secret@www.openssl-library.org/?token=abc",
          ARCH: "x86_64",
          BUILDDATE: "1791808009",
          PACKAGER: "Jane Doe <jane@example.org>",
          SIZE: "9700000",
          REASON: "1",
          LICENSE: ["GPL-2.0-only WITH Linux-syscall-note", "MIT"],
          VALIDATION: ["pgp", "sha256"],
        }),
      );
      putPackage(
        root,
        "base",
        "3-2",
        { PACKAGER: "Unknown Packager", LICENSE: ["GPL", "MIT"] },
        ["usr/", "usr/bin/base"],
      );
      const result = readPacmanInstalledDb(root);
      const openssl = byName(result, "openssl");
      assert.strictEqual(
        openssl.purl,
        "pkg:alpm/arch/openssl@1:3.6.0%2Br1-1?arch=x86_64",
      );
      assert.strictEqual(
        openssl["bom-ref"],
        "pkg:alpm/arch/openssl@1:3.6.0+r1-1?arch=x86_64",
      );
      assert.strictEqual(openssl.version, "1:3.6.0+r1-1");
      assert.strictEqual(openssl.group, "arch");
      assert.strictEqual(openssl.cpe, undefined);
      assert.deepStrictEqual(openssl.licenses, [
        { expression: "(GPL-2.0-only WITH Linux-syscall-note) AND MIT" },
      ]);
      assert.ok(!JSON.stringify(openssl).includes("secret"));
      assert.strictEqual(
        openssl.evidence.identity[0].methods[0].value,
        "/var/lib/pacman/local",
      );
      assert.deepStrictEqual(
        Object.fromEntries(openssl.properties.map((p) => [p.name, p.value])),
        {
          "cdx:alpm:pkgbase": "openssl-base",
          build_time: "1791808009",
          install_reason: "dependency",
          size: "9700000",
          validation: "pgp,sha256",
        },
      );
      const base = byName(result, "base");
      assert.strictEqual(propertyOf(base, "install_reason"), "explicit");
      assert.deepStrictEqual(base.licenses, [
        { license: { name: "GPL" } },
        { license: { id: "MIT" } },
      ]);
      const [baseEntry, opensslEntry] = result.entries;
      assert.deepStrictEqual(baseEntry.files, ["/usr/bin/base"]);
      assert.strictEqual(baseEntry.maintainer, "");
      assert.strictEqual(
        opensslEntry.maintainer,
        "Jane Doe <jane@example.org>",
      );
    }));

  it("links packages by name, by what they provide and by the version of a library", () =>
    withRoot((root) => {
      putPackage(root, "app", "1-1", {
        DEPENDS: [
          "sh",
          "glibc>=2.38",
          "libcrypto.so=3-64",
          "missing",
          "app",
          "ca",
        ],
      });
      putPackage(root, "bash", "5-1", { PROVIDES: "sh" });
      putPackage(root, "glibc", "2.44-1");
      putPackage(root, "openssl", "3-1", { PROVIDES: "libcrypto.so=3-64" });
      putPackage(root, "lib32-openssl", "3-1", {
        PROVIDES: "libcrypto.so=3-32",
      });
      putPackage(root, "ca", "1-1");
      putPackage(root, "ca-other", "1-1", { PROVIDES: "ca" });
      const { dependencies } = readPacmanInstalledDb(root);
      assert.deepStrictEqual(
        dependencies.find(({ ref }) => ref.includes("/app@")).dependsOn,
        [
          "pkg:alpm/arch/bash@5-1?arch=x86_64",
          "pkg:alpm/arch/ca@1-1?arch=x86_64",
          "pkg:alpm/arch/glibc@2.44-1?arch=x86_64",
          "pkg:alpm/arch/openssl@3-1?arch=x86_64",
        ],
      );
    }));

  it("names the packages of a derivative after it", () => {
    for (const [release, vendor] of [
      ["ID=manjaro\nID_LIKE=arch\n", "manjaro"],
      ["ID=endeavouros\n", "endeavouros"],
      ['ID="steamos"\nID_LIKE=arch\n', "steamos"],
      ["ID_LIKE=arch\n", "arch"],
      ["ID=../../etc\n", "arch"],
      ["", "arch"],
    ]) {
      withRoot((root) => {
        put(root, "etc/os-release", release);
        putPackage(root, "zlib", "1-1");
        assert.strictEqual(
          readPacmanInstalledDb(root).components[0].purl,
          `pkg:alpm/${vendor}/zlib@1-1?arch=x86_64`,
        );
      });
    }
  });

  it("follows the DBPath of pacman.conf inside the root", () =>
    withRoot((root) => {
      put(
        root,
        "etc/pacman.conf",
        "[options]\n#DBPath = /wrong\nDBPath = /usr/lib/holo/pacmandb/\n",
      );
      put(
        root,
        "usr/lib/holo/pacmandb/local/zlib-1-1/desc",
        desc({ NAME: "zlib", VERSION: "1-1" }),
      );
      const { components } = readPacmanInstalledDb(root);
      assert.strictEqual(components[0].purl, "pkg:alpm/arch/zlib@1-1");
      assert.strictEqual(
        components[0].evidence.identity[0].methods[0].value,
        "/usr/lib/holo/pacmandb/local",
      );
      // A configured path without a database does not hide the usual one.
      put(root, "etc/pacman.conf", "DBPath = /../../nowhere\n");
      putPackage(root, "glibc", "2-1");
      assert.deepStrictEqual(
        readPacmanInstalledDb(root).components.map(({ name }) => name),
        ["glibc"],
      );
    }));

  it("keeps the packages of a damaged database that can be read", () =>
    withRoot((root) => {
      putPackage(root, "good", "1-1");
      // pacman takes the name and the version from the directory as well.
      put(root, `${LOCAL}/lib-foo-2.0-3/desc`, "\0\0garbage");
      put(root, `${LOCAL}/broken/desc`, "%NAME%\n\n");
      put(
        root,
        `${LOCAL}/evil/desc`,
        desc({ NAME: "../../x", VERSION: "1 1" }),
      );
      put(root, `${LOCAL}/huge-1-1/desc`, `%NAME%\n${"a".repeat(2_000_000)}`);
      const { components, dependencies } = readPacmanInstalledDb(root);
      assert.deepStrictEqual(
        components.map(({ name, version }) => `${name} ${version}`).sort(),
        ["good 1-1", "huge 1-1", "lib-foo 2.0-3"],
      );
      assert.strictEqual(dependencies.length, 3);
      assert.strictEqual(
        propertyOf(
          components.find(({ name }) => name === "lib-foo"),
          "install_reason",
        ),
        undefined,
      );
    }));

  it("follows no link out of the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot((outside) =>
      withRoot((root) => {
        putPackage(outside, "secret", "1-1");
        mkdirSync(join(root, "var/lib"), { recursive: true });
        symlinkSync(
          join(outside, "var/lib/pacman"),
          join(root, "var/lib/pacman"),
        );
        assert.deepStrictEqual(readPacmanInstalledDb(root).components, []);
        rmSync(join(root, "var/lib/pacman"));
        putPackage(root, "ok", "1-1");
        symlinkSync(
          join(outside, LOCAL, "secret-1-1"),
          join(root, LOCAL, "secret-1-1"),
        );
        mkdirSync(join(root, LOCAL, "linked-1-1"));
        symlinkSync(
          join(outside, LOCAL, "secret-1-1", "desc"),
          join(root, LOCAL, "linked-1-1", "desc"),
        );
        assert.deepStrictEqual(
          readPacmanInstalledDb(root).components.map(({ name }) => name),
          ["linked", "ok"],
        );
      }),
    );
  });

  it("gives nothing for a root without a database", () =>
    withRoot((root) => {
      const nothing = { components: [], dependencies: [], entries: [] };
      assert.deepStrictEqual(readPacmanInstalledDb(root), nothing);
      // Alpine and Debian have a pacman package, which creates the directory.
      put(root, `${LOCAL}/ALPM_DB_VERSION`, "9\n");
      assert.deepStrictEqual(readPacmanInstalledDb(root), nothing);
    }));
});
