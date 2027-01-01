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
  parseXbpsFiles,
  readXbpsInstalledDb,
  splitPkgver,
  xbpsDependencyName,
} from "./xbpsInstalledDb.js";

const DB = "var/db/xbps";

function withRoot(fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-xbps-"));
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

const escapeXml = (text) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

function element(value) {
  if (value === true) {
    return "<true/>";
  }
  if (Array.isArray(value)) {
    return `<array>\n${value.map(element).join("")}</array>\n`;
  }
  if (typeof value === "object") {
    return `<dict>\n${Object.entries(value)
      .map(([key, entry]) => `<key>${key}</key>\n${element(entry)}`)
      .join("")}</dict>\n`;
  }
  return typeof value === "number"
    ? `<integer>${value}</integer>\n`
    : `<string>${escapeXml(value)}</string>\n`;
}

const plist = (value) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n${element(value)}</plist>\n`;

const pkg = (name, version, fields = {}) => ({
  [name]: {
    architecture: "x86_64",
    pkgver: `${name}-${version}`,
    state: "installed",
    ...fields,
  },
});

const names = ({ components }) => components.map(({ name }) => name);

describe("splitPkgver()", () => {
  it("splits at the last hyphen and wants a revision", () => {
    assert.deepStrictEqual(splitPkgver("ca-certificates-20250419+3.134_1"), {
      name: "ca-certificates",
      version: "20250419+3.134_1",
    });
    for (const text of ["foo", "foo-1.0", "-1_1", "../x-1_1", undefined]) {
      assert.strictEqual(splitPkgver(text), undefined, text);
    }
  });
});

describe("xbpsDependencyName()", () => {
  it("reads every form of a dependency", () => {
    for (const [text, name] of [
      ["glibc>=2.41_1", "glibc"],
      ["run-parts<2", "run-parts"],
      ["foo-bar-1.0_1", "foo-bar"],
      ["foo-bar-[0-9]*", "foo-bar"],
      ["foo-1.*", "foo"],
      ["virtual?awk>=0", "awk"],
      ["cmd:awk-5.4.2_1", "cmd:awk"],
      ["foo", "foo"],
    ]) {
      assert.strictEqual(xbpsDependencyName(text), name, text);
    }
  });
});

describe("parseXbpsFiles()", () => {
  it("lists files, configuration files and links, not directories", () => {
    const text = plist({
      conf_files: [{ file: "/etc/a.conf" }],
      dirs: [{ file: "/etc" }],
      files: [{ file: "/usr/bin/a", size: 1 }, { file: "/../x" }, "odd"],
      links: [{ file: "/usr/bin/b", target: "/usr/bin/a" }],
    });
    assert.deepStrictEqual(parseXbpsFiles(text), [
      "/usr/bin/a",
      "/etc/a.conf",
      "/usr/bin/b",
    ]);
    assert.deepStrictEqual(parseXbpsFiles(text, 1), ["/usr/bin/a"]);
    assert.deepStrictEqual(parseXbpsFiles("nonsense"), []);
  });
});

describe("readXbpsInstalledDb()", () => {
  const sha256 = "ab".repeat(32);

  it("describes a package as xbps-query does", () =>
    withRoot((root) => {
      put(root, "etc/os-release", 'NAME="Void"\nID="void"\n');
      put(
        root,
        `${DB}/pkgdb-0.38.plist`,
        plist({
          _XBPS_ALTERNATIVES_: { sh: ["dash", "bash"] },
          ...pkg("bash", "5.3_1", {
            alternatives: { sh: ["sh:/usr/bin/bash"] },
          }),
          ...pkg("dash", "0.5.12+1_3", {
            alternatives: {
              sh: ["sh:/usr/bin/dash", "/etc/sh:/usr/bin/dash", "bad"],
            },
            "automatic-install": true,
            "filename-sha256": sha256,
            homepage: "http://gondor.apana.org.au/~herbert/dash/",
            installed_size: 1234,
            license: "BSD-3-Clause, Public Domain",
            maintainer: "Enno Boland <gottox@voidlinux.org>",
            short_desc: "POSIX-compliant Unix shell",
            "source-revisions": "dash:57710666e0ce",
            sourcepkg: "dash",
          }),
          ...pkg("orphan", "1_1", {
            maintainer: "Orphaned <orphan@voidlinux.org>",
          }),
        }),
      );
      put(
        root,
        `${DB}/.dash-files.plist`,
        plist({ files: [{ file: "/usr/bin/dash" }] }),
      );
      const { components, entries } = readXbpsInstalledDb(root);
      assert.strictEqual(components.length, 3);
      const dash = components.find(({ name }) => name === "dash");
      assert.strictEqual(dash.purl, "pkg:generic/void/dash@0.5.12%2B1_3");
      assert.strictEqual(dash["bom-ref"], "pkg:generic/void/dash@0.5.12+1_3");
      assert.strictEqual(dash.group, "void");
      assert.deepStrictEqual(dash.licenses, [
        { license: { id: "BSD-3-Clause" } },
        { license: { name: "Public Domain" } },
      ]);
      assert.deepStrictEqual(dash.hashes, [
        { alg: "SHA-256", content: sha256 },
      ]);
      assert.deepStrictEqual(
        Object.fromEntries(dash.properties.map((p) => [p.name, p.value])),
        {
          "cdx:purl:proposedType": "xbps",
          "cdx:xbps:architecture": "x86_64",
          "cdx:xbps:autoInstalled": "true",
          "cdx:xbps:distro": "void",
          "cdx:xbps:installedSize": "1234",
          "cdx:xbps:sourceName": "dash",
          "cdx:xbps:sourceRevisions": "dash:57710666e0ce",
        },
      );
      const entry = (name) =>
        entries.find(({ component }) => component.name === name);
      // The link of an alternative belongs to the package that is chosen.
      assert.deepStrictEqual(entry("dash").files, [
        "/usr/bin/dash",
        "/usr/bin/sh",
        "/etc/sh",
      ]);
      assert.deepStrictEqual(entry("bash").files, []);
      assert.strictEqual(entry("orphan").maintainer, "");
      assert.ok(!("hashes" in entry("bash").component));
    }));

  it("links packages by name and by what they provide", () =>
    withRoot((root) => {
      put(
        root,
        `${DB}/pkgdb-0.38.plist`,
        plist({
          ...pkg("app", "1_1", {
            run_depends: [
              "glibc>=2.41_1",
              "cron-daemon>=0",
              "cmd:awk>=0",
              "missing>=0",
            ],
          }),
          ...pkg("dcron", "4_1", { provides: ["cron-daemon-0_1"] }),
          ...pkg("gawk", "5_1", { provides: ["cmd:awk-5_1"] }),
          ...pkg("glibc", "2.41_1"),
        }),
      );
      const { dependencies } = readXbpsInstalledDb(root);
      assert.deepStrictEqual(dependencies[0], {
        ref: "pkg:generic/void/app@1_1",
        dependsOn: [
          "pkg:generic/void/dcron@4_1",
          "pkg:generic/void/gawk@5_1",
          "pkg:generic/void/glibc@2.41_1",
        ],
      });
    }));

  it("leaves out what is not installed", () =>
    withRoot((root) => {
      put(
        root,
        `${DB}/pkgdb-0.38.plist`,
        plist({
          ...pkg("a", "1_1", { state: "unpacked" }),
          ...pkg("b", "1_1", { state: "half-removed" }),
          ...pkg("c", "1_1", { state: "not-installed" }),
          ...pkg("d", "1_1", { pkgver: "../../etc/d-1_1" }),
          e: "text",
        }),
      );
      assert.deepStrictEqual(names(readXbpsInstalledDb(root)), ["a"]);
    }));

  it("keeps the packages before the place where a database is cut off", () =>
    withRoot((root) => {
      const text = plist({ ...pkg("a", "1_1"), ...pkg("b", "1_1") });
      put(
        root,
        `${DB}/pkgdb-0.38.plist`,
        text.slice(0, text.indexOf("b-1_1") + 20),
      );
      assert.deepStrictEqual(names(readXbpsInstalledDb(root)), ["a"]);
    }));

  it("reads the newest format that holds packages", () =>
    withRoot((root) => {
      put(root, `${DB}/pkgdb-0.9.plist`, plist(pkg("old", "1_1")));
      put(root, `${DB}/pkgdb-0.38.plist`, plist(pkg("new", "1_1")));
      assert.deepStrictEqual(names(readXbpsInstalledDb(root)), ["new"]);
      put(root, `${DB}/pkgdb-0.38.plist`, "");
      assert.deepStrictEqual(names(readXbpsInstalledDb(root)), ["old"]);
    }));

  it("follows no link out of the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot((outside) =>
      withRoot((root) => {
        put(outside, "pkgdb-0.38.plist", plist(pkg("secret", "1_1")));
        mkdirSync(join(root, DB), { recursive: true });
        symlinkSync(
          join(outside, "pkgdb-0.38.plist"),
          join(root, DB, "pkgdb-0.38.plist"),
        );
        assert.deepStrictEqual(readXbpsInstalledDb(root).components, []);
      }),
    );
  });

  it("gives nothing for a root without a database", () =>
    withRoot((root) => {
      assert.deepStrictEqual(readXbpsInstalledDb(root), {
        components: [],
        dependencies: [],
        entries: [],
      });
    }));
});
