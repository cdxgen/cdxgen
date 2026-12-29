import {
  cpSync,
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
  openWrtPackageCpe,
  packageLicenses,
  parseApkNames,
  parseOpkgDepends,
  readOpenWrtApkDb,
  readRootfsIdentity,
} from "./openwrtPackages.js";
import {
  parseOpkgFileList,
  parseOpkgParagraphs,
  readOpkgInstalledDb,
} from "./opkgInstalledDb.js";

const FIXTURES = join("test", "data", "firmware", "linux");
const KERNEL = "6.6.73~a21259e4f338051d27a6443a3a7f7f1f-r1";

function withRoot(fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-opkg-"));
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

const propertyOf = (component, name) =>
  component.properties?.find((property) => property.name === name)?.value;
const byName = (result, name) =>
  result.components.find((component) => component.name === name);

describe("readOpkgInstalledDb()", () => {
  const result = readOpkgInstalledDb(join(FIXTURES, "openwrt"));

  it("gives one component for each installed package", () => {
    assert.deepStrictEqual(result.components.map(({ purl }) => purl).sort(), [
      "pkg:generic/openwrt/base-files@1655~6df0e3d02a",
      "pkg:generic/openwrt/busybox@1.36.1-r2",
      "pkg:generic/openwrt/cgi-io@2022.08.10~901b0f04-r21",
      "pkg:generic/openwrt/dropbear@2024.86-r1",
      `pkg:generic/openwrt/kernel@${KERNEL}`,
      "pkg:generic/openwrt/libc@1.2.5-r4",
      "pkg:generic/openwrt/libubox20240329@2024.03.29~eb9bcb64-r1",
      "pkg:generic/openwrt/libubus20250102@2025.01.02~afa57cce-r1",
      "pkg:generic/openwrt/tcpdump@4.99.5-r1",
    ]);
  });

  it("reads the fields of the control file", () => {
    const dropbear = byName(result, "dropbear");
    assert.strictEqual(dropbear.group, "openwrt");
    assert.strictEqual(dropbear["bom-ref"], dropbear.purl);
    assert.deepStrictEqual(dropbear.licenses, [{ license: { id: "MIT" } }]);
    assert.strictEqual(
      dropbear.cpe,
      "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2024.86:*:*:*:*:*:*:*",
    );
    assert.strictEqual(propertyOf(dropbear, "cdx:purl:proposedType"), "opkg");
    assert.strictEqual(propertyOf(dropbear, "cdx:opkg:architecture"), "x86_64");
    assert.strictEqual(
      propertyOf(dropbear, "cdx:opkg:distro"),
      "openwrt-24.10.0",
    );
    assert.strictEqual(
      propertyOf(dropbear, "cdx:opkg:source"),
      "feeds/base/network/services/dropbear",
    );
    assert.strictEqual(
      propertyOf(byName(result, "libubox20240329"), "cdx:opkg:abiVersion"),
      "20240329",
    );
    const busybox = result.entries.find(({ ref }) => ref.includes("/busybox@"));
    assert.match(busybox.maintainer, /^Felix Fietkau </);
    assert.ok(busybox.files.every((file) => file.startsWith("/")));
  });

  it("tells the packages of the image from those installed later", () => {
    const origin = (name) =>
      propertyOf(byName(result, name), "cdx:opkg:installOrigin");
    assert.strictEqual(origin("busybox"), "rom");
    assert.strictEqual(origin("tcpdump"), "overlay");
  });

  it("links installed packages, through provided names and alternatives", () => {
    const { dependsOn } = result.dependencies.find(({ ref }) =>
      ref.includes("/tcpdump@"),
    );
    assert.deepStrictEqual(dependsOn, [
      `pkg:generic/openwrt/kernel@${KERNEL}`,
      "pkg:generic/openwrt/libc@1.2.5-r4",
      "pkg:generic/openwrt/libubox20240329@2024.03.29~eb9bcb64-r1",
    ]);
    const refs = new Set(result.components.map((c) => c["bom-ref"]));
    assert.ok(
      result.dependencies.every(
        (entry) =>
          refs.has(entry.ref) && entry.dependsOn.every((ref) => refs.has(ref)),
      ),
    );
  });

  it("uses the database at /rom when the running system has one", () =>
    withRoot((root) => {
      const shared = "Package: a\nVersion: 1\nStatus: install ok installed\n";
      put(root, "rom/usr/lib/opkg/status", shared);
      put(
        root,
        "usr/lib/opkg/status",
        `${shared}\nPackage: b\nVersion: 2\nStatus: install user installed\n`,
      );
      const { components } = readOpkgInstalledDb(root);
      assert.deepStrictEqual(
        components.map((c) => propertyOf(c, "cdx:opkg:installOrigin")),
        ["rom", "overlay"],
      );
      assert.strictEqual(components[0].purl, "pkg:generic/openwrt/a@1");
    }));

  it("names the packages of a Yocto image after its distribution", () =>
    withRoot((root) => {
      put(root, "etc/os-release", "ID=poky\nVERSION_ID=5.0.5\n");
      put(
        root,
        "var/lib/opkg/status",
        "Package: busybox\nVersion: 1.36.1-r0\nStatus: install ok unpacked\nArchitecture: core2-64\n",
      );
      put(
        root,
        "var/lib/opkg/info/busybox.control",
        "Package: busybox\nVersion: 1.36.1-r0\nSource: busybox_1.36.1.bb\nLicense: GPL-2.0-only & bzip2-1.0.4\n",
      );
      put(
        root,
        "var/lib/opkg/info/busybox.list",
        "/bin/busybox\t0100755\n/bin/sh\t0120777\t/bin/busybox\n",
      );
      const { components, entries } = readOpkgInstalledDb(root);
      assert.strictEqual(
        components[0].purl,
        "pkg:generic/poky/busybox@1.36.1-r0",
      );
      assert.strictEqual(
        components[0].cpe,
        "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*",
      );
      assert.deepStrictEqual(components[0].licenses, [
        { license: { name: "GPL-2.0-only & bzip2-1.0.4" } },
      ]);
      assert.deepStrictEqual(entries[0].files, ["/bin/busybox", "/bin/sh"]);
      assert.strictEqual(
        propertyOf(components[0], "cdx:opkg:installOrigin"),
        undefined,
      );
    }));

  it("reads control files when the status file is missing", () =>
    withRoot((root) => {
      put(
        root,
        "usr/lib/opkg/info/foo.control",
        "Package: foo\nVersion: 1.0\n",
      );
      assert.deepStrictEqual(
        readOpkgInstalledDb(root).components.map(({ name }) => name),
        ["foo"],
      );
    }));

  it("ignores malformed paragraphs and names that lead out of the root", () =>
    withRoot((root) => {
      put(root, "secret.control", "Package: ../../../secret\nLicense: MIT\n");
      put(
        root,
        "usr/lib/opkg/status",
        [
          "no colon here\n: empty name\n continuation of nothing",
          "Package: ../../../../secret\nVersion: 1",
          "Package: noversion",
          "Version: 3",
          "Package: ok\u0007bell\nVersion: 1",
          "Package: bad\nVersion: 1\u0000\u001b[31m",
          "Package: good\nVersion: 1\nDepends: ,,|, good, (>= 1)",
          "Package: good\nVersion: 1",
        ].join("\n\n"),
      );
      const { components, dependencies } = readOpkgInstalledDb(root);
      assert.deepStrictEqual(
        components.map(({ name }) => name),
        ["good"],
      );
      assert.ok(dependencies.every(({ dependsOn }) => !dependsOn.length));
    }));

  it("reads a long hostile database in linear time", () =>
    withRoot((root) => {
      put(
        root,
        "usr/lib/opkg/status",
        `Package: a\nVersion: 1\nDepends: ${"(".repeat(200000)}\nLicense: ${"( ".repeat(100000)}\n${" x\n".repeat(100000)}`,
      );
      const start = Date.now();
      assert.strictEqual(readOpkgInstalledDb(root).components.length, 1);
      assert.ok(Date.now() - start < 5000);
    }));

  it("does not follow a link out of the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot((outside) =>
      withRoot((root) => {
        put(outside, "status", "Package: host\nVersion: 1\n");
        mkdirSync(join(root, "usr/lib"), { recursive: true });
        symlinkSync(outside, join(root, "usr/lib/opkg"));
        assert.deepStrictEqual(readOpkgInstalledDb(root).components, []);
      }),
    );
  });

  it("gives nothing when the root is a file", () =>
    withRoot((root) => {
      put(root, "file", "x");
      const file = join(root, "file");
      assert.deepStrictEqual(readOpkgInstalledDb(file).components, []);
      assert.deepStrictEqual(readOpenWrtApkDb(file).components, []);
    }));

  it("gives nothing for a root without opkg", () =>
    withRoot((root) => {
      assert.deepStrictEqual(readOpkgInstalledDb(root), {
        components: [],
        dependencies: [],
        entries: [],
      });
    }));
});

describe("the parsers of the opkg database", () => {
  it("keeps the first value of a field and joins folded lines", () => {
    const [fields] = parseOpkgParagraphs(
      "Package: a\r\nPackage: b\r\nDescription: one\r\n two\r\n",
    );
    assert.strictEqual(fields.package, "a");
    assert.strictEqual(fields.description, "one two");
  });

  it("reads alternatives and versions", () => {
    assert.deepStrictEqual(
      parseOpkgDepends("libc, foo (>= 1.2) | bar(=3) , ,baz>=1"),
      [["libc"], ["foo", "bar"], ["baz"]],
    );
    assert.deepStrictEqual(parseApkNames("libc !foo zlib>=1.2 so:x.so.1=1"), [
      ["libc"],
      ["zlib"],
      ["so:x.so.1"],
    ]);
  });

  it("drops paths that are relative or climb", () => {
    assert.deepStrictEqual(
      parseOpkgFileList("/a\n../b\n/c/../../d\nrelative\n/e\u0007\n/f"),
      ["/a", "/f"],
    );
  });
});

describe("package facts", () => {
  it("maps licences to SPDX where every id is known", () => {
    const first = (text) => packageLicenses(text);
    assert.deepStrictEqual(first("GPLv2"), [
      { license: { id: "GPL-2.0-only" } },
    ]);
    assert.deepStrictEqual(first("GPL-2.0 BSD-3-Clause"), [
      { license: { id: "GPL-2.0-only" } },
      { license: { id: "BSD-3-Clause" } },
    ]);
    assert.deepStrictEqual(first("MIT | (Zlib & ISC)"), [
      { expression: "MIT OR (Zlib AND ISC)" },
    ]);
    assert.deepStrictEqual(first("Vendor licence"), [
      { license: { name: "Vendor licence" } },
    ]);
    assert.strictEqual(first(""), undefined);
  });

  it("gives a CPE only for a release of a known project", () => {
    const cpe = (record) => openWrtPackageCpe(record)?.slice(8, -14);
    assert.strictEqual(
      cpe({ name: "kernel", version: KERNEL }),
      "o:linux:linux_kernel:6.6.73",
    );
    assert.strictEqual(
      cpe({ name: "kmod-x", version: "6.6.73-r1", sourceName: "kernel" }),
      undefined,
    );
    // A snapshot has no CPE version.
    assert.strictEqual(
      cpe({
        name: "wpad-basic",
        version: "2024.09.15~5ace39b0-r2",
        sourceName: "hostapd",
      }),
      undefined,
    );
    assert.strictEqual(
      cpe({ name: "libopenssl1.1", version: "1.1.1w-1", source: "x/openssl" }),
      "a:openssl:openssl:1.1.1w",
    );
    const libc = (url) => cpe({ name: "libc", version: "1.2.5-r4", url });
    assert.strictEqual(
      libc("https://www.musl-libc.org/"),
      "a:musl-libc:musl:1.2.5",
    );
    for (const url of [
      "https://example.com/musl-libc.org",
      "https://musl-libc.org.example.com/",
      "https://notmusl-libc.org/",
      "not a url",
      undefined,
    ]) {
      assert.strictEqual(libc(url), undefined);
    }
    assert.strictEqual(
      cpe({ name: "a", version: "1.0", sourceName: "constructor" }),
      undefined,
    );
  });

  it("falls back to other release files", () =>
    withRoot((root) => {
      put(root, "etc/version", "20180309123456\n");
      assert.deepStrictEqual(readRootfsIdentity(root), {
        version: "20180309123456",
      });
      put(root, "etc/buildinfo", "DISTRO = poky\nDISTRO_VERSION = 5.0.5\n");
      assert.strictEqual(readRootfsIdentity(root).id, "poky");
      put(root, "etc/openwrt_release", "DISTRIB_ID='TurrisOS'\n");
      assert.strictEqual(readRootfsIdentity(root).id, "turrisos");
    }));
});

describe("readOpenWrtApkDb()", () => {
  it("gives every package of an OpenWrt apk database one purl", () => {
    const { components, entries } = readOpenWrtApkDb(
      join(FIXTURES, "openwrt-apk"),
    );
    assert.deepStrictEqual(components.map(({ purl }) => purl).sort(), [
      "pkg:apk/openwrt/busybox@1.37.0-r8?arch=x86_64&distro=openwrt-25.12.7",
      "pkg:apk/openwrt/cgi-io@2026.07.21~31cb3c89-r1?arch=x86_64&distro=openwrt-25.12.7",
      "pkg:apk/openwrt/kernel@6.12.122~4ccadfe0a10b67abfe7925d582844108-r1?arch=x86_64&distro=openwrt-25.12.7",
      "pkg:apk/openwrt/libc@1.2.5-r5?arch=x86_64&distro=openwrt-25.12.7",
    ]);
    assert.ok(entries.some(({ files }) => files.length));
    assert.ok(components.every((c) => !propertyOf(c, "cdx:purl:proposedType")));
  });

  it("leaves other distributions to trivy", () =>
    withRoot((root) => {
      cpSync(join(FIXTURES, "openwrt-apk", "lib"), join(root, "lib"), {
        recursive: true,
      });
      put(root, "etc/os-release", "ID=alpine\nVERSION_ID=3.25.1\n");
      assert.deepStrictEqual(readOpenWrtApkDb(root).components, []);
    }));
});
