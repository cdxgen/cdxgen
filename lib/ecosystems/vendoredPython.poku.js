import { Buffer } from "node:buffer";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";
import {
  collectPythonPrograms,
  pinnedVendoredPackages,
  readJarPythonPackages,
  readWheelPackages,
} from "./vendoredPython.js";

const metadata = (name, version) =>
  `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n\n`;

function packagesOf(content, withVendored = true) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-wheel-"));
  try {
    const wheel = join(dir, "a.whl");
    writeFileSync(wheel, content);
    return readWheelPackages(wheel, dir, withVendored)?.map(
      ({ name, version, properties }) =>
        `${name}@${version} ${properties[0].value.slice(wheel.length + 1)}`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("readWheelPackages()", () => {
  it("lists the packages that a wheel of pip has a copy of", () => {
    const wheel = zipOf({
      "pip/_vendor/vendor.txt":
        "requests==2.34.2\r\n    urllib3==2.8.0  # pinned\nsetuptools==70.3.0\nremoved==1.0\nsix==1.16.0\n",
      "pip/_vendor/requests/__init__.py": "",
      "pip/_vendor/urllib3/__init__.py": "",
      "pip/_vendor/pkg_resources/__init__.py": "",
      "pip/_vendor/six.py": "",
      "pip-26.3.1.dist-info/METADATA": metadata("pip", "26.3.1"),
    });
    assert.deepStrictEqual(packagesOf(wheel), [
      "pip@26.3.1 pip-26.3.1.dist-info/METADATA",
      "requests@2.34.2 pip/_vendor/vendor.txt",
      "urllib3@2.8.0 pip/_vendor/vendor.txt",
      "setuptools@70.3.0 pip/_vendor/vendor.txt",
      "six@1.16.0 pip/_vendor/vendor.txt",
    ]);
    assert.deepStrictEqual(packagesOf(wheel, false), [
      "pip@26.3.1 pip-26.3.1.dist-info/METADATA",
    ]);
  });

  it("lists the packages that a wheel of setuptools has a copy of", () => {
    const vendor = "setuptools/_vendor";
    assert.deepStrictEqual(
      packagesOf(
        zipOf({
          [`${vendor}/zipp-3.23.0.dist-info/METADATA`]: metadata(
            "zipp",
            "3.23.0",
          ),
          [`${vendor}/zipp-3.23.0.dist-info/RECORD`]:
            "zipp-3.23.0.dist-info/METADATA,,\nzipp/__init__.py,sha256=x,1\n",
          [`${vendor}/zipp/__init__.py`]: "",
          // Only the record of the package is left.
          [`${vendor}/gone-1.0.dist-info/METADATA`]: metadata("gone", "1.0"),
          [`${vendor}/gone-1.0.dist-info/RECORD`]:
            "gone-1.0.dist-info/METADATA,,\ngone/__init__.py,sha256=x,1\n",
          // The metadata of a test, which is no copy
          "setuptools/tests/demo-1.0.dist-info/METADATA": metadata(
            "demo",
            "1.0",
          ),
          // The metadata of the wheel comes after that of the copies.
          "setuptools-84.2.1.dist-info/METADATA": metadata(
            "setuptools",
            "84.2.1",
          ),
        }),
      ),
      [
        "setuptools@84.2.1 setuptools-84.2.1.dist-info/METADATA",
        `zipp@3.23.0 ${vendor}/zipp-3.23.0.dist-info/METADATA`,
      ],
    );
  });

  it("passes over names that lead elsewhere and metadata without a name", () => {
    assert.deepStrictEqual(
      packagesOf(
        zipOf({
          "../_vendor/vendor.txt": "six==1.0\n",
          "../_vendor/six.py": "",
          "/_vendor/a-1.dist-info/METADATA": metadata("a", "1"),
          [`${"d/".repeat(20)}_vendor/b-1.dist-info/METADATA`]: metadata(
            "b",
            "1",
          ),
          "p/_vendor/c-1.dist-info/METADATA": "Version: 1\n",
          "p/_vendor/d-1.dist-info/METADATA": "\0\ufffd",
          "p-1.dist-info/METADATA": "Name: p\n",
        }),
      ),
      [],
    );
  });

  it("reads no damaged or oversized file", () => {
    assert.strictEqual(packagesOf("no archive"), undefined);
    const wheel = zipOf({ "p-1.dist-info/METADATA": metadata("p", "1") });
    assert.strictEqual(packagesOf(wheel.subarray(0, 60)), undefined);
    assert.deepStrictEqual(
      packagesOf(
        zipOf({
          "p/_vendor/vendor.txt": "six==1.0\n".padEnd(1024 * 1024 + 1),
          "p/_vendor/six.py": "",
          "p-1.dist-info/METADATA": metadata("p", "1"),
        }),
      ),
      ["p@1 p-1.dist-info/METADATA"],
    );
  });
});

describe("pinnedVendoredPackages()", () => {
  it("reads hostile text in linear time and up to a limit", () => {
    const started = Date.now();
    const count = (text) =>
      pinnedVendoredPackages(text, "vendor.txt", () => true).length;
    assert.strictEqual(count(" ".repeat(1_000_000)), 0);
    assert.strictEqual(count("a".repeat(1_000_000)), 0);
    assert.strictEqual(count(`a${" ".repeat(1_000_000)}`), 0);
    assert.strictEqual(count("a==1\n".repeat(200_000)), 1024);
    assert.ok(Date.now() - started < 5000);
  });

  it("asks for a module inside a namespace by its path", () => {
    const asked = [];
    pinnedVendoredPackages("backports.tarfile==1.2.0", "v", (module) =>
      asked.push(module),
    );
    assert.deepStrictEqual(asked, ["backports/tarfile"]);
  });
});

describe("readJarPythonPackages()", () => {
  it("lists unpacked packages with their files, and wheels", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-jar-python-"));
    const metadata = (name) =>
      `Metadata-Version: 2.1\nName: ${name}\nVersion: 1.0\n\n`;
    try {
      const jar = join(root, "app.jar");
      writeFileSync(
        jar,
        zipOf({
          "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
          "python/used-1.0.dist-info/METADATA": metadata("used"),
          "python/used-1.0.dist-info/RECORD":
            "used/__init__.py,,\nused-1.0.dist-info/METADATA,,\n",
          "python/used/__init__.py": "",
          "python/gone-1.0.dist-info/METADATA": metadata("gone"),
          "python/gone-1.0.dist-info/RECORD": "gone/__init__.py,,\n",
          "wheels/pip-1.0-py3-none-any.whl": zipOf({
            "pip-1.0.dist-info/METADATA": metadata("pip"),
            "pip/_vendor/vendor.txt": "urllib3==2.8.0\nremoved==1.0\n",
            "pip/_vendor/urllib3/__init__.py": "",
          }),
          "wheels/damaged-1.0-py3-none-any.whl": "no archive",
        }),
      );
      const packages = await readJarPythonPackages(jar, root);
      const wheel = `${jar}!/wheels/pip-1.0-py3-none-any.whl`;
      assert.deepStrictEqual(
        packages.map(({ purl, properties }) => [purl, properties[0].value]),
        [
          ["pkg:pypi/used@1.0", `${jar}!/python/used-1.0.dist-info/METADATA`],
          ["pkg:pypi/pip@1.0", `${wheel}/pip-1.0.dist-info/METADATA`],
          ["pkg:pypi/urllib3@2.8.0", `${wheel}/pip/_vendor/vendor.txt`],
        ],
      );
      writeFileSync(jar, "no archive");
      assert.deepStrictEqual(await readJarPythonPackages(jar, root), []);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("collectPythonPrograms()", () => {
  it("lists the packages of programs that are one archive", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-python-programs-"));
    const program = (name, line = "#!/usr/bin/python3.13\n") =>
      Buffer.concat([
        Buffer.from(line),
        zipOf({
          "__main__.py": "",
          [`${name}-1.0.dist-info/METADATA`]: `Metadata-Version: 2.1\nName: ${name}\nVersion: 1.0\n\n`,
        }),
      ]);
    try {
      const files = {
        "usr/sbin/admin": program("first"),
        "opt/app/admin.pyz": program("first", "#!/usr/bin/env python3\n"),
        "opt/app/tool.pex": program("second"),
        "usr/bin/shell": program("shell", "#!/bin/sh\n"),
        "usr/bin/script": "#!/usr/bin/python3\nprint()\n",
        "opt/app/notes.txt": program("notes"),
        "opt/app/LICENSE": program("license"),
        "opt/app/data": program("data"),
        "opt/app/run": program("third"),
      };
      for (const [file, content] of Object.entries(files)) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), content);
      }
      // Windows has no such permission
      chmodSync(join(root, "opt/app/run"), 0o755);
      const canRun = process.platform !== "win32";
      const { components, dependencies } = await collectPythonPrograms(
        root,
        Object.keys(files),
      );
      assert.deepStrictEqual(
        components.map(({ purl, evidence }) => [
          purl,
          evidence.occurrences.map(({ location }) => location),
        ]),
        [
          ["pkg:pypi/first@1.0", ["/usr/sbin/admin", "/opt/app/admin.pyz"]],
          ["pkg:pypi/second@1.0", ["/opt/app/tool.pex"]],
          ...(canRun ? [["pkg:pypi/third@1.0", ["/opt/app/run"]]] : []),
        ],
      );
      assert.ok(!JSON.stringify(components).includes(root));
      assert.strictEqual(dependencies.length, components.length);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
