import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { parseDebianCopyright, readDebianLicenses } from "./debianCopyright.js";

const FORMAT =
  "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n";

const licensesOf = (text) =>
  parseDebianCopyright(text).map(
    ({ license, expression }) => expression ?? license.id ?? `~${license.name}`,
  );
const machineReadable = (...values) =>
  licensesOf(
    FORMAT + values.map((v) => `Files: *\nLicense: ${v}\n`).join("\n"),
  );
const COMMON = "On Debian systems see /usr/share/common-licenses";

describe("machine-readable Debian copyright files", () => {
  it("gives an id only to a name that means one licence", () => {
    assert.deepStrictEqual(
      machineReadable(
        "GPL-2+",
        "GPL-3",
        "LGPL-2.1+",
        "GFDL-NIV-1.3+",
        "Expat",
        "X11",
        "zlib",
        "Artistic",
        "BSD",
        "BSD-variant",
        "GPL-2+ with OpenSSL exception",
        "none",
      ),
      [
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "LGPL-2.1-or-later",
        "GFDL-1.3-no-invariants-or-later",
        "MIT",
        "X11",
        "Zlib",
        "~Artistic",
        "~BSD",
        "~BSD-variant",
        "~GPL-2+ with OpenSSL exception",
      ],
    );
  });

  it("does not take the place of the licence text for a licence", () => {
    assert.deepStrictEqual(
      licensesOf(`${FORMAT}License: GPL-2+\n ${COMMON}/GPL-2.\n`),
      ["GPL-2.0-or-later"],
    );
  });

  it("keeps a single choice as an expression and takes others apart", () => {
    assert.deepStrictEqual(machineReadable("MPL-1.1 or GPL-2+ or LGPL-2.1+"), [
      "MPL-1.1 OR GPL-2.0-or-later OR LGPL-2.1-or-later",
    ]);
    assert.deepStrictEqual(machineReadable("GPL-1+ or Artistic", "Expat"), [
      "GPL-1.0-or-later",
      "~Artistic",
      "MIT",
    ]);
    assert.deepStrictEqual(machineReadable("GPL-2+ or MIT, and ISC"), [
      "GPL-2.0-or-later",
      "MIT",
      "ISC",
    ]);
  });
});

describe("other Debian copyright files", () => {
  it("takes the version from the text, not from the name of the file", () => {
    const grant = (name, version) =>
      `under the terms of the GNU ${name}General Public\n * License as published by the Free Software Foundation; either\n * version ${version} of the License, or (at your option) any later version.\n`;
    assert.deepStrictEqual(
      licensesOf(
        `${grant("Lesser ", "2.1")}${COMMON}/LGPL-2.1.\n${grant("", "2")}${COMMON}/GPL.`,
      ),
      ["LGPL-2.1-or-later", "GPL-2.0-or-later"],
    );
    assert.deepStrictEqual(
      licensesOf(`GNU GPL version 2 only. ${COMMON}/GPL-2.`),
      ["GPL-2.0-only"],
    );
  });

  it("does not guess", () => {
    assert.deepStrictEqual(
      licensesOf(`Version 2 or later of something. ${COMMON}/GPL-2.`),
      ["~common-licenses/GPL-2"],
    );
    assert.deepStrictEqual(licensesOf(`${COMMON}/Artistic`), ["~Artistic"]);
    assert.deepStrictEqual(licensesOf("The MIT licence applies."), []);
    assert.deepStrictEqual(licensesOf(""), []);
  });

  it("reads a hostile file in reasonable time", () => {
    const started = Date.now();
    licensesOf(`${FORMAT}License: a${" ".repeat(2000000)}b`);
    licensesOf(`${FORMAT}${"License: a or b, \n".repeat(200000)}`);
    licensesOf(
      `${COMMON}/GPL ${"GNU General Public License version 2 ".repeat(100000)}`,
    );
    const many = Array.from({ length: 5000 }, (_value, index) => `x${index}`);
    assert.strictEqual(machineReadable(...many).length, 128);
    assert.ok(Date.now() - started < 10000);
  });
});

it("reads the file below the root only", () => {
  const work = mkdtempSync(join(tmpdir(), "cdxgen-copyright-"));
  try {
    const root = join(work, "root");
    const doc = join(root, "usr/share/doc");
    mkdirSync(join(doc, "foo"), { recursive: true });
    writeFileSync(join(doc, "foo", "copyright"), `${FORMAT}License: ISC\n`);
    writeFileSync(join(work, "copyright"), `${FORMAT}License: MIT\n`);
    assert.deepStrictEqual(readDebianLicenses(root, "foo"), [
      { license: { id: "ISC" } },
    ]);
    assert.strictEqual(readDebianLicenses(root, "bar"), undefined);
    assert.strictEqual(readDebianLicenses(root, "../../../.."), undefined);
    if (process.platform !== "win32") {
      symlinkSync("foo", join(doc, "libfoo1"));
      symlinkSync(work, join(doc, "evil"));
      symlinkSync("../../../..", join(doc, "evil2"));
      assert.deepStrictEqual(readDebianLicenses(root, "libfoo1"), [
        { license: { id: "ISC" } },
      ]);
      assert.strictEqual(readDebianLicenses(root, "evil"), undefined);
      assert.strictEqual(readDebianLicenses(root, "evil2"), undefined);
    }
  } finally {
    rmSync(work, { force: true, recursive: true });
  }
});
